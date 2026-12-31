# hh2spoofer

Hypervisor-based HWID spoofer for gaming. Ships an AMD SVM hypervisor driver (`driver\hv`, built on memhv), an Intel VT-x hypervisor driver (`driver\hvi`, built on SimpleVisor), and a usermode registry spoofer that shares one per-session identity with the hypervisor path. Built with Dear ImGui + DirectX 11.

> **CREATE A SYSTEM RESTORE POINT BEFORE RUNNING THIS SPOOFER.** This tool writes to critical system registry keys (SMBIOS, disk serials, network adapters, GPU class, EDID). If something goes wrong, a restore point lets you roll back without reinstalling Windows.

## What is verified and what is not

- Three static audit rounds were done on the repo. The blockers they found (Intel `DriverEntry` writing through a NULL `DriverObject`, kdmapper freeing the mapped image while the hypervisor still runs from it, host CR3 taken from the loader process, wrong VMX control MSR ids, SMAP-violating user reads, EPT non-leaf type bits, missing XSAVE / SVML / 1 GiB NPT checks, unvalidated hypercall arguments, spoof-queue races) are fixed in code. Nothing here has been run in a VM or in-game on a live host.
- No hard-coded OS structure offsets: the caller's `DirectoryTableBase` is read straight from the guest `CR3` (VMCS `GUEST_CR3` on Intel, VMCB `StateSaveArea.Cr3` on AMD); the process-list walk and object-reference helpers that needed struct offsets were removed.
- The **memory-spoof engine is implemented in both drivers** (NPT on AMD, EPT on Intel): hypercalls 100 SMBIOS, 101 disk serial, 102 MAC queue a request, a kernel worker scans physical RAM (MmMapIoSpaceEx), builds 4 KB shadow pages, and the VMEXIT handler installs them with 4 KB page splitting + TLB flush (VMCB TlbControl / INVEPT) ; 106 UnspoofAll restores the original entries. 103–105/107 still answer `0xFFFF`. This code is compile-checked only and has not been run in a VM.

## How It Works

1. One coherent hardware identity is built per session (`Spoofer::Identity`): a curated board profile (system/board manufacturer + product, BIOS vendor/version/date, SKU/family/revision), serials, a v4 SMBIOS UUID, and a derived ComputerHardwareId.
2. `Spoof Selected` applies it:
   - registry BIOS/SMBIOS values + rebuilt `HARDWARE\...\SMBiosData` raw table (same identity, correct string lengths, Type 1 UUID bytes);
   - disk serials: one new serial per physical disk (length/character class preserved) applied to Enum (IDE/SCSI/NVME), `Device Parameters`, `Device Parameters\Disk` and `DEVICEMAP\Scsi`;
   - MAC: physical adapters only, vendor-matched OUI, `NetworkAddress` + checked disable/enable cycle;
   - MachineGuid / BuildGUID (v4 lowercase), ProductId, InstallDate (last 30–600 days), SQMClient MachineId, HwProfileGuid, Dhcpv6DUID (DUID-LLT with the physical MAC);
   - ComputerHardwareId(s) derived from the SMBIOS UUID; SystemBiosVersion synced;
   - GPU: VBIOS string per adapter reused in every mirror copy, AOCID when present; vendor shader caches cleaned;
   - Monitors: coherent numeric + descriptor EDID serial, checksum recomputed;
   - Crash artifacts: WER archives + minidump via known folders.
3. When the driver is loaded: HV SMBIOS hypercall is issued with the same identity (serial/UUID/manufacturer/product/board/chassis — the HV payload does not carry BIOS vendor/version/date or board strings), NPT/EPT disk & MAC hypercalls are attempted and logged as unavailable on this driver build.
4. Every registry value is backed up before its write (DPAPI-encrypted, typed, `%LOCALAPPDATA%\Microsoft\Windows\Caches\cache.bin`). A failed backup skips that write. A failed backup file read refuses to overwrite the existing backup.
5. `Unspoof All` calls the HV unspoof, then restores the registry in reverse order; the backup is cleared only when every entry restored.

## Features

### Drivers
- **AMD SVM** (`driver\hv\hh2hv.sys`, memhv base): per-CPU VMCB, NPT identity map, self-hide, VMMCALL hypercalls 1/3/4/5 (presence/CR3/copy/protect-self), anti-detection module wired (`ad_init_vcpu` pre-VMXON, `ad_configure_vmcb` with MSRPM PA, exit dispatch for CPUID/MSR/XSETBV/INVD/VMMCALL, SVM-instruction exits → #UD).
- **Intel VT-x** (`driver\hvi\hh2vi.sys`, SimpleVisor base): per-CPU VMCS/EPT, VMCS controls + MSR bitmap, CR4 shadow, VMCALL hypercall surface (same command IDs), anti-detection module wired into CPUID/MSR/XSETBV/INVD/CR-access/VMX-instruction exits, VMCALL routed to the hypercall dispatcher.
- Anti-detection module (`driver\svm_anti_detect.*`, `driver\vmx_anti_detect.*`): CPUID hypervisor range/bit, EFER.SVME masking (VMCB keeps SVME=1), TSC/TSC_ADJUST emulation with delta semantics, DEBUGCTL validation + (VMX) debug-controls wiring, TSC_RATIO feature/range checks, VM_CR/HSAVE_PA validation, XSETBV SDM validation + host/guest XCR0 isolation, no per-exit TSC accumulation.

### Registry spoof (usermode)
- All values from the single session identity; repeated spoof is idempotent for disks/MACs; `ComputerHardwareId` derived from the UUID; `BIOSVersion` kept `REG_MULTI_SZ`; no licensing blobs touched; `HardwareConfig` / `MountDevices` / event logs / Amcache / USN / BAM / Prefetch untouched.

### Game Cleaners
Targeted user-profile/cache cleanup only. Cleaners never stop or delete anticheat services/drivers, never wipe shared vendor trees or saves; shared Unity keys are untouched.
- General — `%LOCALAPPDATA%\Temp` resolved via known folder (not env vars), Recent, CrashDumps, browser caches, RunMRU/TypedPaths
- Steam — logs, htmlcache, appcache, local Steam cache (userdata kept)
- Apex, COD, EFT, Fortnite, PUBG, Roblox, Rob Run, Rainbow Six Siege, Rust, FiveM
- FiveM: FiveM/RedM process stop (incl. build-named GTAProcess), `data\cache`, `server-cache`, `server-cache-priv`, `nui-storage`, logs/crashes, `caches.xml`, CitizenFX user config (`fivem.cfg`, `gta5_settings.xml`). Keeps `game-storage`, `CitizenFX.ini`.

### Other
- Live hardware info display (serials, MAC, machine GUID, board/BIOS)
- Worker thread for cleaner/spoofer work with buttons disabled while busy; the Setup "Disable & Reboot" action still runs its few short commands on the render thread.
- Hypervisor status indicator (CONNECTED (AMD SVM / Intel VT-x) / NO DRIVER)

## Game Compatibility

| Game | Anti-Cheat | Status | Notes |
|------|-----------|--------|-------|
| Apex Legends | EAC + Javelin | Supported | Fingerprints SMBIOS, disk, MAC, GPU, MachineGuid |
| Fortnite | EAC | Supported | Fuzzy composite matching across all HW identifiers |
| Rob Run | EAC EOS | Supported | Cleaner removes Rob Run user data only; AC services untouched |
| Rust | EAC | Supported | Cross-references firmware with boot state, checks EDID/USB |
| Escape from Tarkov | BattlEye + BSG | Supported | BSG planning TPM 2.0/HVCI requirement (not yet enforced) |
| PUBG | BattlEye + Zakynthos | Supported | Dual AC — BattlEye kernel + Krafton in-house telemetry |
| R6 Siege | BattlEye + ShieldGuard | Partial | HVCI required for **Legend Division only** — standard ranked works |
| Call of Duty | Ricochet (kernel) | Partial | TPM 2.0 + Azure Attestation — failed = restricted playlists, not blocked |
| Roblox | Hyperion (Byfron) | Partial | Usermode anti-tamper — may crash if VM environment detected |
| FiveM / RedM | Adhesive (Cfx.re) | Partial | In-process AC — spoof + clean only, never inject/suspend/patch. Cleaner wipes FiveM caches only |

> **Valorant is NOT supported.** Vanguard requires HVCI/VBS which prevents the Type-1 hypervisor from loading.

> **TPM 2.0 Attestation:** Games using TPM attestation (COD Ricochet, EFT planned) check hardware-burned Endorsement Keys that cannot be spoofed from software. Failing attestation restricts matchmaking but does not block play entirely.

## Requirements

- AMD CPU with SVM + NPT (`hh2hv.sys`) or Intel VT-x with EPT (`hh2vi.sys`)
- The matching hypervisor driver loaded before launching hh2spoofer
- Windows 10/11
- Visual Studio 2022 + WDK (WindowsKernelModeDriver10.0), CMake 3.16+, Git

## Build

```
setup.bat
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
msbuild ..\..\driver\hv\hh2hv.vcxproj  /p:Configuration=Release /p:Platform=x64
msbuild ..\..\driver\hvi\hh2vi.vcxproj /p:Configuration=NT      /p:Platform=x64
```
- usermode: `build\Release\hh2spoofer.exe` (embedded manifest `requireAdministrator`, ImGui pinned `v1.91.8`)
- AMD driver: `driver\hv\x64\Release\hh2hv.sys`
- Intel driver: `driver\hvi\x64\NT\hh2vi.sys`
- Drivers are built unsigned (`SignMode Off`); sign them or load with kdmapper/KDU.

## Usage

1. Put hh2hv.sys (AMD) or hh2vi.sys (Intel) next to hh2spoofer.exe, then click Load Driver (kdmapper) on the SETUP tab - the bundled kdmapper maps it
2. Launch `hh2spoofer.exe`
3. Status shows **CONNECTED** when the HV is detected
4. Check the items you want to spoof, click **Spoof Selected**
5. Use game cleaners as needed
6. **Unspoof All** clears HV state and restores registry from the encrypted backup

## Project Structure

```
hh2spoofer/
  CMakeLists.txt
  setup.bat
  kdmapper/                # kdmapper sources (TheCruZ/kdmapper), compiled into the exe
  src/                     main / gui / spoofer / cleaner / hvbridge / utils / hvloader (kdmapper wrapper)
  driver/
    svm_anti_detect.*      AMD SVM anti-detection module (WDK)
    vmx_anti_detect.*      Intel VT-x anti-detection module (WDK)
    hv/                    AMD hypervisor driver (memhv base, hh2hv.sys)
    hvi/                   Intel hypervisor driver (SimpleVisor base, hh2vi.sys)
```

## Communication Protocol

Hypercall (VMMCALL on AMD, VMCALL on Intel) from the usermode stub:
- RCX = magic (`0xfeed3`), RDX = command, R8/R9 = args, result in RAX; commands 100–102/106 require the magic
- 1 CheckPresence (returns `0xdead`), 3 GetDirectoryBase (returns the caller's current CR3 from the guest CR3 field — VMCS `GUEST_CR3` / VMCB `StateSaveArea.Cr3`, page aligned), 4 CopyProcessMemory (AMD), 5 ProtectSelf (AMD)
- 100 SpoofSMBIOS, 101 SpoofDiskSerial, 102 SpoofMAC (queue a scan+shadow request, return Success; payload sizes 336 / 260 / 16 bytes), 106 UnspoofAll (removes all shadows, cancels in-flight scans), 103–105/107 physical helpers/status not implemented (`0xFFFF`)

## Notes

- **Test on a VM before use on real hardware**
- Requires administrator privileges (UAC elevation on launch)
- Backup is DPAPI-encrypted (`%LOCALAPPDATA%\Microsoft\Windows\Caches\cache.bin`), cleared only on a fully successful unspoof

## License

This project is provided as-is for educational and research purposes.
