# hh2spoofer

Hypervisor-based HWID spoofer for gaming. Uses AMD SVM with NPT shadow pages to spoof hardware identifiers at the physical memory level, invisible to kernel-mode anticheats. Built with Dear ImGui + DirectX 11.

> **CREATE A SYSTEM RESTORE POINT BEFORE RUNNING THIS SPOOFER.** This tool writes to critical system registry keys (SMBIOS, disk controllers, network adapters, GPU class, EDID, event logs). If something goes wrong, a restore point lets you roll back without reinstalling Windows.

## How It Works

The spoofer runs on top of an AMD SVM hypervisor. When you click Spoof, it:

1. Issues VMMCALL hypercalls to the hypervisor
2. The HV scans physical memory for your real hardware identifiers
3. Installs NPT (Nested Page Table) shadow pages that remap reads to spoofed data
4. Any kernel or usermode query to those physical pages sees the fake values
5. Registry cleanup runs alongside to cover usermode-level traces

The host OS and all anticheats read the spoofed values directly from hardware — no hooks, no patches, no detectable modifications.

## Features

### NPT Spoofing (Hypervisor)
- **SMBIOS** — serial, UUID, manufacturer, product, board serial, chassis serial
- **Disk Serials** — physical memory pattern scan + NPT shadow remap
- **MAC Address** — physical memory pattern scan + NPT shadow remap
- Cross-core TLB flush via generation counter
- Atomic pool allocators for concurrent VMEXIT safety
- Pre-allocated contiguous memory buffers (no stack overflow in host context)

### Registry Cleanup
Runs after NPT spoof to cover usermode-visible traces:
- MAC Address — registry + adapter disable/enable cycle
- BIOS / SMBIOS — SystemManufacturer, ProductName, BIOSVersion, BIOSReleaseDate, BaseBoardManufacturer, BaseBoardProduct, SystemSerialNumber, BaseBoardSerialNumber, ChassisSerialNumber, SystemVersion, SystemFamily, SystemSKU
- Disk Serials — IDE, SCSI, NVME enum + DEVICEMAP
- Volume IDs / Machine GUID / BuildGUID / MountPoints2
- Computer Name
- Registry Traces — ProductId, InstallDate, SQMClient, HardwareConfig, UserAssist, BitBucket, Dhcpv6DUID, NetworkCards ServiceName, NIC InstallTimeStamp
- SMBIOS UUID + ComputerHardwareId + HardwareConfig
- GPU / VBIOS — PCI display adapter AOCID, HardwareInformation.BiosString in display class + Control\Video, NVIDIA/AMD/Intel shader cache cleanup
- Monitor EDID — serial bytes, descriptor serial strings, checksum recompute, backup/restore
- Forensic Traces — ShimCache (AppCompatCache), BAM/DAM entries, MUICache, Prefetch (.pf), Event Logs (Application, Security, System, Setup, PowerShell)

### Game Cleaners
- General — prefetch, temp, recent, event logs, crash dumps
- Driver traces — setupapi logs
- Steam, Apex Legends, Call of Duty, Escape from Tarkov, Fortnite, PUBG, Roblox, Rob Run, Rainbow Six Siege, Rust
- Rob Run cleaner covers: Kefir registry, Unity DeviceId, EAC EOS services, TPM EacQuoteKey, Sentry, Epic Online Services
- Rust cleaner covers: Facepunch Studios registry, EAC services, Unity DeviceId
- PUBG cleaner covers: BattlEye + Zakynthos (Krafton in-house AC) services and telemetry
- COD cleaner covers: Ricochet kernel driver, Activision services, SecureAttestation data
- EFT cleaner covers: BattlEye, BSG launcher telemetry, Battlestate Games registry + local data

### Other
- Live hardware info display (serials, MAC, volumes, machine GUID)
- Full unspoof — removes NPT shadows + restores registry from backup
- Driver status indicator in GUI (CONNECTED / NO DRIVER)

## Game Compatibility

| Game | Anti-Cheat | Status | Notes |
|------|-----------|--------|-------|
| Apex Legends | EAC + Javelin | Supported | Fingerprints SMBIOS, disk, MAC, GPU, MachineGuid |
| Fortnite | EAC | Supported | Fuzzy composite matching across all HW identifiers |
| Rob Run | EAC EOS | Supported | TPM EacQuoteKey attestation — cleaned by Rob Run cleaner |
| Rust | EAC | Supported | Cross-references firmware with boot state, checks EDID/USB |
| Escape from Tarkov | BattlEye + BSG | Supported | BSG planning TPM 2.0/HVCI requirement (not yet enforced) |
| PUBG | BattlEye + Zakynthos | Supported | Dual AC — BattlEye kernel + Krafton in-house telemetry |
| R6 Siege | BattlEye + ShieldGuard | Partial | HVCI required for **Legend Division only** — standard ranked works |
| Call of Duty | Ricochet (kernel) | Partial | TPM 2.0 + Azure Attestation — failed = restricted playlists, not blocked |
| Roblox | Hyperion (Byfron) | Partial | Usermode anti-tamper — may crash if VM environment detected |

> **Valorant is NOT supported.** Vanguard requires HVCI/VBS which prevents the Type-1 AMD SVM hypervisor from loading. This is a hardware-level incompatibility with no software workaround.

> **TPM 2.0 Attestation:** Games using TPM attestation (COD Ricochet, EFT planned) check hardware-burned Endorsement Keys that cannot be spoofed from software. Failing attestation restricts matchmaking but does not block play entirely.

## Requirements

- AMD CPU with SVM support
- The hypervisor driver loaded before launching hh2spoofer
- Windows 10/11
- Visual Studio 2022, CMake 3.16+, Git (for building)

## Build

```
setup.bat
mkdir build && cd build
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
```

Output: `build\Release\hh2spoofer.exe`

## Usage

1. Load the hypervisor driver
2. Launch `hh2spoofer.exe` (auto-elevates to admin)
3. Status shows **CONNECTED** when the HV is detected
4. Check the items you want to spoof
5. Click **Spoof Selected**
6. Use game cleaners as needed
7. **Unspoof All** removes NPT shadows and restores registry

## Project Structure

```
hh2spoofer/
  CMakeLists.txt
  setup.bat            # fetches Dear ImGui
  src/
    main.cpp           # DX11 window, render loop, UAC elevation
    gui.h / gui.cpp    # ImGui interface, spoof orchestration
    spoofer.h / .cpp   # Registry-level HWID spoofing
    cleaner.h / .cpp   # Game trace cleaners
    hvbridge.h         # Hypervisor communication (VMMCALL + XOR shellcode)
    utils.h            # Random generators, registry helpers, backup system
    app.manifest       # UAC requireAdministrator
    resource.rc        # Version info
```

## Communication Protocol

The GUI communicates with the hypervisor via VMMCALL instruction:
- RCX = magic (`0xfeed3`)
- RDX = command ID (100-107 for spoof operations)
- R8 = pointer to packed data structure
- R9 = caller's CR3 (for reading usermode buffers from host context)

VMMCALL bytes are XOR-encoded at compile time and decoded into RX-only memory at runtime to avoid signature scanning.

## Notes

- **Test on a VM before use on real hardware**
- Requires administrator privileges (UAC auto-elevation on launch)
- The hypervisor driver must be loaded separately before launching
- Backup file saved next to exe for unspoof/restore

## License

This project is provided as-is for educational and research purposes.
