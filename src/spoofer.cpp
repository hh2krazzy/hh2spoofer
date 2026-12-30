#include "spoofer.h"
#include "utils.h"
#include <windows.h>
#include <setupapi.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <filesystem>
#include <cstdio>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "bcrypt.lib")

void Spoofer::Log(const std::string& msg) {
    log_.push_back(msg);
}

void Spoofer::BackupValue(const char* root_name, const char* subkey, const char* value_name) {
    HKEY root = Utils::RootFromName(root_name);
    if (!root) return;

    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return;

    DWORD type = 0, size = 0;
    RegQueryValueExA(hk, value_name, NULL, &type, NULL, &size);
    if (size == 0) { RegCloseKey(hk); return; }

    Utils::BackupEntry e;
    e.root_name = root_name;
    e.subkey = subkey;
    e.value_name = value_name;

    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        char buf[1024] = {};
        DWORD bsz = sizeof(buf);
        RegQueryValueExA(hk, value_name, NULL, NULL, (LPBYTE)buf, &bsz);
        e.data = std::string("SZ:") + buf;
    } else if (type == REG_DWORD) {
        DWORD val = 0;
        DWORD dsz = sizeof(val);
        RegQueryValueExA(hk, value_name, NULL, NULL, (LPBYTE)&val, &dsz);
        e.data = "DWORD:" + std::to_string(val);
    } else {
        RegCloseKey(hk);
        return;
    }

    RegCloseKey(hk);
    Utils::SaveBackup({e});
}

bool Spoofer::SpoofMAC() {
    Log("[MAC] Enumerating adapters...");

    const char* base = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    int spoofed = 0;
    // Remember which class subkeys (e.g. "0001", "0004") we actually wrote,
    // so we only cycle those adapters — not TAPs, WAN miniports, Bluetooth PAN.
    std::vector<std::string> spoofed_instances;

    for (int i = 0; i < 32; i++) {
        char subkey[512];
        snprintf(subkey, sizeof(subkey), "%s\\%04d", base, i);

        HKEY hk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, subkey, 0,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;

        char desc[256] = {};
        DWORD sz = sizeof(desc);
        RegQueryValueExA(hk, "DriverDesc", NULL, NULL, (LPBYTE)desc, &sz);

        DWORD media_type = 0;
        sz = sizeof(media_type);
        RegQueryValueExA(hk, "*PhysicalMediaType", NULL, NULL, (LPBYTE)&media_type, &sz);

        BackupValue("HKLM", subkey, "NetworkAddress");

        std::string new_mac = Utils::RandomMACRaw();
        if (RegSetValueExA(hk, "NetworkAddress", 0, REG_SZ,
                           (const BYTE*)new_mac.c_str(), (DWORD)new_mac.length() + 1) == ERROR_SUCCESS)
        {
            char inst[8];
            snprintf(inst, sizeof(inst), "%04d", i);
            spoofed_instances.emplace_back(inst);

            char msg[512];
            snprintf(msg, sizeof(msg), "[MAC] %s -> %s", desc[0] ? desc : "(adapter)", new_mac.c_str());
            Log(msg);
            spoofed++;
        }
        RegCloseKey(hk);
    }

    if (spoofed == 0) {
        Log("[MAC] No adapters found");
        return false;
    }

    // Restart ONLY the adapters whose registry we touched. Match by SPDRP_DRIVER,
    // which holds the "{classGUID}\NNNN" path tail — we match the "NNNN" suffix.
    Log("[MAC] Restarting adapters...");
    HDEVINFO devs = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET, NULL, NULL, DIGCF_PRESENT);
    if (devs != INVALID_HANDLE_VALUE) {
        auto matches = [&](HDEVINFO d, SP_DEVINFO_DATA& di) -> bool {
            char driver[256] = {};
            DWORD dsz = sizeof(driver), dtype = 0;
            if (!SetupDiGetDeviceRegistryPropertyA(d, &di, SPDRP_DRIVER, &dtype,
                    (PBYTE)driver, dsz, &dsz))
                return false;
            // driver = "{4d36e972-e325-11ce-bfc1-08002be10318}\\NNNN"
            char* slash = strrchr(driver, '\\');
            if (!slash) return false;
            for (auto& inst : spoofed_instances)
                if (inst == (slash + 1)) return true;
            return false;
        };

        SP_DEVINFO_DATA dev = { sizeof(SP_DEVINFO_DATA) };
        for (DWORD i = 0; SetupDiEnumDeviceInfo(devs, i, &dev); i++) {
            if (!matches(devs, dev)) continue;
            SP_PROPCHANGE_PARAMS pcp = {};
            pcp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
            pcp.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            pcp.StateChange = DICS_DISABLE;
            pcp.Scope = DICS_FLAG_CONFIGSPECIFIC;
            pcp.HwProfile = 0;
            SetupDiSetClassInstallParamsA(devs, &dev, &pcp.ClassInstallHeader, sizeof(pcp));
            SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs, &dev);
        }
        Sleep(1000);
        dev.cbSize = sizeof(SP_DEVINFO_DATA);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(devs, i, &dev); i++) {
            if (!matches(devs, dev)) continue;
            SP_PROPCHANGE_PARAMS pcp = {};
            pcp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
            pcp.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            pcp.StateChange = DICS_ENABLE;
            pcp.Scope = DICS_FLAG_CONFIGSPECIFIC;
            pcp.HwProfile = 0;
            SetupDiSetClassInstallParamsA(devs, &dev, &pcp.ClassInstallHeader, sizeof(pcp));
            SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs, &dev);
        }
        SetupDiDestroyDeviceInfoList(devs);
    }
    Log("[MAC] Complete (" + std::to_string(spoofed) + " adapters)");
    return true;
}

bool Spoofer::SpoofBIOS() {
    Log("[BIOS] Spoofing...");

    struct BoardPair { const char* mfg; const char* prod; };
    static const BoardPair boards[] = {
        {"ASUSTeK Computer Inc.", "PRIME B550-PLUS"},
        {"ASUSTeK Computer Inc.", "ROG STRIX B550-F GAMING"},
        {"ASUSTeK Computer Inc.", "TUF GAMING B560M-PLUS"},
        {"ASUSTeK Computer Inc.", "PRIME Z590-A"},
        {"ASUSTeK Computer Inc.", "ProArt B660-CREATOR"},
        {"ASUSTeK Computer Inc.", "ROG MAXIMUS Z790 HERO"},
        {"Micro-Star International Co., Ltd.", "MAG B550 TOMAHAWK"},
        {"Micro-Star International Co., Ltd.", "MAG Z690 TOMAHAWK"},
        {"Gigabyte Technology Co., Ltd.", "B550 AORUS PRO AC"},
        {"Gigabyte Technology Co., Ltd.", "Z690 GAMING X"},
    };
    static const char* products[] = {
        "System Product Name", "All Series", "To Be Filled By O.E.M.",
        "Default string", "INVALID"
    };

    auto& board = boards[Utils::RNG()() % 10];
    std::string board_mfg = board.mfg;
    std::string board_prod = board.prod;
    std::string mfg = board_mfg;
    std::string prod = products[Utils::RNG()() % 5];
    char bios_ver_buf[32];
    snprintf(bios_ver_buf, sizeof(bios_ver_buf), "%d.%02d",
        (int)(Utils::RNG()() % 9 + 1), (int)(Utils::RNG()() % 99));
    std::string bios_ver = bios_ver_buf;
    char bios_date_buf[16];
    snprintf(bios_date_buf, sizeof(bios_date_buf), "%02d/%02d/%04d",
        (int)(Utils::RNG()() % 12 + 1), (int)(Utils::RNG()() % 28 + 1),
        (int)(Utils::RNG()() % 5 + 2019));
    std::string bios_date = bios_date_buf;

    std::string sys_serial = Utils::RandomSerial(16);
    std::string bb_serial = Utils::RandomSerial(12);
    std::string chassis_serial = Utils::RandomSerial(12);
    std::string sys_ver = "Rev " + std::to_string(Utils::RNG()() % 3 + 1) + ".0";
    std::string sys_family = prod;
    std::string sys_sku = Utils::RandomAlphaNum(8);

    struct { const char* sub; const char* val; const std::string& data; } entries[] = {
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemManufacturer", mfg},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemProductName", prod},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSVersion", bios_ver},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSReleaseDate", bios_date},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", mfg},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName", prod},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor", mfg},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion", bios_ver},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSReleaseDate", bios_date},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardManufacturer", board_mfg},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct", board_prod},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemSerialNumber", sys_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardSerialNumber", bb_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "ChassisSerialNumber", chassis_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemVersion", sys_ver},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemFamily", sys_family},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemSKU", sys_sku},
    };

    int ok = 0;
    for (auto& e : entries) {
        BackupValue("HKLM", e.sub, e.val);
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE, e.sub, e.val, e.data.c_str()))
            ok++;
    }

    Log("[BIOS] Set " + std::to_string(ok) + "/" +
        std::to_string(sizeof(entries)/sizeof(entries[0])) + " values");

    HKEY hSmbios;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
            0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hSmbios) == ERROR_SUCCESS) {
        DWORD type = 0, dataSz = 0;
        RegQueryValueExA(hSmbios, "SMBiosData", NULL, &type, NULL, &dataSz);
        if (type == REG_BINARY && dataSz > 32 && dataSz <= 65536) {
            std::vector<uint8_t> smbios(dataSz);
            RegQueryValueExA(hSmbios, "SMBiosData", NULL, NULL, smbios.data(), &dataSz);

            auto patch_smbios_string = [&](uint8_t table_type, int string_idx, const std::string& val) {
                size_t pos = 8;
                while (pos + 4 < smbios.size()) {
                    uint8_t stype = smbios[pos];
                    uint8_t slen = smbios[pos + 1];
                    if (slen < 4 || pos + slen > smbios.size()) break;

                    size_t str_start = pos + slen;
                    int cur = 1;
                    size_t spos = str_start;

                    while (spos < smbios.size()) {
                        if (smbios[spos] == 0) {
                            if (spos + 1 < smbios.size() && smbios[spos + 1] == 0) {
                                spos += 2;
                                break;
                            }
                            cur++;
                            spos++;
                            continue;
                        }
                        if (stype == table_type && cur == string_idx) {
                            size_t old_end = spos;
                            while (old_end < smbios.size() && smbios[old_end] != 0) old_end++;
                            size_t old_len = old_end - spos;
                            size_t new_len = val.size();
                            size_t copy_len = (new_len <= old_len) ? new_len : old_len;
                            memcpy(&smbios[spos], val.c_str(), copy_len);
                            for (size_t f = copy_len; f < old_len; f++)
                                smbios[spos + f] = ' ';
                            return;
                        }
                        spos++;
                    }

                    pos = spos;
                }
            };

            patch_smbios_string(0, 1, mfg);
            patch_smbios_string(0, 2, bios_ver);
            patch_smbios_string(0, 3, bios_date);
            patch_smbios_string(1, 1, mfg);
            patch_smbios_string(1, 2, prod);
            patch_smbios_string(1, 4, sys_serial);
            patch_smbios_string(2, 1, board_mfg);
            patch_smbios_string(2, 2, board_prod);
            patch_smbios_string(2, 4, bb_serial);
            patch_smbios_string(3, 3, chassis_serial);

            /* Patch every occurrence of a specific string in structures of
             * the given table_type. Unlike patch_smbios_string (first match
             * only), this walks all instances — needed for Type 17 which has
             * one structure per DIMM slot. */
            auto patch_all_smbios_string = [&](uint8_t table_type, int string_idx) {
                size_t pos = 8;
                int patched = 0;
                while (pos + 4 < smbios.size()) {
                    uint8_t stype = smbios[pos];
                    uint8_t slen = smbios[pos + 1];
                    if (slen < 4 || pos + slen > smbios.size()) break;

                    size_t str_start = pos + slen;
                    int cur = 1;
                    size_t spos = str_start;

                    while (spos < smbios.size()) {
                        if (smbios[spos] == 0) {
                            if (spos + 1 < smbios.size() && smbios[spos + 1] == 0) {
                                spos += 2;
                                break;
                            }
                            cur++;
                            spos++;
                            continue;
                        }
                        if (stype == table_type && cur == string_idx) {
                            size_t old_end = spos;
                            while (old_end < smbios.size() && smbios[old_end] != 0) old_end++;
                            size_t old_len = old_end - spos;
                            if (old_len > 0 && old_len <= 64) {
                                /* 8-char uppercase hex is the standard vendor
                                 * serial format (Corsair, G.Skill, Crucial).
                                 * Fill short lengths with hex, pad with space. */
                                size_t hex_len = (old_len > 8) ? 8 : old_len;
                                std::string rnd = Utils::RandomHex((int)hex_len);
                                memcpy(&smbios[spos], rnd.c_str(), hex_len);
                                for (size_t f = hex_len; f < old_len; f++)
                                    smbios[spos + f] = ' ';
                                patched++;
                            }
                        }
                        spos++;
                    }

                    pos = spos;
                }
                return patched;
            };

            /* SMBIOS 3.x Type 17 (Memory Device) string table order per DMI spec:
             *   1 = Device Locator, 2 = Bank Locator, 3 = Manufacturer,
             *   4 = Serial Number, 5 = Asset Tag, 6 = Part Number.
             * We only patch Serial Number and Asset Tag — Manufacturer and
             * Part Number are model info (keep real to look authentic). */
            int ram_serials = patch_all_smbios_string(17, 4);
            int ram_assets  = patch_all_smbios_string(17, 5);
            if (ram_serials > 0)
                Log("[BIOS] Spoofed " + std::to_string(ram_serials) + " RAM serial(s)");
            (void)ram_assets;

            RegSetValueExA(hSmbios, "SMBiosData", 0, REG_BINARY,
                smbios.data(), (DWORD)smbios.size());
            Log("[BIOS] mssmbios SMBiosData synced");
        }
        RegCloseKey(hSmbios);
    }

    return ok > 0;
}

bool Spoofer::SpoofDiskSerials() {
    Log("[DISK] Spoofing...");

    int spoofed = 0;
    const char* enum_bases[] = {
        "SYSTEM\\CurrentControlSet\\Enum\\IDE",
        "SYSTEM\\CurrentControlSet\\Enum\\SCSI",
        "SYSTEM\\CurrentControlSet\\Enum\\NVME",
    };

    for (auto base : enum_bases) {
        HKEY hBase;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, base, 0,
                KEY_READ | KEY_WOW64_64KEY, &hBase) != ERROR_SUCCESS)
            continue;

        char diskClass[512];
        for (DWORD i = 0; ; i++) {
            DWORD sz = sizeof(diskClass);
            if (RegEnumKeyExA(hBase, i, diskClass, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;

            std::string classPath = std::string(base) + "\\" + diskClass;
            HKEY hClass;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, classPath.c_str(), 0,
                    KEY_READ | KEY_WOW64_64KEY, &hClass) != ERROR_SUCCESS)
                continue;

            char instance[512];
            for (DWORD j = 0; ; j++) {
                sz = sizeof(instance);
                if (RegEnumKeyExA(hClass, j, instance, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;

                std::string instPath = classPath + "\\" + instance;
                std::string friendly = Utils::RegGetStr(HKEY_LOCAL_MACHINE, instPath.c_str(), "FriendlyName");
                Log("[DISK] Found " + (friendly.empty() ? std::string(instance) : friendly));

                std::string dp = instPath + "\\Device Parameters";
                std::string dp_serial = Utils::RegGetStr(HKEY_LOCAL_MACHINE, dp.c_str(), "SerialNumber");
                if (!dp_serial.empty()) {
                    BackupValue("HKLM", dp.c_str(), "SerialNumber");
                    std::string new_ser = Utils::VendorDiskSerial(dp_serial);
                    Utils::RegSetStr(HKEY_LOCAL_MACHINE, dp.c_str(), "SerialNumber", new_ser.c_str());
                    Log("[DISK] Enum " + dp_serial + " -> " + new_ser);
                    spoofed++;
                }

                std::string disk_id = instPath + "\\Device Parameters\\Disk";
                std::string disk_serial = Utils::RegGetStr(HKEY_LOCAL_MACHINE, disk_id.c_str(), "SerialNumber");
                if (!disk_serial.empty()) {
                    BackupValue("HKLM", disk_id.c_str(), "SerialNumber");
                    std::string new_ser = Utils::VendorDiskSerial(disk_serial);
                    Utils::RegSetStr(HKEY_LOCAL_MACHINE, disk_id.c_str(), "SerialNumber", new_ser.c_str());
                    spoofed++;
                }
            }
            RegCloseKey(hClass);
        }
        RegCloseKey(hBase);
    }

    const char* scsi_base = "HARDWARE\\DEVICEMAP\\Scsi";
    HKEY hScsi;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, scsi_base, 0,
            KEY_READ | KEY_WOW64_64KEY, &hScsi) == ERROR_SUCCESS) {
        char port[256];
        for (DWORD p = 0; ; p++) {
            DWORD sz = sizeof(port);
            if (RegEnumKeyExA(hScsi, p, port, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;

            std::string portPath = std::string(scsi_base) + "\\" + port;
            HKEY hPort;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, portPath.c_str(), 0,
                    KEY_READ | KEY_WOW64_64KEY, &hPort) != ERROR_SUCCESS)
                continue;

            char bus[256];
            for (DWORD b = 0; ; b++) {
                sz = sizeof(bus);
                if (RegEnumKeyExA(hPort, b, bus, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;

                std::string busPath = portPath + "\\" + bus;
                HKEY hBus;
                if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, busPath.c_str(), 0,
                        KEY_READ | KEY_WOW64_64KEY, &hBus) != ERROR_SUCCESS)
                    continue;

                char target[256];
                for (DWORD t = 0; ; t++) {
                    sz = sizeof(target);
                    if (RegEnumKeyExA(hBus, t, target, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                        break;

                    std::string targetPath = busPath + "\\" + target;
                    HKEY hTarget;
                    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, targetPath.c_str(), 0,
                            KEY_READ | KEY_WOW64_64KEY, &hTarget) != ERROR_SUCCESS)
                        continue;

                    char lun[256];
                    for (DWORD l = 0; ; l++) {
                        sz = sizeof(lun);
                        if (RegEnumKeyExA(hTarget, l, lun, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                            break;

                        std::string lunPath = targetPath + "\\" + lun;
                        std::string serial = Utils::RegGetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "SerialNumber");
                        if (!serial.empty()) {
                            BackupValue("HKLM", lunPath.c_str(), "SerialNumber");
                            std::string new_ser = Utils::VendorDiskSerial(serial);
                            Utils::RegSetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "SerialNumber", new_ser.c_str());
                            Log("[DISK] SCSI " + serial + " -> " + new_ser);
                            spoofed++;
                        }

                        std::string ident = Utils::RegGetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "Identifier");
                        if (!ident.empty()) {
                            BackupValue("HKLM", lunPath.c_str(), "Identifier");
                            static const char* vendors[] = {"WDC     ", "SAMSUNG ", "SEAGATE ", "TOSHIBA ", "HGST    ", "KINGSTON"};
                            std::string v = vendors[Utils::RNG()() % 6];
                            std::string m = Utils::RandomAlphaNum(16);
                            std::string fw = Utils::RandomAlphaNum(8);
                            std::string new_id = v + m + " " + fw;
                            Utils::RegSetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "Identifier", new_id.c_str());
                            spoofed++;
                        }
                    }
                    RegCloseKey(hTarget);
                }
                RegCloseKey(hBus);
            }
            RegCloseKey(hPort);
        }
        RegCloseKey(hScsi);
    }

    Log("[DISK] Complete (" + std::to_string(spoofed) + " entries)");
    return true;
}

bool Spoofer::SpoofVolumes() {
    Log("[VOL] Spoofing...");

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
    std::string new_guid = Utils::RandomHexLower(8) + "-" + Utils::RandomHexLower(4) + "-4" +
        Utils::RandomHexLower(3) + "-" +
        std::string(1, "89ab"[std::uniform_int_distribution<int>(0,3)(Utils::RNG())]) +
        Utils::RandomHexLower(3) + "-" + Utils::RandomHexLower(12);
    Utils::RegSetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", new_guid.c_str());
    Log("[VOL] MachineGuid -> " + new_guid);

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "DigitalProductId");
    {
        HKEY hDpid;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hDpid) == ERROR_SUCCESS) {
            {
                DWORD type = 0, sz = 0;
                if (RegQueryValueExA(hDpid, "DigitalProductId", NULL, &type, NULL, &sz) == ERROR_SUCCESS &&
                    type == REG_BINARY && sz >= 8 && sz <= 1024) {
                    std::vector<BYTE> dpid(sz);
                    if (RegQueryValueExA(hDpid, "DigitalProductId", NULL, NULL, dpid.data(), &sz) == ERROR_SUCCESS) {
                        for (DWORD k = 8; k < sz && k < 32; k++)
                            dpid[k] = (BYTE)(Utils::RNG()() & 0xFF);
                        RegSetValueExA(hDpid, "DigitalProductId", 0, REG_BINARY, dpid.data(), sz);
                        Log("[VOL] DigitalProductId randomized");
                    }
                }
            }
            {
                DWORD type = 0, sz = 0;  // RESET — previous query would leave stale values
                if (RegQueryValueExA(hDpid, "DigitalProductId4", NULL, &type, NULL, &sz) == ERROR_SUCCESS &&
                    type == REG_BINARY && sz >= 8 && sz <= 2048) {
                    std::vector<BYTE> dpid4(sz);
                    if (RegQueryValueExA(hDpid, "DigitalProductId4", NULL, NULL, dpid4.data(), &sz) == ERROR_SUCCESS) {
                        for (DWORD k = 8; k < sz && k < 64; k++)
                            dpid4[k] = (BYTE)(Utils::RNG()() & 0xFF);
                        RegSetValueExA(hDpid, "DigitalProductId4", 0, REG_BINARY, dpid4.data(), sz);
                    }
                }
            }
            RegCloseKey(hDpid);
        }
    }

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildGUID");
    std::string build_guid = Utils::RandomHex(8) + "-" + Utils::RandomHex(4) + "-" +
        Utils::RandomHex(4) + "-" + Utils::RandomHex(4) + "-" + Utils::RandomHex(12);
    for (auto& c : build_guid) c = (char)tolower((unsigned char)c);
    Utils::RegSetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildGUID", build_guid.c_str());
    Log("[VOL] BuildGUID -> " + build_guid);

    Utils::RegDeleteTree_(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2");
    Log("[VOL] Cleaned MountPoints2");

    Log("[VOL] Complete");
    return true;
}

bool Spoofer::SpoofComputerName() {
    Log("[NAME] Spoofing...");

    std::string new_name = Utils::RandomComputerName();

    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname");

    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName", new_name.c_str());
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName", new_name.c_str());
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname", new_name.c_str());
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname", new_name.c_str());

    Log("[NAME] -> " + new_name);
    return true;
}

bool Spoofer::SpoofRegistryTraces() {
    Log("[REG] Spoofing...");

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId");
    char pid_buf[32];
    // Win10/11 ProductId is 5-5-5-5 (23 chars with dashes): last group = 2 letters + 3 digits
    snprintf(pid_buf, sizeof(pid_buf), "%05d-%05d-%05d-%c%c%03d",
        (int)(Utils::RNG()() % 100000), (int)(Utils::RNG()() % 100000),
        (int)(Utils::RNG()() % 100000),
        "ABCDEFGHJKLMNPQRSTUVWXYZ"[Utils::RNG()() % 24],
        "ABCDEFGHJKLMNPQRSTUVWXYZ"[Utils::RNG()() % 24],
        (int)(Utils::RNG()() % 1000));
    std::string pid = pid_buf;
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId", pid.c_str());
    Log("[REG] ProductId -> " + pid);

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate");
    DWORD install_date = (DWORD)(Utils::RNG()() % 100000000 + 1600000000);
    Utils::RegSetDword(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate", install_date);
    Log("[REG] InstallDate -> " + std::to_string(install_date));

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\SQMClient", "MachineId");
    std::string sqm_id = Utils::RandomGUID();
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\SQMClient", "MachineId", sqm_id.c_str());
    Log("[REG] SQMClient -> " + sqm_id);

    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid");
    std::string hw_profile = Utils::RandomGUID();
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", hw_profile.c_str());
    Log("[REG] HwProfileGuid -> " + hw_profile);

    Utils::RegDeleteTree_(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\SusClientIdValidation");

    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildLabEx");
    BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "EditionID");

    Utils::RegDeleteTree_(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist");
    Utils::RegDeleteTree_(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume");
    Log("[REG] Cleaned UserAssist + BitBucket");

    for (int i = 0; i < 32; i++) {
        char path[256];
        snprintf(path, sizeof(path),
            "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\%04d", i);
        HKEY hk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            RegDeleteValueA(hk, "InstallTimeStamp");
            RegCloseKey(hk);
        }
        char nc_path[256];
        snprintf(nc_path, sizeof(nc_path),
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\%d", i);
        HKEY hNc;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, nc_path, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hNc) == ERROR_SUCCESS) {
            BackupValue("HKLM", nc_path, "ServiceName");
            std::string svc_guid = Utils::RandomGUID();
            RegSetValueExA(hNc, "ServiceName", 0, REG_SZ,
                (const BYTE*)svc_guid.c_str(), (DWORD)svc_guid.size() + 1);
            RegCloseKey(hNc);
        }
    }
    Log("[REG] Rotated NetworkCards + cleaned InstallTimeStamp");

    HKEY hDuid;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", 0,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hDuid) == ERROR_SUCCESS) {
        DWORD type = 0, sz = 0;
        RegQueryValueExA(hDuid, "Dhcpv6DUID", NULL, &type, NULL, &sz);
        if (type == REG_BINARY && sz >= 14 && sz <= 256) {
            std::vector<BYTE> buf(sz);
            RegQueryValueExA(hDuid, "Dhcpv6DUID", NULL, NULL, buf.data(), &sz);
            buf[0] = 0x00; buf[1] = 0x01;
            buf[2] = 0x00; buf[3] = 0x01;
            for (DWORD k = 4; k < sz; k++)
                buf[k] = (BYTE)(Utils::RNG()() & 0xFF);
            static const BYTE ouis[][3] = {
                {0x00,0xE0,0x4C}, {0xBC,0x5F,0xF4}, {0x00,0x1B,0x21}, {0xA4,0xBB,0x6D}
            };
            auto& oui = ouis[Utils::RNG()() % 4];
            if (sz >= 11) { buf[8] = oui[0]; buf[9] = oui[1]; buf[10] = oui[2]; }
            RegSetValueExA(hDuid, "Dhcpv6DUID", 0, REG_BINARY, buf.data(), sz);
            Log("[REG] Dhcpv6DUID randomized");
        }
        RegCloseKey(hDuid);
    }

    Log("[REG] Complete");
    return true;
}

bool Spoofer::SpoofSMBIOS() {
    Log("[UUID] Spoofing...");

    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareId");
    std::string hw_id = Utils::RandomGUID();
    Utils::RegSetStr(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareId", hw_id.c_str());
    Log("[UUID] ComputerHardwareId -> " + hw_id);

    std::string hw_id2 = Utils::RandomGUID();
    std::string hw_id3 = Utils::RandomGUID();
    std::string multi;
    multi += hw_id;  multi += '\0';
    multi += hw_id2; multi += '\0';
    multi += hw_id3; multi += '\0';
    multi += '\0';
    HKEY hMulti;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", 0,
            KEY_SET_VALUE | KEY_WOW64_64KEY, &hMulti) == ERROR_SUCCESS) {
        RegSetValueExA(hMulti, "ComputerHardwareIds", 0, REG_MULTI_SZ,
            (const BYTE*)multi.c_str(), (DWORD)multi.size());
        RegCloseKey(hMulti);
    }
    Log("[UUID] ComputerHardwareIds (multi) set");

    BackupValue("HKLM", "HARDWARE\\DESCRIPTION\\System", "SystemBiosVersion");
    {
        HKEY hBiosVer;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System", 0,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hBiosVer) == ERROR_SUCCESS) {
            DWORD type = 0, sz = 0;
            RegQueryValueExA(hBiosVer, "SystemBiosVersion", NULL, &type, NULL, &sz);
            if ((type == REG_MULTI_SZ || type == REG_SZ) && sz > 0 && sz < 4096) {
                std::string bv = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion");
                if (bv.empty()) bv = "1.00";
                std::string bd = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSReleaseDate");
                if (bd.empty()) bd = "01/01/2023";
                std::string multi_bv;
                multi_bv += bv; multi_bv += '\0';
                multi_bv += bd; multi_bv += '\0';
                multi_bv += '\0';
                RegSetValueExA(hBiosVer, "SystemBiosVersion", 0, REG_MULTI_SZ,
                    (const BYTE*)multi_bv.c_str(), (DWORD)multi_bv.size());
                Log("[UUID] SystemBiosVersion synced");
            }
            RegCloseKey(hBiosVer);
        }
    }

    const char* cfg_base = "SYSTEM\\HardwareConfig";
    HKEY hCfg;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, cfg_base, 0,
            KEY_READ | KEY_WOW64_64KEY, &hCfg) == ERROR_SUCCESS) {
        std::string last = Utils::RegGetStr(HKEY_LOCAL_MACHINE, cfg_base, "LastConfig");
        if (!last.empty()) {
            BackupValue("HKLM", cfg_base, "LastConfig");
            std::string new_cfg = Utils::RandomGUID();
            Utils::RegSetStr(HKEY_LOCAL_MACHINE, cfg_base, "LastConfig", new_cfg.c_str());
            Log("[UUID] HardwareConfig -> " + new_cfg);

            // Proper MBCS->UTF16 — the GUIDs are ASCII today but byte-copy via
            // wstring(last.begin(),...) is wrong for anything else; use the real API.
            wchar_t wlast[128] = {}, wnew[128] = {};
            MultiByteToWideChar(CP_UTF8, 0, last.c_str(),    -1, wlast, 128);
            MultiByteToWideChar(CP_UTF8, 0, new_cfg.c_str(), -1, wnew,  128);
            LSTATUS rs = RegRenameKey(hCfg, wlast, wnew);
            if (rs != ERROR_SUCCESS)
                Log("[UUID] HardwareConfig subkey rename failed (" + std::to_string(rs) + ")");
        }
        RegCloseKey(hCfg);
    }

    Log("[UUID] Complete");
    return true;
}

bool Spoofer::SpoofGPU() {
    Log("[GPU] Spoofing...");
    namespace fs = std::filesystem;
    int spoofed = 0;

    auto csprng_u32 = []() -> uint32_t {
        uint32_t v = 0;
        BCryptGenRandom(nullptr, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return v;
    };

    auto is_display_instance = [](const std::wstring& key) -> bool {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            return false;
        wchar_t guid[64] = {};
        DWORD sz = sizeof(guid);
        bool ok = RegQueryValueExW(hk, L"ClassGUID", nullptr, nullptr, (LPBYTE)guid, &sz) == ERROR_SUCCESS &&
                  _wcsicmp(guid, L"{4d36e968-e325-11ce-bfc1-08002be10318}") == 0;
        RegCloseKey(hk);
        return ok;
    };

    auto enum_subkeys = [](HKEY root, const std::wstring& sub) -> std::vector<std::wstring> {
        std::vector<std::wstring> out;
        HKEY hk = nullptr;
        if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            return out;
        wchar_t name[256];
        for (DWORD i = 0;; i++) {
            DWORD len = 256;
            if (RegEnumKeyExW(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            out.emplace_back(name, len);
        }
        RegCloseKey(hk);
        return out;
    };

    const std::wstring pci_root = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
    int display_count = 0;
    for (auto& dev : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root))
        for (auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev))
            if (is_display_instance(pci_root + L"\\" + dev + L"\\" + inst))
                display_count++;

    if (display_count > 1) {
        for (auto& dev : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root)) {
            for (auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev)) {
                std::wstring key = pci_root + L"\\" + dev + L"\\" + inst;
                if (!is_display_instance(key)) continue;
                std::wstring dp = key + L"\\Device Parameters";
                HKEY hk = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
                    DWORD aocid = csprng_u32();
                    RegSetValueExW(hk, L"AOCID", 0, REG_DWORD, (BYTE*)&aocid, sizeof(aocid));
                    spoofed++;
                    RegCloseKey(hk);
                }
            }
        }
    }
    Log("[GPU] PCI adapters: " + std::to_string(display_count) + " found, " +
        std::to_string(spoofed) + " AOCID rotated");

    const std::wstring disp_class = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    int bios_spoofed = 0;
    for (auto& sub : enum_subkeys(HKEY_LOCAL_MACHINE, disp_class)) {
        if (sub.size() != 4 || !iswdigit(sub[0])) continue;
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (disp_class + L"\\" + sub).c_str(), 0,
                KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            DWORD type = 0;
            std::vector<BYTE> raw;
            DWORD sz = 0;
            RegQueryValueExW(hk, L"HardwareInformation.BiosString", nullptr, &type, nullptr, &sz);
            if (sz > 0 && sz <= 1024 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                raw.resize(sz);
                RegQueryValueExW(hk, L"HardwareInformation.BiosString", nullptr, &type, raw.data(), &sz);
                wchar_t vbios[96];
                uint32_t maj = 90 + (csprng_u32() % 7);
                uint32_t mn = csprng_u32() % 100;
                swprintf_s(vbios, L"Version %02u.%02u.%02X.%02X.%02X", maj, mn,
                    csprng_u32() % 256, csprng_u32() % 256, csprng_u32() % 256);
                DWORD cb = (DWORD)((wcslen(vbios) + 1) * sizeof(wchar_t));
                if (RegSetValueExW(hk, L"HardwareInformation.BiosString", 0, type, (BYTE*)vbios, cb) == ERROR_SUCCESS)
                    bios_spoofed++;
            }
            RegCloseKey(hk);
        }
    }

    const std::wstring video_root = L"SYSTEM\\CurrentControlSet\\Control\\Video";
    for (auto& vid : enum_subkeys(HKEY_LOCAL_MACHINE, video_root)) {
        for (auto& child : enum_subkeys(HKEY_LOCAL_MACHINE, video_root + L"\\" + vid)) {
            if (child.size() != 4 || !iswdigit(child[0])) continue;
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (video_root + L"\\" + vid + L"\\" + child).c_str(), 0,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
                DWORD type = 0, sz = 0;
                RegQueryValueExW(hk, L"HardwareInformation.BiosString", nullptr, &type, nullptr, &sz);
                if (sz > 0 && sz <= 1024 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    wchar_t vbios[96];
                    uint32_t maj = 90 + (csprng_u32() % 7);
                    uint32_t mn = csprng_u32() % 100;
                    swprintf_s(vbios, L"Version %02u.%02u.%02X.%02X.%02X", maj, mn,
                        csprng_u32() % 256, csprng_u32() % 256, csprng_u32() % 256);
                    DWORD cb = (DWORD)((wcslen(vbios) + 1) * sizeof(wchar_t));
                    RegSetValueExW(hk, L"HardwareInformation.BiosString", 0, type, (BYTE*)vbios, cb);
                    bios_spoofed++;
                }
                RegCloseKey(hk);
            }
        }
    }
    Log("[GPU] VBIOS strings spoofed: " + std::to_string(bios_spoofed));

    std::error_code ec;
    wchar_t* local_app = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app) {
        fs::path la(local_app);
        CoTaskMemFree(local_app);
        fs::remove_all(la / L"NVIDIA" / L"DXCache", ec);
        fs::remove_all(la / L"NVIDIA" / L"GLCache", ec);
        fs::remove_all(la / L"NVIDIA Corporation" / L"NV_Cache", ec);
        fs::remove_all(la / L"AMD" / L"DxCache", ec);
        fs::remove_all(la / L"AMD" / L"GLCache", ec);
        fs::remove_all(la / L"AMD" / L"VkCache", ec);
        fs::remove_all(la / L"Intel" / L"ShaderCache", ec);
    }
    wchar_t* prog_data = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &prog_data)) && prog_data) {
        fs::path pd(prog_data);
        CoTaskMemFree(prog_data);
        fs::remove_all(pd / L"NVIDIA Corporation" / L"NvTelemetry", ec);
        fs::remove_all(pd / L"NVIDIA Corporation" / L"NV_Cache", ec);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\NVIDIA Corporation\\Global\\FTS");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"SOFTWARE\\NVIDIA Corporation\\Global\\DXCache");
    Log("[GPU] Vendor caches cleaned");

    Log("[GPU] Complete");
    return true;
}

bool Spoofer::SpoofMonitors() {
    Log("[MON] Spoofing EDID serials...");
    int patched = 0;

    auto csprng_u32 = []() -> uint32_t {
        uint32_t v = 0;
        BCryptGenRandom(nullptr, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return v;
    };

    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
            0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS) {
        Log("[MON] DISPLAY enum not accessible");
        return false;
    }

    wchar_t mon[256];
    for (DWORD idx = 0;; idx++) {
        DWORD mlen = 256;
        if (RegEnumKeyExW(hRoot, idx, mon, &mlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;

        HKEY hMon = nullptr;
        if (RegOpenKeyExW(hRoot, mon, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) != ERROR_SUCCESS) continue;

        wchar_t inst[256];
        for (DWORD jdx = 0;; jdx++) {
            DWORD ilen = 256;
            if (RegEnumKeyExW(hMon, jdx, inst, &ilen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;

            std::wstring dp = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\") +
                              mon + L"\\" + inst + L"\\Device Parameters";
            HKEY hDP = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0,
                    KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hDP) != ERROR_SUCCESS)
                continue;

            DWORD type = 0, sz = 0;
            RegQueryValueExW(hDP, L"EDID", nullptr, &type, nullptr, &sz);
            if (type != REG_BINARY || sz < 128 || sz > 1024 || (sz % 128) != 0) {
                RegCloseKey(hDP);
                continue;
            }
            std::vector<uint8_t> edid(sz);
            RegQueryValueExW(hDP, L"EDID", nullptr, &type, edid.data(), &sz);

            if (edid[0] != 0x00 || edid[1] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00) {
                RegCloseKey(hDP);
                continue;
            }

            uint8_t sum = 0;
            for (int i = 0; i < 128; i++) sum += edid[i];
            if (sum != 0) { RegCloseKey(hDP); continue; }

            if (edid[12] == 0 && edid[13] == 0 && edid[14] == 0 && edid[15] == 0) {
                RegCloseKey(hDP);
                continue;
            }

            uint32_t r = csprng_u32();
            edid[12] = (uint8_t)(r);
            edid[13] = (uint8_t)(r >> 8);
            edid[14] = (uint8_t)(r >> 16);
            edid[15] = (uint8_t)(r >> 24);

            for (size_t off = 54; off + 18 <= 128; off += 18) {
                if (edid[off] == 0 && edid[off+1] == 0 && edid[off+2] == 0 && edid[off+3] == 0xFF) {
                    static const char alnum[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
                    char sn[14] = {};
                    for (int i = 0; i < 13; i++) sn[i] = alnum[csprng_u32() % 33];
                    for (int i = 0; i < 13; i++) edid[off + 5 + i] = (uint8_t)sn[i];
                    edid[off + 5 + 12] = 0x0A;
                }
            }

            for (size_t block = 0; block + 128 <= edid.size(); block += 128) {
                uint8_t s = 0;
                for (size_t i = 0; i < 127; i++) s += edid[block + i];
                edid[block + 127] = (uint8_t)(256 - s);
            }

            RegSetValueExW(hDP, L"EDID", 0, REG_BINARY, edid.data(), (DWORD)edid.size());
            patched++;

            RegCloseKey(hDP);
        }
        RegCloseKey(hMon);
    }
    RegCloseKey(hRoot);

    Log("[MON] Patched " + std::to_string(patched) + " monitor(s)");
    return true;
}

bool Spoofer::SpoofForensics() {
    Log("[FORENSIC] Cleaning...");

    HKEY hShim;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hShim) == ERROR_SUCCESS) {
        RegDeleteValueA(hShim, "AppCompatCache");
        RegCloseKey(hShim);
        Log("[FORENSIC] ShimCache cleared");
    }

    static const char* bam_roots[] = {
        "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
    };
    int bam_cleaned = 0;
    for (auto root : bam_roots) {
        HKEY hUs = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, root, 0,
                KEY_READ | KEY_WOW64_64KEY, &hUs) != ERROR_SUCCESS) continue;
        char sid[256]; DWORD idx = 0, slen = 256;
        while (RegEnumKeyExA(hUs, idx++, sid, &slen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::string sub_path = std::string(root) + "\\" + sid;
            Utils::RegDeleteTree_(HKEY_LOCAL_MACHINE, sub_path.c_str());
            bam_cleaned++;
            slen = 256;
        }
        RegCloseKey(hUs);
    }
    Log("[FORENSIC] BAM/DAM entries: " + std::to_string(bam_cleaned));

    Utils::RegDeleteTree_(HKEY_CURRENT_USER,
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache");
    Log("[FORENSIC] MUICache cleared");

    std::string prefetch_dir = "C:\\Windows\\Prefetch";
    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA((prefetch_dir + "\\*.pf").c_str(), &fd);
    int pf_del = 0;
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            Utils::DeleteFileForce(prefetch_dir + "\\" + fd.cFileName);
            pf_del++;
        } while (FindNextFileA(hFind, &fd));
        FindClose(hFind);
    }
    Log("[FORENSIC] Prefetch: " + std::to_string(pf_del) + " files");

    static const char* ev_logs[] = { "Application", "Security", "System", "Setup", "Windows PowerShell" };
    for (auto name : ev_logs) {
        HANDLE hLog = OpenEventLogA(nullptr, name);
        if (hLog) { ClearEventLogA(hLog, nullptr); CloseEventLog(hLog); }
    }
    Log("[FORENSIC] Event logs cleared");

    const char* amcache = "C:\\Windows\\appcompat\\Programs\\Amcache.hve";
    if (GetFileAttributesA(amcache) != INVALID_FILE_ATTRIBUTES) {
        wchar_t dst[MAX_PATH];
        swprintf_s(dst, L"C:\\Windows\\appcompat\\Programs\\Amcache_%08X.old",
            (unsigned)Utils::RNG()());
        wchar_t src[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, amcache, -1, src, MAX_PATH);
        if (MoveFileExW(src, dst, MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING))
            Log("[FORENSIC] Amcache.hve scheduled for rotation on reboot");
    }

    int usn_deleted = 0;
    for (char drive = 'C'; drive <= 'Z'; drive++) {
        char vol[8];
        snprintf(vol, sizeof(vol), "\\\\.\\%c:", drive);
        HANDLE hVol = CreateFileA(vol, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hVol == INVALID_HANDLE_VALUE) continue;

        // FSCTL_QUERY_USN_JOURNAL = 0x000900F4
        // FSCTL_DELETE_USN_JOURNAL = 0x000900F8
        struct { DWORDLONG UsnJournalID; LONGLONG FirstUsn; LONGLONG NextUsn;
                 LONGLONG LowestValidUsn; LONGLONG MaxUsn; DWORDLONG MaxSize;
                 DWORDLONG AllocationDelta; } journal = {};
        DWORD ret = 0;
        if (DeviceIoControl(hVol, 0x000900F4 /* FSCTL_QUERY_USN_JOURNAL */,
                            NULL, 0, &journal, sizeof(journal), &ret, NULL))
        {
            struct { DWORDLONG UsnJournalID; DWORD DeleteFlags; } del = {};
            del.UsnJournalID = journal.UsnJournalID;
            del.DeleteFlags = 1 /* USN_DELETE_FLAG_DELETE */;
            if (DeviceIoControl(hVol, 0x000900F8 /* FSCTL_DELETE_USN_JOURNAL */,
                                &del, sizeof(del), NULL, 0, &ret, NULL))
                usn_deleted++;
        }
        CloseHandle(hVol);
    }
    if (usn_deleted > 0)
        Log("[FORENSIC] USN journals deleted on " + std::to_string(usn_deleted) + " volume(s)");

    HKEY hMounted;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hMounted) == ERROR_SUCCESS) {
        char valName[512]; DWORD idx = 0;
        std::vector<std::string> to_delete;
        for (;;) {
            DWORD nlen = sizeof(valName);
            DWORD type = 0;
            if (RegEnumValueA(hMounted, idx++, valName, &nlen, NULL, &type, NULL, NULL) != ERROR_SUCCESS)
                break;
            std::string vn(valName);
            if (vn.find("\\DosDevices\\") == 0 || vn.find("\\??\\Volume") == 0)
                to_delete.push_back(vn);
        }
        for (auto& v : to_delete)
            RegDeleteValueA(hMounted, v.c_str());
        RegCloseKey(hMounted);
        Log("[FORENSIC] MountedDevices: " + std::to_string(to_delete.size()) + " entries cleaned");
    }

    namespace fs = std::filesystem;
    std::error_code ec;
    fs::remove_all("C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive", ec);
    fs::remove_all("C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue", ec);
    wchar_t* la = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &la)) && la) {
        fs::path wer_local = fs::path(la) / L"Microsoft" / L"Windows" / L"WER";
        CoTaskMemFree(la);
        fs::remove_all(wer_local / L"ReportArchive", ec);
        fs::remove_all(wer_local / L"ReportQueue", ec);
    }
    fs::remove_all("C:\\Windows\\LiveKernelReports", ec);
    fs::remove_all("C:\\Windows\\Minidump", ec);
    Log("[FORENSIC] WER archives + crash dumps cleaned");

    Log("[FORENSIC] Complete");
    return true;
}

bool Spoofer::UnspoofAll() {
    Log("[RESTORE] Loading backup...");
    auto entries = Utils::LoadBackup();
    if (entries.empty()) {
        Log("[RESTORE] No backup found");
        return false;
    }

    int restored = 0;
    for (auto& e : entries) {
        HKEY root = Utils::RootFromName(e.root_name);
        if (!root) continue;

        bool ok = false;
        if (e.data.rfind("DWORD:", 0) == 0) {
            DWORD val = 0;
            try {
                val = (DWORD)std::stoul(e.data.substr(6));
            } catch (...) {
                // Corrupted backup entry — skip without crashing the restore
                continue;
            }
            ok = Utils::RegSetDword(root, e.subkey.c_str(), e.value_name.c_str(), val);
        } else {
            std::string val = e.data;
            if (val.rfind("SZ:", 0) == 0) val = val.substr(3);
            ok = Utils::RegSetStr(root, e.subkey.c_str(), e.value_name.c_str(), val.c_str());
        }
        if (ok) restored++;
    }

    Utils::ClearBackup();
    Log("[RESTORE] Restored " + std::to_string(restored) + "/" +
        std::to_string(entries.size()) + " values");
    return true;
}

HWInfo Spoofer::GetHWInfo() {
    HWInfo info;

    char name[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD sz = sizeof(name);
    GetComputerNameA(name, &sz);
    info.computer_name = name;

    info.machine_guid = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
    info.product_id = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId");

    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
            KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        DWORD idate = 0;
        sz = sizeof(idate);
        if (RegQueryValueExA(hk, "InstallDate", NULL, NULL, (LPBYTE)&idate, &sz) == ERROR_SUCCESS)
            info.install_date = std::to_string(idate);
        RegCloseKey(hk);
    }

    {
        PIP_ADAPTER_INFO adapters = NULL;
        ULONG buflen = 0;
        DWORD gaStatus = GetAdaptersInfo(NULL, &buflen);
        if (gaStatus == ERROR_BUFFER_OVERFLOW && buflen > 0) {
            adapters = (PIP_ADAPTER_INFO)malloc(buflen);
            if (adapters && GetAdaptersInfo(adapters, &buflen) == ERROR_SUCCESS) {
                // Walk adapter chain and pick the first physical Ethernet/WiFi
                // with a non-zero MAC — not loopback, not VPN, not tunneling.
                for (PIP_ADAPTER_INFO a = adapters; a; a = a->Next) {
                    if (a->AddressLength != 6) continue;
                    bool zero = true;
                    for (int i = 0; i < 6; i++) if (a->Address[i]) { zero = false; break; }
                    if (zero) continue;
                    if (a->Type == MIB_IF_TYPE_LOOPBACK) continue;
                    char mac[32];
                    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                             a->Address[0], a->Address[1], a->Address[2],
                             a->Address[3], a->Address[4], a->Address[5]);
                    info.mac_address = mac;
                    break;
                }
            }
            free(adapters);
        }
    }

    info.bios_vendor = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor");
    info.bios_version = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion");
    info.system_manufacturer = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer");
    info.system_product = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName");
    info.baseboard_manufacturer = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardManufacturer");
    info.baseboard_product = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct");
    info.smbios_uuid = Utils::RegGetStr(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareId");

    const char* scsi_base = "HARDWARE\\DEVICEMAP\\Scsi";
    HKEY hScsi;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, scsi_base, 0,
            KEY_READ | KEY_WOW64_64KEY, &hScsi) == ERROR_SUCCESS) {
        char port[256];
        for (DWORD p = 0; ; p++) {
            sz = sizeof(port);
            if (RegEnumKeyExA(hScsi, p, port, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            std::string portPath = std::string(scsi_base) + "\\" + port;
            HKEY hPort;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, portPath.c_str(), 0,
                    KEY_READ | KEY_WOW64_64KEY, &hPort) != ERROR_SUCCESS) continue;
            char bus[256];
            for (DWORD b = 0; ; b++) {
                sz = sizeof(bus);
                if (RegEnumKeyExA(hPort, b, bus, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
                std::string busPath = portPath + "\\" + bus;
                HKEY hBus;
                if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, busPath.c_str(), 0,
                        KEY_READ | KEY_WOW64_64KEY, &hBus) != ERROR_SUCCESS) continue;
                char target[256];
                for (DWORD t = 0; ; t++) {
                    sz = sizeof(target);
                    if (RegEnumKeyExA(hBus, t, target, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
                    std::string targetPath = busPath + "\\" + target;
                    HKEY hTarget;
                    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, targetPath.c_str(), 0,
                            KEY_READ | KEY_WOW64_64KEY, &hTarget) != ERROR_SUCCESS) continue;
                    char lun[256];
                    for (DWORD l = 0; ; l++) {
                        sz = sizeof(lun);
                        if (RegEnumKeyExA(hTarget, l, lun, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
                        std::string lunPath = targetPath + "\\" + lun;
                        std::string serial = Utils::RegGetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "SerialNumber");
                        if (!serial.empty()) info.disk_serials.push_back(serial);
                        std::string ident = Utils::RegGetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "Identifier");
                        if (!ident.empty() && serial.empty()) info.disk_serials.push_back(ident);
                    }
                    RegCloseKey(hTarget);
                }
                RegCloseKey(hBus);
            }
            RegCloseKey(hPort);
        }
        RegCloseKey(hScsi);
    }

    return info;
}
