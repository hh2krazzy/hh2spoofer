#include "spoofer.h"
#include "utils.h"
#include <windows.h>
#include <setupapi.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <lm.h>
#include <filesystem>
#include <cstdio>
#include <ctime>
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "netapi32.lib")
void Spoofer::Log(const std::string& msg) {
    log_.push_back(msg);
}
bool Spoofer::BackupValue(HKEY root, const char* subkey, const char* value_name) {
    Utils::BackupEntry e;
    if (!Utils::ReadRegistryValue(root, subkey, value_name, e)) {
        Log(std::string("[BACKUP] read failed: ") + subkey + "\\" + value_name);
        return false;
    }
    if (!Utils::SaveBackup({e})) {
        Log(std::string("[BACKUP] write failed: ") + value_name);
        return false;
    }
    return true;
}
bool Spoofer::BackupValue(const char* root_name, const char* subkey, const char* value_name) {
    HKEY root = Utils::RootFromName(root_name);
    if (!root) return false;
    return BackupValue(root, subkey, value_name);
}
static bool IsVirtualAdapterDesc(const std::string& desc) {
    static const char* kVirtual[] = {
        "virtual", "hyper-v", "vmware", "virtualbox", "tap-", "tap ", "wintun",
        "wireguard", "openvpn", "vpn", "loopback", "wan miniport", "bluetooth",
        "wi-fi direct", "microsoft kernel debug", "hamachi", "zerotier",
        "npcap", "kaspersky", "nordlynx", "tunnel", "pseudo",
    };
    std::string lower = desc;
    for (auto& c : lower) c = (char)tolower((unsigned char)c);
    for (auto k : kVirtual)
        if (lower.find(k) != std::string::npos) return true;
    return false;
}
static bool IsFourDigits(const std::wstring& s) {
    if (s.size() != 4) return false;
    for (wchar_t c : s) if (!iswdigit(c)) return false;
    return true;
}
static std::string GuidFromSmbiosUuid(const uint8_t u[16]) {
    char buf[64];
    snprintf(buf, sizeof(buf),
        "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        (unsigned)(u[0] | (u[1] << 8) | (u[2] << 16) | ((unsigned)u[3] << 24)),
        (unsigned)(u[4] | (u[5] << 8)),
        (unsigned)(u[6] | (u[7] << 8)),
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
}
struct BoardProfile {
    const char* sys_mfg;
    const char* sys_product;
    const char* board_mfg;
    const char* board_product;
    const char* bios_vendor;
    const char* bios_version;
    const char* bios_date;
    const char* family;
    const char* sku;
    const char* rev;
};
static const BoardProfile kBoards[] = {
    {"ASUS", "PRIME B550-PLUS", "ASUSTeK COMPUTER INC.", "PRIME B550-PLUS",
     "American Megatrends Inc.", "3607", "03/18/2024", "PRIME", "SKU", "Rev 1.0x"},
    {"ASUS", "ROG STRIX B560-F GAMING WIFI", "ASUSTeK COMPUTER INC.", "ROG STRIX B560-F GAMING WIFI",
     "American Megatrends Inc.", "1201", "08/12/2022", "ROG STRIX", "SKU", "Rev 1.0x"},
    {"ASUS", "ROG MAXIMUS Z790 HERO", "ASUSTeK COMPUTER INC.", "ROG MAXIMUS Z790 HERO",
     "American Megatrends Inc.", "2503", "09/27/2024", "ROG MAXIMUS", "SKU", "Rev 1.0x"},
    {"ASUS", "TUF GAMING B650-PLUS WIFI", "ASUSTeK COMPUTER INC.", "TUF GAMING B650-PLUS WIFI",
     "American Megatrends Inc.", "3057", "06/14/2024", "TUF GAMING", "SKU", "Rev 1.0x"},
    {"Micro-Star International Co., Ltd.", "MS-7C91", "Micro-Star International Co., Ltd.", "MAG B550 TOMAHAWK",
     "American Megatrends International, LLC.", "H.B0", "06/23/2023", "MS-7C91", "SKU", "1.0"},
    {"Micro-Star International Co., Ltd.", "MS-7D32", "Micro-Star International Co., Ltd.", "MAG Z690 TOMAHAWK WIFI",
     "American Megatrends International, LLC.", "H.10", "11/07/2023", "MS-7D32", "SKU", "1.0"},
    {"Micro-Star International Co., Ltd.", "MS-7C95", "Micro-Star International Co., Ltd.", "B550M PRO-VDH WIFI",
     "American Megatrends International, LLC.", "H.E0", "03/11/2024", "MS-7C95", "SKU", "1.0"},
    {"Gigabyte Technology Co., Ltd.", "B550 AORUS PRO AC", "Gigabyte Technology Co., Ltd.", "B550 AORUS PRO AC",
     "American Megatrends International, LLC.", "F16", "07/14/2022", "B550 AORUS PRO AC", "SKU", "Default string"},
    {"Gigabyte Technology Co., Ltd.", "Z790 GAMING X AX", "Gigabyte Technology Co., Ltd.", "Z790 GAMING X AX",
     "American Megatrends International, LLC.", "F9", "12/19/2023", "Z790 GAMING X AX", "SKU", "Default string"},
    {"ASRock", "B550M Pro4", "ASRock", "B550M Pro4",
     "American Megatrends Inc.", "P5.60", "04/10/2023", "B550M Pro4", "SKU", "1.0"},
    {"ASRock", "X670E Steel Legend", "ASRock", "X670E Steel Legend",
     "American Megatrends International, LLC.", "7.02", "05/24/2024", "X670E Steel Legend", "SKU", "1.0"},
    {"ASRock", "B760M Pro RS", "ASRock", "B760M Pro RS",
     "American Megatrends International, LLC.", "12.03", "08/30/2024", "B760M Pro RS", "SKU", "1.0"},
};
const HWIdentity& Spoofer::Identity() {
    if (ident_.valid) return ident_;
    size_t n = sizeof(kBoards) / sizeof(kBoards[0]);
    const BoardProfile& b = kBoards[Utils::RandBelow((uint32_t)n)];
    ident_.sys_mfg = b.sys_mfg;
    ident_.sys_product = b.sys_product;
    ident_.board_mfg = b.board_mfg;
    ident_.board_product = b.board_product;
    ident_.bios_vendor = b.bios_vendor;
    ident_.bios_version = b.bios_version;
    ident_.bios_date = b.bios_date;
    ident_.sys_family = b.family;
    ident_.sys_sku = b.sku;
    ident_.sys_version = b.rev;
    ident_.sys_serial = Utils::RandomAlphaNum(16);
    ident_.board_serial = Utils::RandomAlphaNum(12);
    ident_.chassis_serial = Utils::RandomAlphaNum(12);
    for (int i = 0; i < 16; i++) ident_.uuid[i] = (uint8_t)(Utils::RandByte());
    ident_.uuid[7] = (uint8_t)((ident_.uuid[7] & 0x0F) | 0x40);
    ident_.uuid[8] = (uint8_t)((ident_.uuid[8] & 0x3F) | 0x80);
    ident_.hw_guid = GuidFromSmbiosUuid(ident_.uuid);
    ident_.valid = true;
    return ident_;
}
static std::string NormSerial(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\0') break;
        out += (char)toupper((unsigned char)c);
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    size_t i = 0;
    while (i < out.size() && out[i] == ' ') i++;
    return out.substr(i);
}
std::string Spoofer::NewDiskSerial(const std::string& oldSerial) {
    std::string key = NormSerial(oldSerial);
    auto it = disk_map_.find(key);
    if (it != disk_map_.end()) return it->second;
    std::string nw;
    if (disk_generated_.count(key))
        nw = oldSerial;
    else {
        nw = Utils::VendorDiskSerial(oldSerial);
        disk_generated_.insert(NormSerial(nw));
    }
    disk_map_[key] = nw;
    return nw;
}
std::string Spoofer::NewMACFor(const std::string& adapterKey, const std::string& adapterDesc) {
    auto it = mac_map_.find(adapterKey);
    if (it != mac_map_.end()) return it->second;
    std::vector<uint8_t> mac = Utils::RandomMACForVendor(adapterDesc);
    std::string hex = Utils::MACToHexNoColon(mac.data());
    mac_map_[adapterKey] = hex;
    return hex;
}
bool Spoofer::SpoofMAC() {
    Log("[MAC] Enumerating adapters...");
    const char* base = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    int spoofed = 0;
    std::vector<std::string> spoofed_instances;
    std::vector<std::string> skipped_virtual;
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
        std::string sdesc = desc;
        if (IsVirtualAdapterDesc(sdesc) || sdesc.empty()) {
            if (!sdesc.empty()) skipped_virtual.push_back(sdesc);
            RegCloseKey(hk);
            continue;
        }
        if (!BackupValue(HKEY_LOCAL_MACHINE, subkey, "NetworkAddress")) {
            Log("[MAC] backup failed — skipped adapter " + sdesc);
            RegCloseKey(hk);
            continue;
        }
        char inst[8];
        snprintf(inst, sizeof(inst), "%04d", i);
        std::string new_mac = NewMACFor(std::string("inst") + inst, sdesc);
        if (RegSetValueExA(hk, "NetworkAddress", 0, REG_SZ,
                           (const BYTE*)new_mac.c_str(), (DWORD)new_mac.length() + 1) == ERROR_SUCCESS)
        {
            spoofed_instances.emplace_back(inst);
            char msg[512];
            snprintf(msg, sizeof(msg), "[MAC] %s -> %s", desc, new_mac.c_str());
            Log(msg);
            spoofed++;
        }
        RegCloseKey(hk);
    }
    if (spoofed == 0) {
        Log("[MAC] No physical adapters found");
        return false;
    }
    Log("[MAC] Restarting adapters...");
    struct DevTarget { HDEVINFO devs; SP_DEVINFO_DATA data; };
    HDEVINFO devs = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET, NULL, NULL, DIGCF_PRESENT);
    if (devs != INVALID_HANDLE_VALUE) {
        auto matches = [&](SP_DEVINFO_DATA& di) -> bool {
            char driver[256] = {};
            DWORD dsz = sizeof(driver), dtype = 0;
            if (!SetupDiGetDeviceRegistryPropertyA(devs, &di, SPDRP_DRIVER, &dtype,
                    (PBYTE)driver, dsz, &dsz))
                return false;
            char* slash = strrchr(driver, '\\');
            if (!slash) return false;
            for (auto& inst : spoofed_instances)
                if (inst == (slash + 1)) return true;
            return false;
        };
        std::vector<SP_DEVINFO_DATA> targets;
        SP_DEVINFO_DATA dev = { sizeof(SP_DEVINFO_DATA) };
        for (DWORD i = 0; SetupDiEnumDeviceInfo(devs, i, &dev); i++) {
            if (matches(dev)) targets.push_back(dev);
        }
        auto setState = [&](SP_DEVINFO_DATA& d, DWORD state) -> bool {
            SP_PROPCHANGE_PARAMS pcp = {};
            pcp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
            pcp.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            pcp.StateChange = state;
            pcp.Scope = DICS_FLAG_CONFIGSPECIFIC;
            pcp.HwProfile = 0;
            if (!SetupDiSetClassInstallParamsA(devs, &d, &pcp.ClassInstallHeader, sizeof(pcp)))
                return false;
            return SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs, &d) != FALSE;
        };
        int disabled = 0;
        for (auto& d : targets) {
            if (setState(d, DICS_DISABLE)) disabled++;
        }
        if (disabled) Sleep(1000);
        int enabled = 0, failed_enable = 0;
        for (auto& d : targets) {
            if (setState(d, DICS_ENABLE)) enabled++;
            else failed_enable++;
        }
        if (failed_enable)
            Log("[MAC] WARNING: " + std::to_string(failed_enable) +
                " adapter(s) failed to re-enable — re-enable in Device Manager");
        SetupDiDestroyDeviceInfoList(devs);
    }
    Log("[MAC] Complete (" + std::to_string(spoofed) + " adapters, " +
        std::to_string(skipped_virtual.size()) + " virtual skipped)");
    return true;
}
struct SmbStruct {
    uint8_t type = 0;
    uint16_t handle = 0;
    std::vector<uint8_t> fmt;
    std::vector<std::string> strings;
};
static bool ParseSmbios(const std::vector<uint8_t>& blob, std::vector<SmbStruct>& out)
{
    out.clear();
    if (blob.size() <= 8) return false;
    size_t pos = 8;
    bool sawEnd = false;
    while (pos + 4 <= blob.size()) {
        SmbStruct s;
        s.type = blob[pos];
        uint8_t len = blob[pos + 1];
        if (len < 4 || pos + len > blob.size()) return false;
        s.handle = (uint16_t)(blob[pos + 2] | (blob[pos + 3] << 8));
        s.fmt.assign(blob.begin() + pos, blob.begin() + pos + len);
        size_t sp = pos + len;
        while (sp < blob.size()) {
            if (blob[sp] == 0) {
                sp++;
                if (sp < blob.size() && blob[sp] == 0) sp++;
                break;
            }
            size_t e = sp;
            while (e < blob.size() && blob[e] != 0) e++;
            s.strings.emplace_back((const char*)&blob[sp], e - sp);
            sp = e + 1;
        }
        out.push_back(std::move(s));
        pos = sp;
        if (out.back().type == 127) { sawEnd = true; break; }
    }
    return !out.empty() && (sawEnd || pos == blob.size());
}
static void SmbSetStringByField(SmbStruct& s, size_t field_off, const std::string& val)
{
    if (field_off >= s.fmt.size()) return;
    uint8_t idx = s.fmt[field_off];
    if (idx != 0 && idx <= s.strings.size()) {
        s.strings[idx - 1] = val;
    } else {
        s.strings.push_back(val);
        s.fmt[field_off] = (uint8_t)s.strings.size();
    }
}
static void SmbSetStringOrdinal(SmbStruct& s, size_t ordinal, const std::string& val)
{
    if (ordinal >= 1 && ordinal <= s.strings.size())
        s.strings[ordinal - 1] = val;
}
static std::vector<uint8_t> BuildSmbios(const std::vector<uint8_t>& orig,
                                        const std::vector<SmbStruct>& structs)
{
    std::vector<uint8_t> out(8, 0);
    memcpy(out.data(), orig.data(), 8);
    for (const auto& s : structs) {
        uint8_t len = (uint8_t)std::min<size_t>(s.fmt.size(), 255);
        out.push_back(s.type);
        out.push_back(len);
        out.push_back((uint8_t)(s.handle & 0xFF));
        out.push_back((uint8_t)(s.handle >> 8));
        out.insert(out.end(), s.fmt.begin() + 4, s.fmt.begin() + len);
        for (const auto& str : s.strings) {
            out.insert(out.end(), str.begin(), str.end());
            out.push_back(0);
        }
        out.push_back(0);
        if (s.strings.empty()) out.push_back(0);
    }
    DWORD total = (DWORD)(out.size() - 8);
    out[4] = (uint8_t)(total & 0xFF);
    out[5] = (uint8_t)((total >> 8) & 0xFF);
    out[6] = (uint8_t)((total >> 16) & 0xFF);
    out[7] = (uint8_t)((total >> 24) & 0xFF);
    return out;
}
bool Spoofer::PatchSmbiosRegistry(const HWIdentity& id)
{
    HKEY hSmbios;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
            0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hSmbios) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, dataSz = 0;
    bool ok = false;
    if (RegQueryValueExA(hSmbios, "SMBiosData", NULL, &type, NULL, &dataSz) == ERROR_SUCCESS &&
        type == REG_BINARY && dataSz > 32 && dataSz <= 262144)
    {
        if (!BackupValue(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data", "SMBiosData"))
            return false;
        std::vector<uint8_t> blob(dataSz);
        DWORD got = dataSz;
        if (RegQueryValueExA(hSmbios, "SMBiosData", NULL, NULL, blob.data(), &got) == ERROR_SUCCESS) {
            blob.resize(got);
            std::vector<SmbStruct> structs;
            if (ParseSmbios(blob, structs)) {
                bool patched_any = false;
                for (auto& s : structs) {
                    switch (s.type) {
                    case 0:
                        SmbSetStringByField(s, 0x04, id.bios_vendor);
                        SmbSetStringByField(s, 0x05, id.bios_version);
                        SmbSetStringByField(s, 0x08, id.bios_date);
                        patched_any = true;
                        break;
                    case 1:
                        SmbSetStringByField(s, 0x04, id.sys_mfg);
                        SmbSetStringByField(s, 0x05, id.sys_product);
                        SmbSetStringByField(s, 0x06, id.sys_version);
                        SmbSetStringByField(s, 0x07, id.sys_serial);
                        if (s.fmt.size() >= 0x18) memcpy(&s.fmt[0x08], id.uuid, 16);
                        SmbSetStringByField(s, 0x19, id.sys_sku);
                        SmbSetStringByField(s, 0x1A, id.sys_family);
                        patched_any = true;
                        break;
                    case 2:
                        SmbSetStringByField(s, 0x04, id.board_mfg);
                        SmbSetStringByField(s, 0x05, id.board_product);
                        SmbSetStringByField(s, 0x07, id.board_serial);
                        patched_any = true;
                        break;
                    case 3:
                        SmbSetStringByField(s, 0x06, id.chassis_serial);
                        patched_any = true;
                        break;
                    case 17: {
                        if (s.fmt.size() > 0x19) {
                            SmbSetStringByField(s, 0x18, Utils::RandomHex(8));
                            SmbSetStringByField(s, 0x19, Utils::RandomHex(8));
                            patched_any = true;
                        }
                        break;
                    }
                    default:
                        break;
                    }
                }
                if (patched_any) {
                    auto rebuilt = BuildSmbios(blob, structs);
                    ok = RegSetValueExA(hSmbios, "SMBiosData", 0, REG_BINARY,
                                        rebuilt.data(), (DWORD)rebuilt.size()) == ERROR_SUCCESS;
                }
            }
        }
    }
    RegCloseKey(hSmbios);
    return ok;
}
bool Spoofer::SpoofBIOS() {
    Log("[BIOS] Spoofing...");
    const HWIdentity& id = Identity();
    struct { const char* sub; const char* val; const std::string& data; } entries[] = {
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemManufacturer", id.sys_mfg},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemProductName", id.sys_product},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSVersion", id.bios_version},
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSReleaseDate", id.bios_date},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", id.sys_mfg},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName", id.sys_product},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor", id.bios_vendor},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSReleaseDate", id.bios_date},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardManufacturer", id.board_mfg},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct", id.board_product},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemSerialNumber", id.sys_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardSerialNumber", id.board_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "ChassisSerialNumber", id.chassis_serial},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemVersion", id.sys_version},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemFamily", id.sys_family},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemSKU", id.sys_sku},
    };
    int okc = 0, bfail = 0;
    for (auto& e : entries) {
        if (!BackupValue("HKLM", e.sub, e.val)) { bfail++; continue; }
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE, e.sub, e.val, e.data.c_str()))
            okc++;
    }
    if (bfail) Log("[BIOS] " + std::to_string(bfail) + " value(s) skipped — backup failed");
    if (BackupValue("HKLM", "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion")) {
        if (Utils::RegSetMultiSz1(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS",
                                  "BIOSVersion", id.bios_version.c_str()))
            okc++;
    }
    Log("[BIOS] Set " + std::to_string(okc) + "/" +
        std::to_string(sizeof(entries) / sizeof(entries[0]) + 1) + " values");
    if (PatchSmbiosRegistry(id))
        Log("[BIOS] mssmbios SMBiosData rebuilt from session identity");
    return okc > 0;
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
                if (!dp_serial.empty() && BackupValue(HKEY_LOCAL_MACHINE, dp.c_str(), "SerialNumber")) {
                    std::string new_ser = NewDiskSerial(dp_serial);
                    if (new_ser != dp_serial &&
                        Utils::RegSetStr(HKEY_LOCAL_MACHINE, dp.c_str(), "SerialNumber", new_ser.c_str()))
                        Log("[DISK] Enum " + dp_serial + " -> " + new_ser);
                    spoofed++;
                }
                std::string disk_id = instPath + "\\Device Parameters\\Disk";
                std::string disk_serial = Utils::RegGetStr(HKEY_LOCAL_MACHINE, disk_id.c_str(), "SerialNumber");
                if (!disk_serial.empty() && BackupValue(HKEY_LOCAL_MACHINE, disk_id.c_str(), "SerialNumber")) {
                    std::string new_ser = NewDiskSerial(disk_serial);
                    if (new_ser != disk_serial)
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
                        if (!serial.empty() && BackupValue(HKEY_LOCAL_MACHINE, lunPath.c_str(), "SerialNumber")) {
                            std::string new_ser = NewDiskSerial(serial);
                            if (new_ser != serial &&
                                Utils::RegSetStr(HKEY_LOCAL_MACHINE, lunPath.c_str(), "SerialNumber", new_ser.c_str()))
                                Log("[DISK] SCSI " + serial + " -> " + new_ser);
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
    return spoofed > 0;
}
bool Spoofer::SpoofVolumes() {
    Log("[VOL] Spoofing machine IDs...");
    bool ok = false;
    if (BackupValue("HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid")) {
        std::string new_guid = Utils::RandomGUIDLower();
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", new_guid.c_str())) {
            Log("[VOL] MachineGuid -> " + new_guid);
            ok = true;
        } else Log("[VOL] MachineGuid write failed");
    }
    if (BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildGUID")) {
        std::string build_guid = Utils::RandomGUIDLower();
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildGUID", build_guid.c_str())) {
            Log("[VOL] BuildGUID -> " + build_guid);
            ok = true;
        } else Log("[VOL] BuildGUID write failed");
    }
    Log("[VOL] Complete");
    return ok;
}
bool Spoofer::SpoofComputerName() {
    Log("[NAME] Spoofing...");
    LPWSTR joinName = nullptr;
    NETSETUP_JOIN_STATUS joinStatus = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &joinName, &joinStatus) == NERR_Success) {
        if (joinName) NetApiBufferFree(joinName);
        if (joinStatus != NetSetupUnjoined && joinStatus != NetSetupWorkgroupName) {
            Log("[NAME] Machine is domain/cloud joined — skipped to avoid breaking trust");
            return false;
        }
    }
    std::string new_name = Utils::RandomComputerName();
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname");
    BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname");
    std::wstring wname(new_name.begin(), new_name.end());
    if (!SetComputerNameExW(ComputerNamePhysicalDnsHostname, wname.c_str())) {
        Log("[NAME] SetComputerNameExW failed (" + std::to_string(GetLastError()) + ")");
        return false;
    }
    Log("[NAME] -> " + new_name + " (active after reboot)");
    return true;
}
bool Spoofer::SpoofRegistryTraces() {
    Log("[REG] Spoofing...");
    int okc = 0, skipped = 0;
    if (BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId")) {
        char pid_buf[32];
        snprintf(pid_buf, sizeof(pid_buf), "%05u-%05u-%05u-%c%c%03u",
            (unsigned)Utils::RandBelow(100000), (unsigned)Utils::RandBelow(100000),
            (unsigned)Utils::RandBelow(100000),
            "ABCDEFGHJKLMNPQRSTUVWXYZ"[Utils::RandBelow(24)],
            "ABCDEFGHJKLMNPQRSTUVWXYZ"[Utils::RandBelow(24)],
            (unsigned)Utils::RandBelow(1000));
        std::string pid = pid_buf;
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId", pid.c_str())) {
            Log("[REG] ProductId -> " + pid);
            okc++;
        }
    } else skipped++;
    if (BackupValue("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate")) {
        time_t now = time(nullptr);
        DWORD install_date = (DWORD)(now - (30 + (time_t)Utils::RandBelow(570)) * 86400);
        if (Utils::RegSetDword(HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate", install_date)) {
            Log("[REG] InstallDate -> " + std::to_string(install_date));
            okc++;
        }
    } else skipped++;
    if (BackupValue("HKLM", "SOFTWARE\\Microsoft\\SQMClient", "MachineId")) {
        std::string sqm_id = Utils::RandomGUID();
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\SQMClient", "MachineId", sqm_id.c_str())) {
            Log("[REG] SQMClient -> " + sqm_id);
            okc++;
        }
    } else skipped++;
    if (BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid")) {
        std::string hw_profile = Utils::RandomGUID();
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", hw_profile.c_str())) {
            Log("[REG] HwProfileGuid -> " + hw_profile);
            okc++;
        }
    } else skipped++;
    {
        HKEY hDuid;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", 0,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hDuid) == ERROR_SUCCESS) {
            uint8_t llmac[6] = {};
            bool haveMac = false;
            PIP_ADAPTER_INFO adapters = NULL;
            ULONG buflen = 0;
            DWORD ga = GetAdaptersInfo(NULL, &buflen);
            if (ga == ERROR_BUFFER_OVERFLOW && buflen > 0) {
                adapters = (PIP_ADAPTER_INFO)malloc(buflen);
                if (adapters && GetAdaptersInfo(adapters, &buflen) == ERROR_SUCCESS) {
                    for (PIP_ADAPTER_INFO a = adapters; a; a = a->Next) {
                        if (a->AddressLength != 6) continue;
                        if (a->Type == MIB_IF_TYPE_LOOPBACK) continue;
                        if (IsVirtualAdapterDesc(a->Description)) continue;
                        bool zero = true;
                        for (int k = 0; k < 6; k++) if (a->Address[k]) { zero = false; break; }
                        if (zero) continue;
                        memcpy(llmac, a->Address, 6);
                        haveMac = true;
                        break;
                    }
                }
                free(adapters);
            }
            if (haveMac &&
                BackupValue(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", "Dhcpv6DUID")) {
                std::vector<uint8_t> duid(14, 0);
                duid[0] = 0x00; duid[1] = 0x01;
                duid[2] = 0x00; duid[3] = 0x01;
                uint32_t secs = (uint32_t)(time(nullptr) - 946684800);
                duid[4] = (uint8_t)(secs >> 24);
                duid[5] = (uint8_t)(secs >> 16);
                duid[6] = (uint8_t)(secs >> 8);
                duid[7] = (uint8_t)(secs);
                memcpy(&duid[8], llmac, 6);
                if (RegSetValueExA(hDuid, "Dhcpv6DUID", 0, REG_BINARY, duid.data(), (DWORD)duid.size()) == ERROR_SUCCESS) {
                    Log("[REG] Dhcpv6DUID -> DUID-LLT (14 bytes)");
                    okc++;
                } else Log("[REG] Dhcpv6DUID write failed");
            } else {
                Log("[REG] Dhcpv6DUID skipped (no physical MAC)");
                skipped++;
            }
            RegCloseKey(hDuid);
        }
    }
    if (skipped) Log("[REG] Complete (" + std::to_string(okc) + " set, " +
                     std::to_string(skipped) + " skipped)");
    else Log("[REG] Complete");
    return okc > 0;
}
bool Spoofer::SpoofSMBIOS() {
    Log("[UUID] Spoofing...");
    const HWIdentity& id = Identity();
    int okc = 0;
    if (BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareId")) {
        if (Utils::RegSetStr(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareId", id.hw_guid.c_str())) {
            Log("[UUID] ComputerHardwareId -> " + id.hw_guid + " (derived from SMBIOS UUID)");
            okc++;
        }
    }
    if (BackupValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "ComputerHardwareIds")) {
        std::string multi;
        multi += id.hw_guid; multi += '\0';
        multi += '\0';
        HKEY hMulti;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", 0,
                KEY_SET_VALUE | KEY_WOW64_64KEY, &hMulti) == ERROR_SUCCESS) {
            if (RegSetValueExA(hMulti, "ComputerHardwareIds", 0, REG_MULTI_SZ,
                    (const BYTE*)multi.c_str(), (DWORD)multi.size()) == ERROR_SUCCESS) {
                Log("[UUID] ComputerHardwareIds (multi) set");
                okc++;
            }
            RegCloseKey(hMulti);
        }
    }
    if (BackupValue("HKLM", "HARDWARE\\DESCRIPTION\\System", "SystemBiosVersion")) {
        HKEY hBiosVer;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System", 0,
                KEY_SET_VALUE | KEY_WOW64_64KEY, &hBiosVer) == ERROR_SUCCESS) {
            std::string multi_bv;
            multi_bv += id.bios_vendor;  multi_bv += '\0';
            multi_bv += id.bios_version; multi_bv += '\0';
            multi_bv += id.bios_date;    multi_bv += '\0';
            multi_bv += '\0';
            if (RegSetValueExA(hBiosVer, "SystemBiosVersion", 0, REG_MULTI_SZ,
                    (const BYTE*)multi_bv.c_str(), (DWORD)multi_bv.size()) == ERROR_SUCCESS) {
                Log("[UUID] SystemBiosVersion synced");
                okc++;
            }
            RegCloseKey(hBiosVer);
        }
    }
    Log("[UUID] HardwareConfig left unchanged");
    Log("[UUID] Complete");
    return okc > 0;
}
static std::wstring MakeVbiosString(const std::wstring& desc) {
    std::wstring lower = desc;
    for (auto& c : lower) c = towlower(c);
    wchar_t buf[96];
    if (lower.find(L"nvidia") != std::wstring::npos || lower.find(L"geforce") != std::wstring::npos ||
        lower.find(L"quadro") != std::wstring::npos || lower.find(L"rtx") != std::wstring::npos) {
        swprintf_s(buf, L"Version %02u.%02u.%02u.%02u.%02X",
            90 + Utils::RandBelow(8), Utils::RandBelow(100), Utils::RandBelow(100),
            Utils::RandBelow(100), (unsigned)Utils::RandBelow(256));
        return buf;
    }
    if (lower.find(L"amd") != std::wstring::npos || lower.find(L"radeon") != std::wstring::npos) {
        swprintf_s(buf, L"113-RA%04u%04u-%03u",
            1000 + Utils::RandBelow(9000), Utils::RandBelow(10000), Utils::RandBelow(1000));
        return buf;
    }
    if (lower.find(L"intel") != std::wstring::npos) {
        swprintf_s(buf, L"Version %04u", 1000 + Utils::RandBelow(9000));
        return buf;
    }
    swprintf_s(buf, L"Version %02u.%02u.%02u.%02u.%02X",
        80 + Utils::RandBelow(10), Utils::RandBelow(100), Utils::RandBelow(100),
        Utils::RandBelow(100), (unsigned)Utils::RandBelow(256));
    return buf;
}
bool Spoofer::SpoofGPU() {
    Log("[GPU] Spoofing...");
    namespace fs = std::filesystem;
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
    auto get_driver_desc = [](const std::wstring& key) -> std::wstring {
        for (const wchar_t* name : { L"DriverDesc", L"DeviceDesc" }) {
            HKEY hk = nullptr;
            wchar_t desc[256] = {};
            DWORD sz = sizeof(desc), type = 0;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                continue;
            LSTATUS st = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)desc, &sz);
            RegCloseKey(hk);
            if (st == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && desc[0])
                return desc;
        }
        return L"";
    };
    auto u32 = []() -> uint32_t {
        uint32_t v = 0;
        BCryptGenRandom(nullptr, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return v;
    };
    const std::wstring pci_root = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
    int display_count = 0, aocid_rotated = 0;
    for (auto& dev : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root)) {
        for (auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev)) {
            std::wstring key = pci_root + L"\\" + dev + L"\\" + inst;
            if (!is_display_instance(key)) continue;
            display_count++;
        }
    }
    for (auto& dev : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root)) {
        for (auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev)) {
            std::wstring key = pci_root + L"\\" + dev + L"\\" + inst;
            if (!is_display_instance(key)) continue;
            std::wstring dp = key + L"\\" + L"Device Parameters";
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                continue;
            DWORD type = 0, sz = sizeof(DWORD);
            if (RegQueryValueExW(hk, L"AOCID", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS &&
                type == REG_DWORD && sz == sizeof(DWORD)) {
                char sub_ansi[1024] = {};
                if (WideCharToMultiByte(CP_ACP, 0, dp.c_str(), -1, sub_ansi, sizeof(sub_ansi), nullptr, nullptr) > 0 &&
                    BackupValue(HKEY_LOCAL_MACHINE, sub_ansi, "AOCID")) {
                    DWORD aocid = u32();
                    if (RegSetValueExW(hk, L"AOCID", 0, REG_DWORD, (BYTE*)&aocid, sizeof(aocid)) == ERROR_SUCCESS)
                        aocid_rotated++;
                }
            }
            RegCloseKey(hk);
        }
    }
    Log("[GPU] PCI display adapters: " + std::to_string(display_count) + ", AOCID rotated: " +
        std::to_string(aocid_rotated));
    std::vector<std::pair<std::wstring, std::wstring>> vbios_cache;
    auto vbios_for = [&](const std::wstring& desc) -> std::wstring {
        for (auto& kv : vbios_cache)
            if (kv.first == desc) return kv.second;
        std::wstring v = MakeVbiosString(desc);
        vbios_cache.emplace_back(desc, v);
        return v;
    };
    int bios_spoofed = 0;
    const std::wstring disp_class = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for (auto& sub : enum_subkeys(HKEY_LOCAL_MACHINE, disp_class)) {
        if (!IsFourDigits(sub)) continue;
        std::wstring full = disp_class + L"\\" + sub;
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full.c_str(), 0,
                KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;
        DWORD type = 0, sz = 0;
        RegQueryValueExW(hk, L"HardwareInformation.BiosString", nullptr, &type, nullptr, &sz);
        if (sz > 0 && sz <= 1024 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            std::wstring desc = get_driver_desc(full);
            std::wstring vbios = vbios_for(desc);
            char sub_ansi[256] = {};
            if (WideCharToMultiByte(CP_ACP, 0, full.c_str(), -1, sub_ansi, sizeof(sub_ansi), nullptr, nullptr) > 0 &&
                BackupValue(HKEY_LOCAL_MACHINE, sub_ansi, "HardwareInformation.BiosString")) {
                DWORD cb = (DWORD)((vbios.size() + 1) * sizeof(wchar_t));
                if (RegSetValueExW(hk, L"HardwareInformation.BiosString", 0, type,
                        (BYTE*)vbios.c_str(), cb) == ERROR_SUCCESS)
                    bios_spoofed++;
            }
        }
        RegCloseKey(hk);
    }
    const std::wstring video_root = L"SYSTEM\\CurrentControlSet\\Control\\Video";
    for (auto& vid : enum_subkeys(HKEY_LOCAL_MACHINE, video_root)) {
        for (auto& child : enum_subkeys(HKEY_LOCAL_MACHINE, video_root + L"\\" + vid)) {
            if (!IsFourDigits(child)) continue;
            std::wstring full = video_root + L"\\" + vid + L"\\" + child;
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full.c_str(), 0,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                continue;
            DWORD type = 0, sz = 0;
            RegQueryValueExW(hk, L"HardwareInformation.BiosString", nullptr, &type, nullptr, &sz);
            if (sz > 0 && sz <= 1024 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                std::wstring desc = get_driver_desc(full);
                std::wstring vbios = vbios_for(desc);
                char sub_ansi[1024] = {};
                if (WideCharToMultiByte(CP_ACP, 0, full.c_str(), -1, sub_ansi, sizeof(sub_ansi), nullptr, nullptr) > 0 &&
                    BackupValue(HKEY_LOCAL_MACHINE, sub_ansi, "HardwareInformation.BiosString")) {
                    DWORD cb = (DWORD)((vbios.size() + 1) * sizeof(wchar_t));
                    if (RegSetValueExW(hk, L"HardwareInformation.BiosString", 0, type,
                            (BYTE*)vbios.c_str(), cb) == ERROR_SUCCESS)
                        bios_spoofed++;
                }
            }
            RegCloseKey(hk);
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
    Log("[GPU] Vendor caches cleaned");
    Log("[GPU] Complete");
    return (aocid_rotated > 0 || bios_spoofed > 0 || display_count > 0);
}
bool Spoofer::SpoofMonitors() {
    Log("[MON] Spoofing EDID serials...");
    int patched = 0;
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
            if (RegQueryValueExW(hDP, L"EDID", nullptr, &type, edid.data(), &sz) != ERROR_SUCCESS) {
                RegCloseKey(hDP);
                continue;
            }
            edid.resize(sz);
            if (sz < 128 || sz > 1024 || (sz % 128) != 0) {
                RegCloseKey(hDP);
                continue;
            }
            if (edid[0] != 0x00 || edid[1] != 0xFF || edid[2] != 0xFF || edid[3] != 0xFF ||
                edid[4] != 0xFF || edid[5] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00) {
                RegCloseKey(hDP);
                continue;
            }
            uint8_t sum = 0;
            for (int i = 0; i < 128; i++) sum += edid[i];
            if (sum != 0) { RegCloseKey(hDP); continue; }
            uint32_t serial = Utils::Rand32();
            if (serial == 0) serial = 0x5A5A1234;
            edid[12] = (uint8_t)(serial);
            edid[13] = (uint8_t)(serial >> 8);
            edid[14] = (uint8_t)(serial >> 16);
            edid[15] = (uint8_t)(serial >> 24);
            char sn[14] = {};
            snprintf(sn, sizeof(sn), "%08X%04X",
                     (unsigned)serial, (unsigned)(Utils::Rand32() & 0xFFFF));
            for (size_t off = 54; off + 18 <= 128; off += 18) {
                if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 2] == 0 && edid[off + 3] == 0xFF) {
                    for (int i = 0; i < 12; i++) edid[off + 5 + i] = (uint8_t)sn[i];
                    edid[off + 5 + 12] = 0x0A;
                }
            }
            for (size_t block = 0; block + 128 <= edid.size(); block += 128) {
                uint8_t s = 0;
                for (size_t i = 0; i < 127; i++) s += edid[block + i];
                edid[block + 127] = (uint8_t)(256 - s);
            }
            char dp_ansi[512] = {};
            if (WideCharToMultiByte(CP_ACP, 0, dp.c_str(), -1, dp_ansi, sizeof(dp_ansi), nullptr, nullptr) > 0 &&
                BackupValue(HKEY_LOCAL_MACHINE, dp_ansi, "EDID")) {
                if (RegSetValueExW(hDP, L"EDID", 0, REG_BINARY, edid.data(), (DWORD)edid.size()) == ERROR_SUCCESS)
                    patched++;
            }
            RegCloseKey(hDP);
        }
        RegCloseKey(hMon);
    }
    RegCloseKey(hRoot);
    Log("[MON] Patched " + std::to_string(patched) + " monitor(s)");
    return patched > 0;
}
bool Spoofer::SpoofForensics() {
    Log("[CRASH] Cleaning WER / crash dumps...");
    namespace fs = std::filesystem;
    std::error_code ec;
    int removed = 0;
    wchar_t* pd = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd)) && pd) {
        fs::path wer = fs::path(pd) / L"Microsoft" / L"Windows" / L"WER";
        CoTaskMemFree(pd);
        if (fs::remove_all(wer / L"ReportArchive", ec) > 0) removed++;
        if (fs::remove_all(wer / L"ReportQueue", ec) > 0) removed++;
    }
    wchar_t* la = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &la)) && la) {
        fs::path wer_local = fs::path(la) / L"Microsoft" / L"Windows" / L"WER";
        CoTaskMemFree(la);
        if (fs::remove_all(wer_local / L"ReportArchive", ec) > 0) removed++;
        if (fs::remove_all(wer_local / L"ReportQueue", ec) > 0) removed++;
    }
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
        if (fs::remove_all(fs::path(winDir) / L"Minidump", ec) > 0) removed++;
    }
    Log("[CRASH] Complete (" + std::to_string(removed) + " locations cleared)");
    return removed > 0;
}
bool Spoofer::UnspoofAll() {
    Log("[RESTORE] Loading backup...");
    auto entries = Utils::LoadBackup();
    if (entries.empty()) {
        Log("[RESTORE] No backup found");
        return false;
    }
    int restored = 0, failed = 0;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        if (Utils::RestoreRegistryValue(*it)) restored++;
        else {
            failed++;
            Log("[RESTORE] FAILED: " + it->subkey + "\\" + it->value_name);
        }
    }
    Log("[RESTORE] Restored " + std::to_string(restored) + "/" +
        std::to_string(entries.size()) + " values" +
        (failed ? (" (" + std::to_string(failed) + " failed — backup kept)") : ""));
    if (failed == 0) {
        Utils::ClearBackup();
        disk_map_.clear();
        mac_map_.clear();
        ident_ = HWIdentity{};
        return true;
    }
    return false;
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
                for (PIP_ADAPTER_INFO a = adapters; a; a = a->Next) {
                    if (a->AddressLength != 6) continue;
                    bool zero = true;
                    for (int i = 0; i < 6; i++) if (a->Address[i]) { zero = false; break; }
                    if (zero) continue;
                    if (a->Type == MIB_IF_TYPE_LOOPBACK) continue;
                    if (IsVirtualAdapterDesc(a->Description)) continue;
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
    info.bios_version = Utils::RegGetStrAny(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion");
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
