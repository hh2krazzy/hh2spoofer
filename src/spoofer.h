#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
struct HWInfo {
    std::string computer_name;
    std::string machine_guid;
    std::string product_id;
    std::string install_date;
    std::string mac_address;
    std::string bios_vendor;
    std::string bios_version;
    std::string system_manufacturer;
    std::string system_product;
    std::string baseboard_manufacturer;
    std::string baseboard_product;
    std::string smbios_uuid;
    std::vector<std::string> disk_serials;
};
struct HWIdentity {
    bool valid = false;
    std::string sys_mfg;
    std::string sys_product;
    std::string sys_serial;
    std::string sys_version;
    std::string sys_sku;
    std::string sys_family;
    std::string board_mfg;
    std::string board_product;
    std::string board_serial;
    std::string chassis_serial;
    std::string bios_vendor;
    std::string bios_version;
    std::string bios_date;
    uint8_t uuid[16] = {};
    std::string hw_guid;
};
class Spoofer {
public:
    bool SpoofMAC();
    bool SpoofBIOS();
    bool SpoofDiskSerials();
    bool SpoofVolumes();
    bool SpoofComputerName();
    bool SpoofRegistryTraces();
    bool SpoofSMBIOS();
    bool SpoofGPU();
    bool SpoofMonitors();
    bool SpoofForensics();
    bool UnspoofAll();
    HWInfo GetHWInfo();
    std::vector<std::string>& GetLog() { return log_; }
    const HWIdentity& Identity();
    std::string NewDiskSerial(const std::string& oldSerial);
    std::string NewMACFor(const std::string& adapterKey, const std::string& adapterDesc);
private:
    std::vector<std::string> log_;
    HWIdentity ident_;
    std::unordered_map<std::string, std::string> disk_map_;
    std::unordered_set<std::string> disk_generated_;
    std::unordered_map<std::string, std::string> mac_map_;
    void Log(const std::string& msg);
    bool BackupValue(const char* root_name, const char* subkey, const char* value_name);
    bool BackupValue(HKEY root, const char* subkey, const char* value_name);
    bool PatchSmbiosRegistry(const HWIdentity& id);
};
