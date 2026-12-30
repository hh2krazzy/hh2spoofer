#pragma once
#include <string>
#include <vector>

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

private:
    std::vector<std::string> log_;
    void Log(const std::string& msg);
    void BackupValue(const char* root_name, const char* subkey, const char* value_name);
};
