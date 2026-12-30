#include "cleaner.h"
#include "utils.h"
#include <windows.h>
#include <cstdio>
#include <vector>
#include <utility>

void Cleaner::Log(const std::string& msg) {
    log_.push_back(msg);
}

int Cleaner::CleanDir(const std::string& path) {
    std::string expanded = Utils::ExpandEnvPath(path);
    if (!Utils::FileExists(expanded)) return 0;

    // Snapshot entries first — deleting during FindNext leaves enumeration
    // state undefined (may skip or re-report siblings on some filesystems).
    std::vector<std::pair<std::string, DWORD>> entries;
    {
        WIN32_FIND_DATAA fd;
        std::string search = expanded + "\\*";
        HANDLE h = FindFirstFileA(search.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return 0;
        do {
            std::string name = fd.cFileName;
            if (name == "." || name == "..") continue;
            entries.emplace_back(expanded + "\\" + name, fd.dwFileAttributes);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }

    int count = 0;
    for (auto& [full, attrs] : entries) {
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            Utils::DeleteDirRecursive(full);
            count++;
        } else {
            if (Utils::DeleteFileForce(full)) count++;
        }
    }
    return count;
}

int Cleaner::CleanReg(HKEY root, const char* subkey) {
    if (Utils::RegDeleteTree_(root, subkey)) return 1;
    return 0;
}

bool Cleaner::CleanGeneral() {
    Log("[GENERAL] Starting...");
    int total = 0;

    total += CleanDir("%TEMP%");
    total += CleanDir("%LOCALAPPDATA%\\Temp");
    total += CleanDir("%APPDATA%\\Microsoft\\Windows\\Recent");
    total += CleanDir("C:\\Windows\\Prefetch");
    total += CleanDir("C:\\Windows\\Temp");
    CleanDir("%LOCALAPPDATA%\\Microsoft\\Windows\\WebCache");
    CleanDir("%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache");
    CleanDir("%LOCALAPPDATA%\\CrashDumps");
    CleanReg(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
    CleanReg(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths");

    Log("[GENERAL] Complete (" + std::to_string(total) + " items)");
    return true;
}

bool Cleaner::CleanDrivers() {
    Log("[DRIVER] Starting...");

    Utils::DeleteFileForce("C:\\Windows\\INF\\setupapi.dev.log");
    Utils::DeleteFileForce("C:\\Windows\\INF\\setupapi.app.log");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Setup\\PnpLockdownFiles");
    CleanDir("C:\\Windows\\System32\\LogFiles\\setupcln");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\WBEM\\CIMOM");

    Log("[DRIVER] Complete");
    return true;
}

bool Cleaner::CleanSteam() {
    Log("[STEAM] Starting...");

    CleanReg(HKEY_CURRENT_USER, "Software\\Valve\\Steam\\Apps");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "LastGameNameUsed");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "PseudoUUID");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "SteamPID");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Valve\\Steam\\Apps");
    CleanDir("%ProgramFiles(x86)%\\Steam\\logs");
    CleanDir("%ProgramFiles(x86)%\\Steam\\config\\htmlcache");
    CleanDir("%ProgramFiles(x86)%\\Steam\\appcache");
    CleanDir("%ProgramFiles(x86)%\\Steam\\userdata");
    CleanDir("%LOCALAPPDATA%\\Steam");

    Log("[STEAM] Complete");
    return true;
}

bool Cleaner::CleanApex() {
    Log("[APEX] Starting...");

    Utils::KillProcess("EasyAntiCheat");
    Utils::KillProcess("EasyAntiCheat_EOS");

    CleanReg(HKEY_CURRENT_USER, "Software\\Respawn");
    CleanReg(HKEY_CURRENT_USER, "Software\\Electronic Arts");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Electronic Arts");
    CleanDir("%ProgramData%\\Electronic Arts");
    CleanDir("%LOCALAPPDATA%\\Electronic Arts");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat_EOS");
    CleanDir("%ProgramData%\\EasyAntiCheat");
    CleanDir("%ProgramData%\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat_EOS");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat_EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS");

    Utils::StopAndDeleteService("EasyAntiCheat");
    Utils::StopAndDeleteService("EasyAntiCheat_EOS");

    Log("[APEX] Complete");
    return true;
}

bool Cleaner::CleanCOD() {
    Log("[COD] Starting...");

    Utils::KillProcess("RICOCHET");

    CleanReg(HKEY_CURRENT_USER, "Software\\Activision");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Activision");
    CleanReg(HKEY_CURRENT_USER, "Software\\Activision Blizzard");
    CleanDir("%LOCALAPPDATA%\\Activision");
    CleanDir("%ProgramData%\\Activision");
    CleanDir("%LOCALAPPDATA%\\Battle.net");
    CleanReg(HKEY_CURRENT_USER, "Software\\Blizzard Entertainment");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Blizzard Entertainment");
    CleanDir("%ProgramData%\\Battle.net");
    CleanDir("%ProgramData%\\Blizzard Entertainment");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\atvi-hc");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Ricochet");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\atvi-cod");

    Utils::StopAndDeleteService("atvi-hc");
    Utils::StopAndDeleteService("atvi-cod");

    CleanDir("%ProgramData%\\Activision\\Call of Duty");
    CleanDir("%LOCALAPPDATA%\\Activision\\Call of Duty");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography\\Calais\\SecureAttestation");

    std::string docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\Call of Duty");
    if (Utils::FileExists(docs)) CleanDir(docs);

    Log("[COD] Complete");
    return true;
}

bool Cleaner::CleanEFT() {
    Log("[EFT] Starting...");

    Utils::KillProcess("BEService");
    Utils::KillProcess("BattlEye");

    CleanReg(HKEY_CURRENT_USER, "Software\\Battlestate Games");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Battlestate Games");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\BattlEye");
    CleanDir("%APPDATA%\\Battlestate Games");
    CleanDir("%LOCALAPPDATA%\\Battlestate Games");
    CleanDir("%TEMP%\\BattlEye");
    CleanDir("%ProgramData%\\BattlEye");
    CleanReg(HKEY_CURRENT_USER, "Software\\BattlEye");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEService");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEDaisy");

    Utils::StopAndDeleteService("BEService");
    Utils::StopAndDeleteService("BEDaisy");

    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Battlestate Games");
    CleanDir("%LOCALAPPDATA%\\BsgLauncher");
    CleanDir("%APPDATA%\\BsgLauncher");

    std::string eft_docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\Escape from Tarkov");
    if (Utils::FileExists(eft_docs)) CleanDir(eft_docs);

    Log("[EFT] Complete");
    return true;
}

bool Cleaner::CleanFortnite() {
    Log("[FN] Starting...");

    Utils::KillProcess("EasyAntiCheat");
    Utils::KillProcess("EasyAntiCheat_EOS");
    Utils::KillProcess("FortniteClient-Win64-Shipping");
    Utils::KillProcess("EpicGamesLauncher");

    CleanReg(HKEY_CURRENT_USER, "Software\\Epic Games");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Epic Games");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EpicGamesLauncher");
    CleanDir("%LOCALAPPDATA%\\FortniteGame");
    CleanDir("%ProgramData%\\Epic");
    CleanDir("%ProgramData%\\EasyAntiCheat");
    CleanDir("%ProgramData%\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat_EOS");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat_EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS");

    Utils::StopAndDeleteService("EasyAntiCheat");
    Utils::StopAndDeleteService("EasyAntiCheat_EOS");

    Log("[FN] Complete");
    return true;
}

bool Cleaner::CleanPUBG() {
    Log("[PUBG] Starting...");

    Utils::KillProcess("BEService");
    Utils::KillProcess("BattlEye");
    Utils::KillProcess("TslGame");
    Utils::KillProcess("zksvc");

    CleanDir("%LOCALAPPDATA%\\TslGame");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\BattlEye");
    CleanDir("%ProgramData%\\BattlEye");
    CleanDir("%TEMP%\\BattlEye");
    CleanReg(HKEY_CURRENT_USER, "Software\\BattlEye");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEService");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEDaisy");
    CleanDir("%LOCALAPPDATA%\\PUBG");

    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Krafton");
    CleanReg(HKEY_CURRENT_USER, "Software\\Krafton");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\zksvc");
    CleanDir("%ProgramData%\\Zakynthos");
    CleanDir("%LOCALAPPDATA%\\Krafton");

    Utils::StopAndDeleteService("BEService");
    Utils::StopAndDeleteService("BEDaisy");
    Utils::StopAndDeleteService("zksvc");

    std::string pubg_steam = Utils::ExpandEnvPath("%ProgramFiles(x86)%\\Steam\\steamapps\\common\\PUBG\\TslGame\\Saved");
    if (Utils::FileExists(pubg_steam)) {
        CleanDir(pubg_steam + "\\Logs");
        CleanDir(pubg_steam + "\\Config");
    }

    Log("[PUBG] Complete");
    return true;
}

bool Cleaner::CleanRoblox() {
    Log("[ROBLOX] Starting...");

    CleanReg(HKEY_CURRENT_USER, "Software\\Roblox");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Roblox");
    CleanReg(HKEY_CURRENT_USER, "Software\\ROBLOX Corporation");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\ROBLOX Corporation");

    CleanDir("%LOCALAPPDATA%\\Roblox");
    CleanDir("%LOCALAPPDATA%\\Roblox\\Versions");
    CleanDir("%APPDATA%\\Roblox");
    CleanDir("%TEMP%\\Roblox");
    CleanDir("%LOCALAPPDATA%\\Packages\\ROBLOXCorporation.ROBLOX_55nm5eh3cm0pr");

    CleanDir("%LOCALAPPDATA%\\Roblox\\logs");
    CleanDir("%LOCALAPPDATA%\\Roblox\\Logs");
    CleanDir("%LOCALAPPDATA%\\Roblox\\Downloads");
    CleanDir("%LOCALAPPDATA%\\Roblox\\http");

    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Roblox\\RobloxStudioBrowser\\roblox.com", "rbxas");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Roblox\\RobloxStudioBrowser\\roblox.com", ".ROBLOSECURITY");

    Utils::DeleteFileForce(Utils::ExpandEnvPath("%LOCALAPPDATA%\\Roblox\\GlobalBasicSettings_13.xml").c_str());
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%LOCALAPPDATA%\\Roblox\\AnalysticsSettings.xml").c_str());
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%LOCALAPPDATA%\\Roblox\\frm.cfg").c_str());

    CleanDir("%LOCALAPPDATA%\\Hyperion");
    CleanDir("%LOCALAPPDATA%\\Byfron");
    CleanDir("%APPDATA%\\Hyperion");
    CleanDir("%ProgramData%\\Hyperion");
    CleanReg(HKEY_CURRENT_USER, "Software\\Hyperion");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Hyperion");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Byfron");

    Log("[ROBLOX] Complete");
    return true;
}

bool Cleaner::CleanRobRun() {
    Log("[ROBRUN] Starting...");

    Utils::KillProcess("EasyAntiCheat");
    Utils::KillProcess("EasyAntiCheat_EOS");
    Utils::KillProcess("EpicOnlineServices");
    Utils::KillProcess("EpicWebHelper");

    Utils::StopAndDeleteService("EasyAntiCheat_EOS");
    Utils::StopAndDeleteService("EasyAntiCheat");
    Utils::StopAndDeleteService("EasyAntiCheat_EOSSys");

    CleanReg(HKEY_CURRENT_USER, "Software\\Kefir\\Rob Run");
    CleanReg(HKEY_CURRENT_USER, "Software\\Kefir");
    CleanReg(HKEY_CURRENT_USER, "Software\\Unity\\UnityGraphicsQuality");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat_EOS");
    CleanReg(HKEY_CURRENT_USER, "Software\\Epic Games\\EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat_EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Epic Games\\EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Epic Games\\EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOSSys");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tpm\\PlatformQuoteKeys\\EacQuoteKey");

    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Unity Technologies\\DeviceId", "DeviceId");
    CleanReg(HKEY_CURRENT_USER, "Software\\Unity Technologies\\Unity\\Player");

    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Kefir");
    CleanDir("%LOCALAPPDATA%\\Kefir");
    CleanDir("%APPDATA%\\Kefir");
    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Unity\\Analytics");
    CleanDir("%LOCALAPPDATA%\\Unity\\Analytics");
    CleanDir("%LOCALAPPDATA%\\Unity\\UnityAnalytics");
    CleanDir("%LOCALAPPDATA%\\Sentry");
    CleanDir("%APPDATA%\\Sentry");
    CleanDir("%ProgramData%\\EasyAntiCheat_EOS");
    CleanDir("%ProgramData%\\EasyAntiCheat");
    CleanDir("%ProgramData%\\Epic");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat");
    CleanDir("%APPDATA%\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EpicOnlineServices");
    CleanDir("%LOCALAPPDATA%\\Epic Online Services");
    CleanDir("C:\\Windows\\System32\\LogFiles\\EasyAntiCheat");

    Log("[ROBRUN] Complete");
    return true;
}

bool Cleaner::CleanSiege() {
    Log("[SIEGE] Starting...");

    Utils::KillProcess("BEService");
    Utils::KillProcess("BattlEye");
    Utils::KillProcess("RainbowSix");

    CleanReg(HKEY_CURRENT_USER, "Software\\Ubisoft");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Ubisoft");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Ubisoft");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\BattlEye");
    CleanReg(HKEY_CURRENT_USER, "Software\\BattlEye");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEService");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BEDaisy");

    Utils::StopAndDeleteService("BEService");
    Utils::StopAndDeleteService("BEDaisy");

    CleanDir("%LOCALAPPDATA%\\Ubisoft Game Launcher");
    CleanDir("%ProgramData%\\Ubisoft");
    CleanDir("%APPDATA%\\Ubisoft");
    CleanDir("%ProgramData%\\BattlEye");
    CleanDir("%TEMP%\\BattlEye");

    std::string r6_docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\My Games\\Rainbow Six - Siege");
    if (Utils::FileExists(r6_docs)) CleanDir(r6_docs);

    CleanDir("%ProgramFiles(x86)%\\Steam\\logs");
    CleanReg(HKEY_CURRENT_USER, "Software\\Valve\\Steam\\Apps");

    Log("[SIEGE] Complete");
    return true;
}

bool Cleaner::CleanRust() {
    Log("[RUST] Starting...");

    Utils::KillProcess("EasyAntiCheat");
    Utils::KillProcess("EasyAntiCheat_EOS");

    CleanReg(HKEY_CURRENT_USER, "Software\\Facepunch Studios LTD");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\Facepunch Studios LTD");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SOFTWARE\\EasyAntiCheat_EOS");
    CleanReg(HKEY_CURRENT_USER, "Software\\EasyAntiCheat_EOS");

    Utils::StopAndDeleteService("EasyAntiCheat");
    Utils::StopAndDeleteService("EasyAntiCheat_EOS");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat");
    CleanReg(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS");

    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Facepunch Studios LTD");
    CleanDir("%LOCALAPPDATA%\\Facepunch Studios LTD");
    CleanDir("%APPDATA%\\Facepunch Studios LTD");
    CleanDir("%ProgramData%\\EasyAntiCheat");
    CleanDir("%ProgramData%\\EasyAntiCheat_EOS");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat");
    CleanDir("%LOCALAPPDATA%\\EasyAntiCheat_EOS");

    CleanDir("%LOCALAPPDATA%\\Unity\\Analytics");
    CleanDir("%LOCALAPPDATA%\\Unity\\UnityAnalytics");
    CleanReg(HKEY_CURRENT_USER, "Software\\Unity\\UnityGraphicsQuality");

    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Unity Technologies\\DeviceId", "DeviceId");
    CleanReg(HKEY_CURRENT_USER, "Software\\Unity Technologies\\Unity\\Player");

    std::string rust_steam = Utils::ExpandEnvPath("%ProgramFiles(x86)%\\Steam\\steamapps\\common\\Rust");
    if (Utils::FileExists(rust_steam)) {
        CleanDir(rust_steam + "\\Logs");
        CleanDir(rust_steam + "\\cfg");
    }

    CleanDir("%ProgramFiles(x86)%\\Steam\\logs");
    CleanReg(HKEY_CURRENT_USER, "Software\\Valve\\Steam\\Apps");

    Log("[RUST] Complete");
    return true;
}
