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
    if (expanded.empty() || !Utils::FileExists(expanded)) return 0;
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
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            if (Utils::DeleteDirRecursive(full)) count++;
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
    std::string local = Utils::KnownFolderA(FOLDERID_LocalAppData);
    std::string recent = Utils::KnownFolderA(FOLDERID_Recent);
    if (!local.empty()) {
        total += CleanDir(local + "\\Temp");
        total += CleanDir(local + "\\CrashDumps");
        CleanDir(local + "\\Microsoft\\Windows\\WebCache");
        CleanDir(local + "\\Microsoft\\Windows\\INetCache");
    }
    if (!recent.empty()) total += CleanDir(recent);
    CleanReg(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
    CleanReg(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths");
    Log("[GENERAL] Complete (" + std::to_string(total) + " items)");
    return true;
}
bool Cleaner::CleanSteam() {
    Log("[STEAM] Starting...");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "LastGameNameUsed");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "PseudoUUID");
    Utils::RegDeleteVal(HKEY_CURRENT_USER, "Software\\Valve\\Steam", "SteamPID");
    CleanDir("%ProgramFiles(x86)%\\Steam\\logs");
    CleanDir("%ProgramFiles(x86)%\\Steam\\config\\htmlcache");
    CleanDir("%ProgramFiles(x86)%\\Steam\\appcache");
    CleanDir("%LOCALAPPDATA%\\Steam");
    Log("[STEAM] Complete");
    return true;
}
bool Cleaner::CleanApex() {
    Log("[APEX] Starting...");
    Utils::KillProcess("r5apex");
    CleanDir("%LOCALAPPDATA%\\Respawn");
    CleanDir("%APPDATA%\\Respawn");
    CleanReg(HKEY_CURRENT_USER, "Software\\Respawn");
    Log("[APEX] Complete");
    return true;
}
bool Cleaner::CleanCOD() {
    Log("[COD] Starting...");
    CleanDir("%LOCALAPPDATA%\\Activision\\Call of Duty");
    CleanDir("%ProgramData%\\Activision\\Call of Duty");
    std::string docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\Call of Duty");
    if (Utils::FileExists(docs)) CleanDir(docs);
    Log("[COD] Complete");
    return true;
}
bool Cleaner::CleanEFT() {
    Log("[EFT] Starting...");
    Utils::KillProcess("EscapeFromTarkov");
    CleanDir("%LOCALAPPDATA%\\Battlestate Games");
    CleanDir("%APPDATA%\\Battlestate Games");
    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Battlestate Games");
    CleanReg(HKEY_CURRENT_USER, "Software\\Battlestate Games");
    std::string eft_docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\Escape from Tarkov");
    if (Utils::FileExists(eft_docs)) CleanDir(eft_docs);
    Log("[EFT] Complete");
    return true;
}
bool Cleaner::CleanFortnite() {
    Log("[FN] Starting...");
    Utils::KillProcess("FortniteClient-Win64-Shipping");
    CleanDir("%LOCALAPPDATA%\\FortniteGame");
    Log("[FN] Complete");
    return true;
}
bool Cleaner::CleanPUBG() {
    Log("[PUBG] Starting...");
    Utils::KillProcess("TslGame");
    CleanDir("%LOCALAPPDATA%\\TslGame");
    CleanDir("%LOCALAPPDATA%\\PUBG");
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
    Utils::KillProcess("RobloxPlayerBeta");
    Utils::KillProcess("RobloxStudioBeta");
    CleanDir("%LOCALAPPDATA%\\Roblox\\logs");
    CleanDir("%LOCALAPPDATA%\\Roblox\\Logs");
    CleanDir("%LOCALAPPDATA%\\Roblox\\Downloads");
    CleanDir("%LOCALAPPDATA%\\Roblox\\http");
    CleanDir("%APPDATA%\\Roblox");
    CleanDir("%TEMP%\\Roblox");
    CleanReg(HKEY_CURRENT_USER, "Software\\Roblox");
    Log("[ROBLOX] Complete");
    return true;
}
bool Cleaner::CleanRobRun() {
    Log("[ROBRUN] Starting...");
    Utils::KillProcess("RobRun");
    CleanReg(HKEY_CURRENT_USER, "Software\\Kefir\\Rob Run");
    CleanReg(HKEY_CURRENT_USER, "Software\\Kefir");
    CleanDir("%LOCALAPPDATA%\\Kefir");
    CleanDir("%APPDATA%\\Kefir");
    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Kefir");
    Log("[ROBRUN] Complete");
    return true;
}
bool Cleaner::CleanSiege() {
    Log("[SIEGE] Starting...");
    Utils::KillProcess("RainbowSix");
    std::string r6_docs = Utils::ExpandEnvPath("%USERPROFILE%\\Documents\\My Games\\Rainbow Six - Siege");
    if (Utils::FileExists(r6_docs)) CleanDir(r6_docs);
    Log("[SIEGE] Complete");
    return true;
}
bool Cleaner::CleanRust() {
    Log("[RUST] Starting...");
    Utils::KillProcess("RustClient");
    CleanDir("%USERPROFILE%\\AppData\\LocalLow\\Facepunch Studios LTD");
    CleanDir("%LOCALAPPDATA%\\Facepunch Studios LTD");
    CleanDir("%APPDATA%\\Facepunch Studios LTD");
    CleanDir("%ProgramFiles(x86)%\\Steam\\logs");
    std::string rust_steam = Utils::ExpandEnvPath("%ProgramFiles(x86)%\\Steam\\steamapps\\common\\Rust");
    if (Utils::FileExists(rust_steam)) {
        CleanDir(rust_steam + "\\Logs");
        CleanDir(rust_steam + "\\cfg");
    }
    Log("[RUST] Complete");
    return true;
}
bool Cleaner::CleanFiveM() {
    Log("[FIVEM] Starting...");
    Utils::KillProcess("FiveM*");
    Utils::KillProcess("RedM*");
    const char* data = "%LOCALAPPDATA%\\FiveM\\FiveM.app\\data";
    std::string DATA = Utils::ExpandEnvPath(data);
    if (!DATA.empty() && Utils::FileExists(DATA)) {
        CleanDir(std::string(data) + "\\cache");
        CleanDir(std::string(data) + "\\server-cache");
        CleanDir(std::string(data) + "\\server-cache-priv");
        CleanDir(std::string(data) + "\\nui-storage");
    }
    CleanDir("%LOCALAPPDATA%\\FiveM\\FiveM.app\\logs");
    CleanDir("%LOCALAPPDATA%\\FiveM\\FiveM.app\\crashes");
    CleanDir("%LOCALAPPDATA%\\RedM\\RedM.app\\logs");
    CleanDir("%LOCALAPPDATA%\\RedM\\RedM.app\\crashes");
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%LOCALAPPDATA%\\FiveM\\FiveM.app\\caches.xml"));
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%LOCALAPPDATA%\\RedM\\RedM.app\\caches.xml"));
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%APPDATA%\\CitizenFX\\fivem.cfg"));
    Utils::DeleteFileForce(Utils::ExpandEnvPath("%APPDATA%\\CitizenFX\\gta5_settings.xml"));
    CleanDir("%LOCALAPPDATA%\\CitizenFX");
    Log("[FIVEM] Complete");
    return true;
}
