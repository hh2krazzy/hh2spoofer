#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <algorithm>
#include <functional>
#include <shlobj.h>
#include <shellapi.h>

namespace Utils {

inline std::mt19937& RNG() {
    static std::mt19937 rng(std::random_device{}());
    return rng;
}

inline std::string RandomHex(int len) {
    static const char hex[] = "0123456789ABCDEF";
    std::uniform_int_distribution<int> dist(0, 15);
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += hex[dist(RNG())];
    return s;
}

inline std::string RandomHexLower(int len) {
    static const char hex[] = "0123456789abcdef";
    std::uniform_int_distribution<int> dist(0, 15);
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += hex[dist(RNG())];
    return s;
}

inline std::string RandomAlphaNum(int len) {
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::uniform_int_distribution<int> dist(0, 35);
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += chars[dist(RNG())];
    return s;
}

inline std::string RandomMACWithOUI() {
    static const char* ouis[] = {
        "001B21", "3C970E", "48210B", "6805CA", "A4BB6D",
        "00E04C", "BC5FF4", "D8BB2C",
        "001018", "20040F",
        "000E6D", "9C6B00",
        "F0D5BF", "707781",
    };
    std::string mac = ouis[RNG()() % 14];
    mac += RandomHex(6);
    return mac;
}

inline std::string RandomMAC() {
    std::string mac = RandomMACWithOUI();
    std::string formatted;
    for (size_t i = 0; i < mac.size(); i += 2) {
        if (!formatted.empty()) formatted += ":";
        formatted += mac.substr(i, 2);
    }
    return formatted;
}

inline std::string RandomMACRaw() {
    return RandomMACWithOUI();
}

inline std::string RandomGUID() {
    return "{" + RandomHex(8) + "-" + RandomHex(4) + "-4" + RandomHex(3) + "-" +
           std::string(1, "89AB"[std::uniform_int_distribution<int>(0,3)(RNG())]) +
           RandomHex(3) + "-" + RandomHex(12) + "}";
}

inline std::string RandomSerial(int len) {
    return RandomAlphaNum(len);
}

inline std::string VendorDiskSerial(const std::string& existing) {
    std::string upper = existing;
    for (auto& c : upper) c = (char)toupper((unsigned char)c);

    if (upper.find("WD-") == 0) {
        return "WD-" + RandomAlphaNum(12);
    }
    if (upper.find("E823") == 0) {
        return "E823" + RandomHex(12);
    }
    if (upper.find("50026B") == 0) {
        return "50026B" + RandomHex(10);
    }
    if (upper.find("ST") == 0) {
        return "ST" + RandomAlphaNum(6);
    }
    if (upper.find("CT") == 0) {
        return "CT" + RandomHex(12);
    }
    if (upper.find("BTNH") == 0 || upper.find("BTWL") == 0 || upper.find("CVFT") == 0) {
        return upper.substr(0, 4) + RandomHex(12);
    }
    if (upper.size() >= 2 && upper[0] == 'S' && upper[1] != 'T') {
        return "S" + RandomAlphaNum(4) + RandomHex(8);
    }
    if (upper.size() >= 1 && (upper[0] == 'Z' || upper[0] == 'W')) {
        return std::string(1, upper[0]) + RandomAlphaNum(7);
    }

    int slen = (int)existing.size();
    if (slen < 8) slen = 20;
    return RandomAlphaNum(slen);
}

inline std::string RandomComputerName() {
    return "DESKTOP-" + RandomAlphaNum(7);
}

inline bool IsAdmin() {
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY auth = SECURITY_NT_AUTHORITY;
    PSID group = NULL;
    if (AllocateAndInitializeSid(&auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &group)) {
        CheckTokenMembership(NULL, group, &admin);
        FreeSid(group);
    }
    return admin != FALSE;
}

inline void ElevateAndRestart() {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    ShellExecuteA(NULL, "runas", path, NULL, NULL, SW_SHOWNORMAL);
}

inline std::string ExpandEnvPath(const std::string& path) {
    char buf[MAX_PATH];
    ExpandEnvironmentStringsA(path.c_str(), buf, MAX_PATH);
    return buf;
}

inline bool FileExists(const std::string& path) {
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

inline bool DeleteFileForce(const std::string& path) {
    SetFileAttributesA(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileA(path.c_str()) != 0;
}

inline bool DeleteDirRecursive(const std::string& dir) {
    std::string search = dir + "\\*";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    do {
        std::string name = fd.cFileName;
        if (name == "." || name == "..") continue;
        std::string full = dir + "\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            DeleteDirRecursive(full);
        else
            DeleteFileForce(full);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    RemoveDirectoryA(dir.c_str());
    return true;
}

inline bool RegSetStr(HKEY root, const char* subkey, const char* name, const char* value) {
    HKEY hk;
    if (RegCreateKeyExA(root, subkey, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
            NULL, &hk, NULL) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExA(hk, name, 0, REG_SZ, (const BYTE*)value,
                              (DWORD)strlen(value) + 1) == ERROR_SUCCESS;
    RegCloseKey(hk);
    return ok;
}

inline bool RegSetDword(HKEY root, const char* subkey, const char* name, DWORD value) {
    HKEY hk;
    if (RegCreateKeyExA(root, subkey, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
            NULL, &hk, NULL) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExA(hk, name, 0, REG_DWORD, (const BYTE*)&value, 4) == ERROR_SUCCESS;
    RegCloseKey(hk);
    return ok;
}

inline std::string RegGetStr(HKEY root, const char* subkey, const char* name) {
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return "";
    char buf[1024] = {};
    DWORD size = sizeof(buf), type = 0;
    RegQueryValueExA(hk, name, NULL, &type, (LPBYTE)buf, &size);
    RegCloseKey(hk);
    return (type == REG_SZ || type == REG_EXPAND_SZ) ? std::string(buf) : "";
}

inline bool RegDeleteTree_(HKEY root, const char* subkey) {
    return RegDeleteTreeA(root, subkey) == ERROR_SUCCESS;
}

inline bool RegDeleteVal(HKEY root, const char* subkey, const char* name) {
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return false;
    bool ok = RegDeleteValueA(hk, name) == ERROR_SUCCESS;
    RegCloseKey(hk);
    return ok;
}

struct BackupEntry {
    std::string root_name;
    std::string subkey;
    std::string value_name;
    std::string data;
};

inline std::string GetBackupPath() {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    std::string p(path);
    auto pos = p.rfind('\\');
    if (pos != std::string::npos) p = p.substr(0, pos);
    return p + "\\dxcache.bin";
}

inline void SaveBackup(const std::vector<BackupEntry>& entries) {
    std::ofstream f(GetBackupPath(), std::ios::app);
    for (auto& e : entries)
        f << e.root_name << "|" << e.subkey << "|" << e.value_name << "|" << e.data << "\n";
}

inline std::vector<BackupEntry> LoadBackup() {
    std::vector<BackupEntry> entries;
    std::ifstream f(GetBackupPath());
    std::string line;
    while (std::getline(f, line)) {
        BackupEntry e;
        size_t p1 = line.find('|');
        size_t p2 = line.find('|', p1 + 1);
        size_t p3 = line.find('|', p2 + 1);
        if (p1 == std::string::npos || p2 == std::string::npos || p3 == std::string::npos)
            continue;
        e.root_name = line.substr(0, p1);
        e.subkey = line.substr(p1 + 1, p2 - p1 - 1);
        e.value_name = line.substr(p2 + 1, p3 - p2 - 1);
        e.data = line.substr(p3 + 1);
        entries.push_back(e);
    }
    return entries;
}

inline void ClearBackup() {
    DeleteFileA(GetBackupPath().c_str());
}

inline DWORD RegGetDword(HKEY root, const char* subkey, const char* name, DWORD defaultVal = 0) {
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return defaultVal;
    DWORD val = 0, size = sizeof(val), type = 0;
    if (RegQueryValueExA(hk, name, NULL, &type, (LPBYTE)&val, &size) != ERROR_SUCCESS || type != REG_DWORD)
        val = defaultVal;
    RegCloseKey(hk);
    return val;
}

inline bool RunCmd(const char* cmd) {
    STARTUPINFOA si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    char buf[1024];
    snprintf(buf, sizeof(buf), "cmd.exe /c %s", cmd);
    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode == 0;
}

inline void KillProcess(const char* name) {
    char buf[256];
    snprintf(buf, sizeof(buf), "taskkill /f /im %s.exe", name);
    RunCmd(buf);
}

inline void StopAndDeleteService(const char* svc) {
    char buf[256];
    snprintf(buf, sizeof(buf), "sc stop %s", svc);
    RunCmd(buf);
    snprintf(buf, sizeof(buf), "sc delete %s", svc);
    RunCmd(buf);
}

inline HKEY RootFromName(const std::string& name) {
    if (name == "HKLM") return HKEY_LOCAL_MACHINE;
    if (name == "HKCU") return HKEY_CURRENT_USER;
    return NULL;
}

}
