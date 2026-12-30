#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <algorithm>
#include <functional>
#include <unordered_set>
#include <shlobj.h>
#include <shellapi.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
namespace Utils {
inline uint32_t Rand32() {
    uint32_t v = 0;
    BCryptGenRandom(nullptr, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}
inline uint8_t RandByte() {
    return (uint8_t)(Rand32() & 0xFF);
}
inline uint32_t RandBelow(uint32_t n) {
    if (n <= 1) return 0;
    const uint64_t limit = (0x100000000ULL / n) * n;
    uint32_t v;
    do { v = Rand32(); } while ((uint64_t)v >= limit);
    return v % n;
}
inline std::string RandomHex(int len) {
    static const char hex[] = "0123456789ABCDEF";
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += hex[RandBelow(16)];
    return s;
}
inline std::string RandomHexLower(int len) {
    static const char hex[] = "0123456789abcdef";
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += hex[RandBelow(16)];
    return s;
}
inline std::string RandomAlphaNum(int len) {
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; i++) s += chars[RandBelow(36)];
    return s;
}
struct OuiEntry { const char* vendor; uint8_t oui[3]; };
inline const OuiEntry* OuiTable(size_t& count) {
    static const OuiEntry table[] = {
        {"intel",    {0x3C, 0x97, 0x0E}},
        {"intel",    {0x48, 0x21, 0x0B}},
        {"intel",    {0x68, 0x05, 0xCA}},
        {"intel",    {0xA4, 0xBB, 0x6D}},
        {"intel",    {0x00, 0x1B, 0x21}},
        {"intel",    {0x9C, 0xB6, 0xD0}},
        {"realtek",  {0x00, 0xE0, 0x4C}},
        {"realtek",  {0x1C, 0x69, 0x7A}},
        {"qualcomm", {0x00, 0x0E, 0x7D}},
        {"qualcomm", {0x04, 0xCE, 0x14}},
        {"broadcom", {0x00, 0x10, 0x18}},
        {"broadcom", {0xB8, 0x27, 0xEB}},
        {"mediatek", {0x00, 0x0C, 0x43}},
        {"marvell",  {0x00, 0x50, 0x43}},
        {"dlink",    {0x00, 0x1B, 0x11}},
        {"tp-link",  {0x50, 0xC7, 0xBF}},
        {"asus",     {0x2C, 0x56, 0xDC}},
        {"hp",       {0x3C, 0xD9, 0x2B}},
        {"dell",     {0xB0, 0x83, 0xFE}},
        {"lenovo",   {0x54, 0xE1, 0xAD}},
        {"netgear",  {0x28, 0xC6, 0x8E}},
        {"cisco",    {0x00, 0x1A, 0xA1}},
        {"apple",    {0xF0, 0xB4, 0x79}},
        {"xiaomi",   {0x64, 0xCC, 0x2E}},
        {"samsung",  {0x5C, 0x0A, 0x5B}},
        {"huawei",   {0x48, 0x46, 0xFB}},
        {"nvidia",   {0x00, 0x23, 0xAE}},
        {"vm/other", {0xE0, 0x4F, 0x43}},
        {"generic",  {0xD8, 0xBB, 0x2C}},
        {"generic",  {0xBC, 0x5F, 0xF4}},
        {"generic",  {0x70, 0x77, 0x81}},
    };
    count = sizeof(table) / sizeof(table[0]);
    return table;
}
inline std::vector<uint8_t> RandomMACForVendor(const std::string& desc) {
    std::string lower = desc;
    for (auto& c : lower) c = (char)tolower((unsigned char)c);
    std::vector<size_t> matches;
    size_t n = 0;
    const OuiEntry* table = OuiTable(n);
    for (size_t i = 0; i < n; i++) {
        if (lower.find(table[i].vendor) != std::string::npos) matches.push_back(i);
    }
    const std::vector<uint8_t> empty;
    const OuiEntry& e = matches.empty() ? table[RandBelow((uint32_t)n)] : table[matches[RandBelow((uint32_t)matches.size())]];
    return std::vector<uint8_t>{ e.oui[0], e.oui[1], e.oui[2],
                                 (uint8_t)RandBelow(256),
                                 (uint8_t)RandBelow(256),
                                 (uint8_t)RandBelow(256) };
}
inline std::string MACToHexNoColon(const uint8_t mac[6]) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%02X%02X%02X%02X%02X%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}
inline std::string RandomMACWithOUI() {
    size_t n = 0;
    const OuiEntry* table = OuiTable(n);
    const OuiEntry& e = table[RandBelow((uint32_t)n)];
    char buf[8];
    snprintf(buf, sizeof(buf), "%02X%02X%02X", e.oui[0], e.oui[1], e.oui[2]);
    return std::string(buf) + RandomHex(6);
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
           std::string(1, "89AB"[RandBelow(4)]) +
           RandomHex(3) + "-" + RandomHex(12) + "}";
}
inline std::string RandomGUIDLower() {
    return RandomHexLower(8) + "-" + RandomHexLower(4) + "-4" + RandomHexLower(3) + "-" +
           std::string(1, "89ab"[RandBelow(4)]) + RandomHexLower(3) + "-" + RandomHexLower(12);
}
inline std::string RandomSerial(int len) {
    return RandomAlphaNum(len);
}
inline std::string VendorDiskSerial(const std::string& existing) {
    if (existing.empty()) return existing;
    std::string upper = existing;
    for (auto& c : upper) c = (char)toupper((unsigned char)c);
    size_t len = existing.size();
    std::string prefix;
    if (upper.rfind("WD-", 0) == 0) prefix = "WD-";
    else if (upper.rfind("E823", 0) == 0) prefix = "E823";
    else if (upper.rfind("50026B", 0) == 0) prefix = "50026B";
    else if (upper.rfind("ST", 0) == 0 && len > 2) prefix = "ST";
    else if (upper.rfind("CT", 0) == 0 && len > 2) prefix = "CT";
    else if (upper.rfind("BTNH", 0) == 0 || upper.rfind("BTWL", 0) == 0 || upper.rfind("CVFT", 0) == 0)
        prefix = upper.substr(0, 4);
    else if (len >= 2 && upper[0] == 'S' && upper[1] != 'T') prefix = "S";
    else if (len >= 1 && (upper[0] == 'Z' || upper[0] == 'W')) prefix = std::string(1, upper[0]);
    if (prefix.size() >= len) prefix.clear();
    bool body_all_digits = true;
    for (size_t i = prefix.size(); i < len; i++) {
        if (!isdigit((unsigned char)existing[i])) { body_all_digits = false; break; }
    }
    std::string out = prefix;
    for (size_t i = prefix.size(); i < len; i++) {
        if (body_all_digits) {
            out += (char)('0' + RandBelow(10));
        } else if (isalpha((unsigned char)existing[i])) {
            out += (char)('A' + RandBelow(26));
        } else {
            out += (char)('0' + RandBelow(10));
        }
    }
    return out;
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
inline bool ElevateAndRestart() {
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    HINSTANCE r = ShellExecuteA(NULL, "runas", path, NULL, NULL, SW_SHOWNORMAL);
    return (INT_PTR)r > 32;
}
inline std::string KnownFolderA(REFKNOWNFOLDERID id) {
    wchar_t* p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &p)) || !p) return "";
    char buf[MAX_PATH * 2];
    int n = WideCharToMultiByte(CP_ACP, 0, p, -1, buf, sizeof(buf), nullptr, nullptr);
    CoTaskMemFree(p);
    return (n > 0) ? std::string(buf) : "";
}
inline std::string ExpandEnvPath(const std::string& path) {
    char buf[MAX_PATH * 2];
    DWORD n = ExpandEnvironmentStringsA(path.c_str(), buf, (DWORD)sizeof(buf));
    if (n == 0 || n > sizeof(buf)) return std::string();
    return std::string(buf);
}
inline bool FileExists(const std::string& path) {
    if (path.empty()) return false;
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}
inline bool DeleteFileForce(const std::string& path) {
    if (path.empty()) return false;
    SetFileAttributesA(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileA(path.c_str()) != 0;
}
inline bool DeleteDirRecursive(const std::string& dir, int depth = 0) {
    if (depth > 64) return false;
    DWORD attr = GetFileAttributesA(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return false;
    std::string search = dir + "\\*";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return RemoveDirectoryA(dir.c_str()) != 0;
    }
    do {
        std::string name = fd.cFileName;
        if (name == "." || name == "..") continue;
        std::string full = dir + "\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteDirRecursive(full, depth + 1);
        } else {
            SetFileAttributesA(full.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileA(full.c_str());
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return RemoveDirectoryA(dir.c_str()) != 0;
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
inline bool RegSetMultiSz1(HKEY root, const char* subkey, const char* name, const char* value) {
    HKEY hk;
    if (RegCreateKeyExA(root, subkey, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
            NULL, &hk, NULL) != ERROR_SUCCESS)
        return false;
    std::string multi(value ? value : "");
    multi.push_back('\0');
    multi.push_back('\0');
    bool ok = RegSetValueExA(hk, name, 0, REG_MULTI_SZ, (const BYTE*)multi.data(),
                             (DWORD)multi.size()) == ERROR_SUCCESS;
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
    DWORD type = 0, size = 0;
    std::string out;
    if (RegQueryValueExA(hk, name, NULL, &type, NULL, &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && size > 0 && size <= 65536) {
        std::vector<char> buf(size + 1, 0);
        if (RegQueryValueExA(hk, name, NULL, NULL, (LPBYTE)buf.data(), &size) == ERROR_SUCCESS)
            out = buf.data();
    }
    RegCloseKey(hk);
    return out;
}
inline std::string RegGetStrAny(HKEY root, const char* subkey, const char* name) {
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return "";
    DWORD type = 0, size = 0;
    std::string out;
    if (RegQueryValueExA(hk, name, NULL, &type, NULL, &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) &&
        size > 0 && size <= 65536) {
        std::vector<char> buf(size + 2, 0);
        if (RegQueryValueExA(hk, name, NULL, NULL, (LPBYTE)buf.data(), &size) == ERROR_SUCCESS)
            out = buf.data();
    }
    RegCloseKey(hk);
    return out;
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
struct BackupEntry {
    std::string root_name;
    std::string subkey;
    std::string value_name;
    DWORD type = 0;
    bool existed = false;
    std::vector<uint8_t> data;
};
inline std::string ToHex(const std::vector<uint8_t>& v) {
    static const char hex[] = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) { s += hex[b >> 4]; s += hex[b & 0xF]; }
    return s;
}
inline bool FromHex(const std::string& s, std::vector<uint8_t>& out) {
    out.clear();
    if (s.size() % 2) return false;
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) { out.clear(); return false; }
        out.push_back((uint8_t)((hi << 4) | lo));
    }
    return true;
}
inline std::string ToHexStr(const std::string& s) {
    return ToHex(std::vector<uint8_t>(s.begin(), s.end()));
}
inline bool FromHexStr(const std::string& s, std::string& out) {
    std::vector<uint8_t> v;
    if (!FromHex(s, v)) return false;
    out.assign(v.begin(), v.end());
    return true;
}
inline std::string BackupKey(const std::string& root, const std::string& sub, const std::string& val) {
    std::string k = root; k += "|"; k += sub; k += "|"; k += val;
    for (auto& c : k) c = (char)tolower((unsigned char)c);
    return k;
}
inline std::string GetBackupPath() {
    wchar_t* la = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &la)) || !la)
        return "";
    std::wstring dir = la;
    CoTaskMemFree(la);
    dir += L"\\Microsoft\\Windows\\Caches";
    CreateDirectoryW(dir.c_str(), nullptr);
    dir += L"\\cache.bin";
    char buf[MAX_PATH * 2];
    if (!WideCharToMultiByte(CP_ACP, 0, dir.c_str(), -1, buf, sizeof(buf), nullptr, nullptr))
        return "";
    return std::string(buf);
}
inline std::vector<BackupEntry> LoadBackup();
inline bool WriteBackupFile(const std::vector<BackupEntry>& entries);
inline bool SaveBackup(const std::vector<BackupEntry>& entries) {
    if (entries.empty()) return false;
    std::string path = GetBackupPath();
    if (path.empty()) return false;
    const bool fileExists = GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    auto existing = LoadBackup();
    if (fileExists && existing.empty())
        return false;
    std::unordered_set<std::string> seen;
    for (auto& e : existing) seen.insert(BackupKey(e.root_name, e.subkey, e.value_name));
    for (const auto& e : entries) {
        std::string k = BackupKey(e.root_name, e.subkey, e.value_name);
        if (seen.insert(k).second) existing.push_back(e);
    }
    return WriteBackupFile(existing);
}
inline bool WriteBackupFile(const std::vector<BackupEntry>& entries) {
    std::string path = GetBackupPath();
    if (path.empty()) return false;
    std::string plain;
    for (const auto& e : entries) {
        plain += e.root_name;                    plain += '|';
        plain += ToHexStr(e.subkey);             plain += '|';
        plain += ToHexStr(e.value_name);         plain += '|';
        plain += std::to_string(e.type);         plain += '|';
        plain += (e.existed ? "1" : "0");        plain += '|';
        plain += ToHex(e.data);                  plain += '\n';
    }
    DATA_BLOB in = {};
    in.pbData = (BYTE*)plain.data();
    in.cbData = (DWORD)plain.size();
    DATA_BLOB out = {};
    if (!CryptProtectData(&in, L"cache", nullptr, nullptr, nullptr, 0, &out))
        return false;
    bool ok = false;
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (f) {
            f.write((const char*)out.pbData, out.cbData);
            f.flush();
            ok = f.good();
        }
    }
    LocalFree(out.pbData);
    if (!ok) {
        DeleteFileA(tmp.c_str());
        return false;
    }
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileA(tmp.c_str());
        return false;
    }
    return true;
}
inline std::vector<BackupEntry> LoadBackup() {
    std::vector<BackupEntry> entries;
    std::string path = GetBackupPath();
    if (path.empty()) return entries;
    std::ifstream f(path, std::ios::binary);
    if (!f) return entries;
    std::string enc((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (enc.empty()) return entries;
    DATA_BLOB in = {};
    in.pbData = (BYTE*)enc.data();
    in.cbData = (DWORD)enc.size();
    DATA_BLOB out = {};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out))
        return entries;
    std::string plain((const char*)out.pbData, out.cbData);
    LocalFree(out.pbData);
    std::istringstream ss(plain);
    std::string line;
    while (std::getline(ss, line)) {
        if (line.empty()) continue;
        std::vector<std::string> fields;
        size_t start = 0;
        for (;;) {
            size_t p = line.find('|', start);
            if (p == std::string::npos) { fields.push_back(line.substr(start)); break; }
            fields.push_back(line.substr(start, p - start));
            start = p + 1;
        }
        if (fields.size() != 6) continue;
        BackupEntry e;
        e.root_name = fields[0];
        if (!FromHexStr(fields[1], e.subkey)) continue;
        if (!FromHexStr(fields[2], e.value_name)) continue;
        try { e.type = (DWORD)std::stoul(fields[3]); } catch (...) { continue; }
        e.existed = (fields[4] == "1");
        if (!FromHex(fields[5], e.data)) continue;
        if (e.subkey.empty() && e.value_name.empty()) continue;
        entries.push_back(e);
    }
    return entries;
}
inline bool ClearBackup() {
    std::string path = GetBackupPath();
    if (path.empty()) return false;
    return DeleteFileA(path.c_str()) != 0;
}
inline bool ReadRegistryValue(HKEY root, const char* subkey, const char* value_name,
                              BackupEntry& out)
{
    out.root_name = (root == HKEY_LOCAL_MACHINE) ? "HKLM" : "HKCU";
    out.subkey = subkey;
    out.value_name = value_name;
    out.type = 0;
    out.existed = false;
    out.data.clear();
    HKEY hk;
    LSTATUS ost = RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk);
    if (ost != ERROR_SUCCESS) {
        if (ost == ERROR_FILE_NOT_FOUND || ost == ERROR_PATH_NOT_FOUND) {
            out.existed = false;
            return true;
        }
        return false;
    }
    DWORD type = 0, size = 0;
    LSTATUS st = RegQueryValueExA(hk, value_name, NULL, &type, NULL, &size);
    if (st != ERROR_SUCCESS) {
        RegCloseKey(hk);
        if (st == ERROR_FILE_NOT_FOUND) {
            out.existed = false;
            return true;
        }
        return false;
    }
    if (size > 8 * 1024 * 1024) { RegCloseKey(hk); return false; }
    std::vector<BYTE> buf(size ? size : 1);
    st = RegQueryValueExA(hk, value_name, NULL, &type, buf.data(), &size);
    RegCloseKey(hk);
    if (st != ERROR_SUCCESS) return false;
    out.existed = true;
    out.type = type;
    buf.resize(size);
    out.data = buf;
    return true;
}
inline bool RestoreRegistryValue(const BackupEntry& e) {
    HKEY root = (e.root_name == "HKLM") ? HKEY_LOCAL_MACHINE :
                (e.root_name == "HKCU") ? HKEY_CURRENT_USER : nullptr;
    if (!root) return false;
    if (!e.existed) {
        HKEY hk;
        LSTATUS ost = RegOpenKeyExA(root, e.subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk);
        if (ost != ERROR_SUCCESS)
            return (ost == ERROR_FILE_NOT_FOUND || ost == ERROR_PATH_NOT_FOUND);
        LSTATUS st = RegDeleteValueA(hk, e.value_name.c_str());
        RegCloseKey(hk);
        return (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND);
    }
    HKEY hk;
    if (RegCreateKeyExA(root, e.subkey.c_str(), 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
            NULL, &hk, NULL) != ERROR_SUCCESS)
        return false;
    LSTATUS st = RegSetValueExA(hk, e.value_name.c_str(), 0, e.type,
                                e.data.empty() ? (const BYTE*)"" : e.data.data(),
                                (DWORD)e.data.size());
    RegCloseKey(hk);
    return st == ERROR_SUCCESS;
}
inline HKEY RootFromName(const std::string& name) {
    if (name == "HKLM") return HKEY_LOCAL_MACHINE;
    if (name == "HKCU") return HKEY_CURRENT_USER;
    return NULL;
}
inline bool WildcardMatchNoCase(const char* pat, const char* str) {
    const char* p = pat; const char* s = str;
    const char* star = nullptr; const char* back = nullptr;
    while (*s) {
        if (*p == '?' || tolower((unsigned char)*p) == tolower((unsigned char)*s)) { p++; s++; }
        else if (*p == '*') { star = p++; back = s; }
        else if (star) { p = star + 1; s = ++back; }
        else return false;
    }
    while (*p == '*') p++;
    return *p == 0;
}
inline int KillProcess(const char* pattern) {
    if (!pattern || !*pattern) return 0;
    std::string pat = pattern;
    if (pat.find('.') == std::string::npos) pat += ".exe";
    int killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            char exeName[260] = {};
            WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1, exeName, sizeof(exeName), nullptr, nullptr);
            if (!WildcardMatchNoCase(pat.c_str(), exeName)) continue;
            DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == GetCurrentProcessId()) continue;
            HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            if (!h) continue;
            if (TerminateProcess(h, 1)) {
                WaitForSingleObject(h, 3000);
                killed++;
            }
            CloseHandle(h);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}
inline bool StopAndDeleteService(const char* svc) {
    if (!svc || !*svc) return false;
    bool ok = false;
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE s = OpenServiceA(scm, svc, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!s) {
        char key[512];
        snprintf(key, sizeof(key), "SYSTEM\\CurrentControlSet\\Services\\%s", svc);
        ok = RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, NULL) != ERROR_SUCCESS;
        CloseServiceHandle(scm);
        return ok;
    }
    SERVICE_STATUS st = {};
    if (ControlService(s, SERVICE_CONTROL_STOP, &st)) {
        for (int i = 0; i < 50; i++) {
            SERVICE_STATUS_PROCESS ssp = {};
            DWORD needed = 0;
            if (!QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed))
                break;
            if (ssp.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(100);
        }
    }
    DeleteService(s);
    CloseServiceHandle(s);
    char key[512];
    snprintf(key, sizeof(key), "SYSTEM\\CurrentControlSet\\Services\\%s", svc);
    for (int i = 0; i < 50; i++) {
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, NULL) != ERROR_SUCCESS) {
            ok = true;
            break;
        }
        Sleep(100);
    }
    CloseServiceHandle(scm);
    return ok;
}
inline bool RunCmd(const char* cmd) {
    if (!cmd || !*cmd) return false;
    if (strpbrk(cmd, "&|<>^")) return false;
    if (strlen(cmd) > 900) return false;
    std::string s(cmd);
    size_t sp = s.find(' ');
    std::string exe = (sp == std::string::npos) ? s : s.substr(0, sp);
    std::string args = (sp == std::string::npos) ? "" : s.substr(sp);
    for (auto& c : exe) if (c == '"' || c == '\\') return false;
    char sys[MAX_PATH];
    UINT n = GetSystemDirectoryA(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    std::string full = std::string(sys) + "\\" + exe;
    std::string cmdline = "\"" + full + "\"" + args;
    STARTUPINFOA si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(0);
    if (!CreateProcessA(full.c_str(), mutable_cmd.data(), NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return false;
    DWORD wait = WaitForSingleObject(pi.hProcess, 15000);
    DWORD exitCode = 1;
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 1000);
        exitCode = 1;
    } else {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode == 0;
}
}
