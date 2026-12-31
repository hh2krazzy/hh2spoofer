#include "hvloader.h"
#include "hvbridge.h"
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <vector>
#include <fstream>
#include <cstdio>
#include "kdmapper.hpp"
#include "utils.hpp"
#include "intel_driver.hpp"

namespace HVLoader
{
    static bool ReadAll(const std::wstring& p, std::vector<BYTE>& out)
    {
        std::ifstream f(p, std::ios::binary | std::ios::ate);
        if (!f) return false;
        std::streamsize sz = f.tellg();
        if (sz <= 0) return false;
        f.seekg(0);
        out.resize((size_t)sz);
        return (bool)f.read((char*)out.data(), sz);
    }

    static std::wstring ExeDir()
    {
        wchar_t buf[MAX_PATH];
        DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
        if (!n || n >= MAX_PATH) return L"";
        std::wstring s(buf, n);
        size_t pos = s.find_last_of(L"\\/");
        return pos == std::wstring::npos ? L"" : s.substr(0, pos);
    }

    static std::string Narrow(const std::wstring& w)
    {
        return std::string(w.begin(), w.end());
    }

    static bool g_mapped = false;

    bool Load(std::string& message)
    {
        if (HVBridge::IsLoaded()) { message = "Driver already loaded"; return true; }
        if (g_mapped) { message = "Driver already mapped this session; reboot to remap"; return false; }

        HVBridge::CpuVendor v = HVBridge::DetectCpuVendor();
        std::wstring name, rel;
        if (v == HVBridge::VendorAMD) {
            name = L"hh2hv.sys";
            rel = L"\\..\\..\\driver\\hv\\x64\\Release\\hh2hv.sys";
        } else if (v == HVBridge::VendorIntel) {
            name = L"hh2vi.sys";
            rel = L"\\..\\..\\driver\\hvi\\x64\\NT\\hh2vi.sys";
        } else {
            message = "Unsupported CPU vendor";
            return false;
        }

        std::wstring dir = ExeDir();
        if (dir.empty()) { message = "Cannot resolve exe directory"; return false; }

        std::wstring cands[4] = {
            dir + L"\\" + name,
            dir + L"\\drivers\\" + name,
            dir + L"\\driver\\" + name,
            dir + rel
        };
        std::wstring path;
        for (int i = 0; i < 4; i++)
            if (GetFileAttributesW(cands[i].c_str()) != INVALID_FILE_ATTRIBUTES) { path = cands[i]; break; }
        if (path.empty()) {
            message = "Driver file not found: put " + Narrow(name) + " next to hh2spoofer.exe";
            return false;
        }

        std::vector<BYTE> image;
        if (!ReadAll(path, image)) { message = "Cannot read driver file"; return false; }

        NTSTATUS st = intel_driver::Load();
        if (!NT_SUCCESS(st) || intel_driver::hDevice == INVALID_HANDLE_VALUE) {
            if (intel_driver::hDevice && intel_driver::hDevice != INVALID_HANDLE_VALUE)
                intel_driver::Unload();
            message = "kdmapper: vulnerable driver load failed";
            return false;
        }

        NTSTATUS exitCode = 0;
        bool ok = kdmapper::MapDriver(image.data(), 0, 0, false, true,
            kdmapper::AllocationMode::AllocatePool, false, nullptr, &exitCode);
        intel_driver::Unload();

        if (!ok) { message = "kdmapper: map failed"; return false; }

        g_mapped = true;
        if (!NT_SUCCESS(exitCode)) {
            char buf[96];
            snprintf(buf, sizeof(buf), "Driver entry returned 0x%08X", (unsigned)exitCode);
            message = buf;
            return false;
        }
        for (int i = 0; i < 50; i++) {
            if (HVBridge::IsLoaded()) { message = "Driver mapped and connected"; return true; }
            Sleep(100);
        }
        message = "Driver mapped, hypervisor not answering";
        return false;
    }
}
