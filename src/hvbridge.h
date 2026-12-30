#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <intrin.h>
#include <windows.h>
#include <mutex>
namespace HVBridge
{
    constexpr uint64_t MAGIC = 0xfeed3;
    constexpr uint64_t COMM_CHECK = 0xdead;
    constexpr uint64_t CALL_FAILED = 0xAABB;
    enum CpuVendor
    {
        VendorUnknown = 0,
        VendorAMD     = 1,
        VendorIntel   = 2,
    };
    inline CpuVendor DetectCpuVendor()
    {
        int regs[4] = {};
        __cpuid(regs, 0);
        if (regs[1] == 0x68747541 && regs[3] == 0x69746E65 && regs[2] == 0x444D4163)
            return VendorAMD;
        if (regs[1] == 0x756E6547 && regs[3] == 0x49656E69 && regs[2] == 0x6C65746E)
            return VendorIntel;
        return VendorUnknown;
    }
    inline const char* VendorName(CpuVendor v)
    {
        switch (v) {
        case VendorAMD:   return "AMD SVM";
        case VendorIntel: return "Intel VT-x";
        default:          return "Unknown";
        }
    }
    inline bool IsHyperVPresent()
    {
        int regs[4] = {};
        __cpuid(regs, 1);
        if (!(regs[2] & (1 << 31))) return false;
        __cpuid(regs, 0x40000000);
        return (regs[1] == 0x7263694D && regs[2] == 0x666F736F && regs[3] == 0x76482074);
    }
    enum CommandId
    {
        CheckPresence = 1,
        GetProcess = 2,
        GetDirectoryBase = 3,
        CopyProcessMemory = 4,
        ProtectSelf = 5,
        SpoofSMBIOS = 100,
        SpoofDiskSerial = 101,
        SpoofMAC = 102,
        ReadPhysical = 103,
        WritePhysical = 104,
        ScanPhysical = 105,
        UnspoofAll = 106,
        GetSpoofStatus = 107,
    };
    enum SpoofResult
    {
        Success = 0,
        NotFound = 1,
        NoMemory = 2,
        ReadFail = 3,
        WriteFail = 4,
    };
#pragma pack(push, 1)
    struct SPOOF_SMBIOS_DATA
    {
        char Serial[64];
        uint8_t UUID[16];
        char Manufacturer[64];
        char Product[64];
        char BoardSerial[64];
        char ChassisSerial[64];
    };
    struct SPOOF_DISK_DATA
    {
        char OldSerial[128];
        char NewSerial[128];
        uint32_t ScanRangeMB;
    };
    struct SPOOF_MAC_DATA
    {
        uint8_t OldMAC[6];
        uint8_t NewMAC[6];
        uint32_t ScanRangeMB;
    };
    struct SPOOF_STATUS
    {
        uint32_t SMBIOSSpoofed;
        uint32_t DiskSpoofed;
        uint32_t MACSpoofed;
        uint32_t NPTShadowCount;
    };
    struct COPY_MEMORY_DATA
    {
        uint64_t SourceDirectoryBase;
        uint64_t SourceAddress;
        uint64_t DestinationDirectoryBase;
        uint64_t DestinationAddress;
        uint64_t NumberOfBytes;
    };
#pragma pack(pop)
    inline void* g_shellcode = nullptr;
    inline uint64_t g_currentCR3 = 0;
    inline uint64_t g_currentEPROC = 0;
    inline CpuVendor g_vendor = VendorUnknown;
    inline std::mutex g_initMutex;
    inline bool EnsureShellcode()
    {
        std::lock_guard<std::mutex> lock(g_initMutex);
        if (g_shellcode) return true;
        void* mem = VirtualAlloc(nullptr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) return false;
        g_vendor = DetectCpuVendor();
        if (g_vendor == VendorUnknown) {
            VirtualFree(mem, 0, MEM_RELEASE);
            return false;
        }
        uint8_t code[4];
        code[3] = (uint8_t)(0x61 + 0x62);
        if (g_vendor == VendorIntel)
            code[2] = (uint8_t)(code[3] - 0x02);
        else
            code[2] = (uint8_t)(code[3] + 0x16);
        code[1] = (uint8_t)(code[3] - 0xC2);
        code[0] = (uint8_t)(code[1] + 0x0E);
        memcpy(mem, code, 4);
        DWORD oldProt = 0;
        if (!VirtualProtect(mem, 16, PAGE_EXECUTE_READ, &oldProt)) {
            VirtualFree(mem, 0, MEM_RELEASE);
            return false;
        }
        FlushInstructionCache(GetCurrentProcess(), mem, 16);
        g_shellcode = mem;
        return true;
    }
    inline uint64_t CallVM(uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0)
    {
        if (!EnsureShellcode())
            return CALL_FAILED;
        typedef uint64_t(*Fn)(uint64_t, uint64_t, uint64_t, uint64_t);
        Fn func = reinterpret_cast<Fn>(g_shellcode);
        uint64_t out = 0;
        __try { out = func(a1, a2, a3, a4); }
        __except (EXCEPTION_EXECUTE_HANDLER) { out = CALL_FAILED; }
        return out;
    }
    inline CpuVendor GetLoadedVendor()
    {
        return g_vendor;
    }
    inline bool IsLoaded()
    {
        uint64_t r = CallVM(MAGIC, CheckPresence);
        return r == COMM_CHECK;
    }
    inline void ResetCachedProcess()
    {
        g_currentCR3 = 0;
        g_currentEPROC = 0;
    }
    inline uint64_t GetCallerCR3()
    {
        if (g_currentCR3 != 0) return g_currentCR3;
        uint64_t eproc = CallVM(MAGIC, GetProcess, (uint64_t)GetCurrentProcessId());
        if (eproc == 0 || eproc == CALL_FAILED || eproc == 0xFFFF) return 0;
        uint64_t cr3 = CallVM(MAGIC, GetDirectoryBase, eproc);
        if (cr3 == 0 || cr3 == CALL_FAILED || cr3 == 0xFFFF) return 0;
        g_currentEPROC = eproc;
        g_currentCR3 = cr3;
        return cr3;
    }
    inline bool HVSpoofSMBIOS(const char* serial, const uint8_t* uuid,
        const char* manufacturer, const char* product,
        const char* boardSerial, const char* chassisSerial)
    {
        uint64_t cr3 = GetCallerCR3();
        if (!cr3) return false;
        SPOOF_SMBIOS_DATA data = {};
        if (serial) strncpy_s(data.Serial, serial, sizeof(data.Serial) - 1);
        if (uuid) memcpy(data.UUID, uuid, 16);
        if (manufacturer) strncpy_s(data.Manufacturer, manufacturer, sizeof(data.Manufacturer) - 1);
        if (product) strncpy_s(data.Product, product, sizeof(data.Product) - 1);
        if (boardSerial) strncpy_s(data.BoardSerial, boardSerial, sizeof(data.BoardSerial) - 1);
        if (chassisSerial) strncpy_s(data.ChassisSerial, chassisSerial, sizeof(data.ChassisSerial) - 1);
        uint64_t r = CallVM(MAGIC, SpoofSMBIOS, reinterpret_cast<uint64_t>(&data), cr3);
        return r == Success;
    }
    inline bool HVSpoofDisk(const char* oldSerial, const char* newSerial, uint32_t scanMB = 0)
    {
        if (!oldSerial || !newSerial) return false;
        if (strlen(oldSerial) >= sizeof(SPOOF_DISK_DATA::OldSerial) ||
            strlen(newSerial) >= sizeof(SPOOF_DISK_DATA::NewSerial))
            return false;
        uint64_t cr3 = GetCallerCR3();
        if (!cr3) return false;
        SPOOF_DISK_DATA data = {};
        strncpy_s(data.OldSerial, oldSerial, sizeof(data.OldSerial) - 1);
        strncpy_s(data.NewSerial, newSerial, sizeof(data.NewSerial) - 1);
        data.ScanRangeMB = scanMB;
        uint64_t r = CallVM(MAGIC, SpoofDiskSerial, reinterpret_cast<uint64_t>(&data), cr3);
        return r == Success;
    }
    inline bool HVSpoofMAC(const uint8_t* oldMAC, const uint8_t* newMAC, uint32_t scanMB = 0)
    {
        if (!oldMAC || !newMAC) return false;
        uint64_t cr3 = GetCallerCR3();
        if (!cr3) return false;
        SPOOF_MAC_DATA data = {};
        memcpy(data.OldMAC, oldMAC, 6);
        memcpy(data.NewMAC, newMAC, 6);
        data.ScanRangeMB = scanMB;
        uint64_t r = CallVM(MAGIC, SpoofMAC, reinterpret_cast<uint64_t>(&data), cr3);
        return r == Success;
    }
    inline bool HVUnspoofAll()
    {
        uint64_t r = CallVM(MAGIC, UnspoofAll);
        return r == Success;
    }
    inline SPOOF_STATUS HVGetStatus()
    {
        SPOOF_STATUS status = {};
        uint64_t cr3 = GetCallerCR3();
        if (!cr3) return status;
        CallVM(MAGIC, GetSpoofStatus, reinterpret_cast<uint64_t>(&status), cr3);
        return status;
    }
}
