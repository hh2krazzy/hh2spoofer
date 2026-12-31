#include "Spoof.h"
namespace Spoof
{
    enum Op : ULONG { OpNone = 0, OpDisk = 101, OpMac = 102, OpSmbios = 100 };
    struct Request
    {
        LONG State;
        ULONG Op;
        UINT32 LenA, LenB;
        UINT8 A[128];
        UINT8 B[128];
        char Serial[64];
        UINT8 Uuid[16];
        char Mfg[64];
        char Product[64];
        char BoardSerial[64];
        char ChassisSerial[64];
    };
    static Request g_Req;
    struct PendingPage { UINT64 Gpa; PVOID ShadowVa; LONG Gen; };
    static const ULONG kMaxPending = 256;
    static PendingPage g_Pending[kMaxPending];
    static volatile LONG g_PendingReserved = 0;
    static volatile LONG g_PendingCount = 0;
    static volatile LONG g_Gen = 0;
    struct ShadowRec { volatile UINT64* Leaf; UINT64 Orig; };
    static const ULONG kMaxShadows = 1024;
    static ShadowRec g_Shadows[kMaxShadows];
    static volatile LONG g_ShadowCount = 0;
    struct TblRec { UINT64 Pa; PVOID Va; };
    static const ULONG kMaxTables = 600;
    static TblRec g_Tables[kMaxTables];
    static volatile LONG g_TableCount = 0;
    static const ULONG kMaxVps = 256;
    static SVM::PVIRTUAL_PROCESSOR_DATA g_Vps[kMaxVps];
    static UINT32 g_DiskSpoofed = 0, g_MacSpoofed = 0, g_SmbiosSpoofed = 0;
    static PVOID VaFromPa(UINT64 pa)
    {
        const UINT64 page = pa & ~0xFFFULL;
        const LONG n = g_TableCount;
        for (LONG i = 0; i < n; i++)
            if (g_Tables[i].Pa == page) return g_Tables[i].Va;
        PHYSICAL_ADDRESS p; p.QuadPart = page;
        return MmGetVirtualForPhysical(p);
    }
    static void RememberTable(PVOID va, UINT64 pa)
    {
        const ULONG i = (ULONG)_InterlockedIncrement(&g_TableCount) - 1;
        if (i < kMaxTables) { g_Tables[i].Va = va; g_Tables[i].Pa = pa & ~0xFFFULL; }
    }
    static UINT64 PtyFlags(void) { return 0x7ULL; }
    static bool InstallShadow(SVM::PSHARED_VIRTUAL_PROCESSOR_DATA shared, UINT64 gpa, UINT64 shadowPa)
    {
        if (!shared) return false;
        const UINT64 i4 = (gpa >> 39) & 0x1FF, i3 = (gpa >> 30) & 0x1FF,
                     i2 = (gpa >> 21) & 0x1FF, i1 = (gpa >> 12) & 0x1FF;
        volatile UINT64* pdpt = (volatile UINT64*)&shared->PdpEntries[i4][i3];
        UINT64 e3 = *pdpt;
        volatile UINT64* pdTable;
        if (e3 & (1ULL << 7)) {
            PVOID va = Utils::GetPreallocatedPool(PAGE_SIZE);
            if (!va) return false;
            volatile UINT64* pd = (volatile UINT64*)va;
            const UINT64 base2m = (gpa >> 21) & ~0x1FFULL;
            for (UINT64 j = 0; j < 512; j++)
                pd[j] = ((base2m + j) << 21) | PtyFlags() | (1ULL << 7);
            const UINT64 pa = MmGetPhysicalAddress((PVOID)va).QuadPart;
            RememberTable((PVOID)va, pa);
            InterlockedExchange64((volatile LONG64*)pdpt, (LONG64)((pa & ~0xFFFULL) | PtyFlags()));
            pdTable = pd;
        } else {
            PVOID va = VaFromPa(e3 & 0x000FFFFFFFFFF000ULL);
            if (!va) return false;
            pdTable = (volatile UINT64*)va;
        }
        volatile UINT64* pde = &pdTable[i2];
        UINT64 e2 = *pde;
        volatile UINT64* ptTable;
        if (e2 & (1ULL << 7)) {
            PVOID va = Utils::GetPreallocatedPool(PAGE_SIZE);
            if (!va) return false;
            volatile UINT64* pt = (volatile UINT64*)va;
            const UINT64 base4k = (gpa >> 12) & ~0x1FFULL;
            for (UINT64 j = 0; j < 512; j++)
                pt[j] = ((base4k + j) << 12) | PtyFlags();
            const UINT64 pa = MmGetPhysicalAddress((PVOID)va).QuadPart;
            RememberTable((PVOID)va, pa);
            InterlockedExchange64((volatile LONG64*)pde, (LONG64)((pa & ~0xFFFULL) | PtyFlags()));
            ptTable = pt;
        } else {
            PVOID va = VaFromPa(e2 & 0x000FFFFFFFFFF000ULL);
            if (!va) return false;
            ptTable = (volatile UINT64*)va;
        }
        volatile UINT64* leaf = &ptTable[i1];
        const LONG s = _InterlockedIncrement(&g_ShadowCount) - 1;
        if (s >= (LONG)kMaxShadows) { _InterlockedDecrement(&g_ShadowCount); return false; }
        g_Shadows[s].Leaf = leaf;
        g_Shadows[s].Orig = *leaf;
        InterlockedExchange64((volatile LONG64*)leaf, (LONG64)((shadowPa & ~0xFFFULL) | PtyFlags()));
        return true;
    }
    static bool ReadPhys(UINT32 pageIdx, UINT64 pa, PVOID dst, SIZE_T len)
    {
        UINT8 page[0x1000];
        PUINT8 out = (PUINT8)dst;
        while (len)
        {
            const UINT64 base = pa & ~0xFFFULL;
            const UINT32 off = (UINT32)(pa & 0xFFF);
            SIZE_T chunk = 0x1000 - off;
            if (chunk > len) chunk = len;
            Memory::ReadPhysicalAddress(pageIdx, base, page, 0x1000);
            RtlCopyMemory(out, page + off, chunk);
            out += chunk; pa += chunk; len -= chunk;
        }
        return true;
    }
    static bool GuestRead(UINT32 pageIdx, UINT64 cr3, UINT64 gva, PVOID dst, SIZE_T len)
    {
        cr3 &= ~0xFFFULL;
        PUINT8 out = (PUINT8)dst;
        while (len)
        {
            const UINT64 i4 = (gva >> 39) & 0x1FF, i3 = (gva >> 30) & 0x1FF,
                         i2 = (gva >> 21) & 0x1FF, i1 = (gva >> 12) & 0x1FF;
            UINT64 e = 0, gpa = 0;
            if (!ReadPhys(pageIdx, cr3 + i4 * 8, &e, 8) || !(e & 1)) return false;
            if (!ReadPhys(pageIdx, (e & 0x000FFFFFFFFFF000ULL) + i3 * 8, &e, 8) || !(e & 1)) return false;
            if (e & (1ULL << 7)) gpa = (e & 0x000FFFFFC0000000ULL) + (gva & 0x3FFFFFFFULL);
            else {
                if (!ReadPhys(pageIdx, (e & 0x000FFFFFFFFFF000ULL) + i2 * 8, &e, 8) || !(e & 1)) return false;
                if (e & (1ULL << 7)) gpa = (e & 0x000FFFFFFFE00000ULL) + (gva & 0x1FFFFFULL);
                else {
                    if (!ReadPhys(pageIdx, (e & 0x000FFFFFFFFFF000ULL) + i1 * 8, &e, 8) || !(e & 1)) return false;
                    gpa = (e & 0x000FFFFFFFFFF000ULL) + (gva & 0xFFFULL);
                }
            }
            const UINT32 off = (UINT32)(gpa & 0xFFF);
            SIZE_T chunk = 0x1000 - off;
            if (chunk > len) chunk = len;
            UINT8 page[0x1000];
            ReadPhys(pageIdx, gpa & ~0xFFFULL, page, 0x1000);
            RtlCopyMemory(out, page + off, chunk);
            out += chunk; gva += chunk; len -= chunk;
        }
        return true;
    }
    static const ULONG kMaxShadowGpas = 512;
    static UINT64 g_ShadowGpa[kMaxShadowGpas];
    static volatile LONG g_ShadowGpaCount = 0;
    static bool AlreadyShadowed(UINT64 gpa)
    {
        LONG n = g_ShadowGpaCount;
        if (n > (LONG)kMaxShadowGpas) n = (LONG)kMaxShadowGpas;
        for (LONG i = 0; i < n; i++) if (g_ShadowGpa[i] == gpa) return true;
        return false;
    }
    static bool EnqueueShadow(UINT64 gpa, PVOID shadowVa, LONG gen)
    {
        const LONG s = _InterlockedIncrement(&g_PendingReserved) - 1;
        if (s >= (LONG)kMaxPending) { _InterlockedDecrement(&g_PendingReserved); return false; }
        if (gen != g_Gen) { _InterlockedDecrement(&g_PendingReserved); return false; }
        g_Pending[s].Gpa = gpa;
        g_Pending[s].ShadowVa = shadowVa;
        g_Pending[s].Gen = gen;
        _InterlockedIncrement(&g_PendingCount);
        const LONG g = _InterlockedIncrement(&g_ShadowGpaCount) - 1;
        if (g < (LONG)kMaxShadowGpas) g_ShadowGpa[g] = gpa;
        return true;
    }
    static PUINT8 FindBytes(PUINT8 buf, ULONG len, const UINT8* pat, ULONG patLen)
    {
        if (!patLen || patLen > len) return nullptr;
        for (ULONG i = 0; i + patLen <= len; i++)
            if (buf[i] == pat[0] && RtlCompareMemory(buf + i, pat, patLen) == patLen)
                return buf + i;
        return nullptr;
    }
    static void ScanReplace(const UINT8* oldPat, ULONG oldLen, const UINT8* newPat, ULONG newLen, LONG gen)
    {
        if (oldLen == 0 || oldLen != newLen) return;
        PHYSICAL_MEMORY_RANGE* ranges = MmGetPhysicalMemoryRanges();
        if (!ranges) return;
        const ULONG kChunk = 0x100000;
        for (PHYSICAL_MEMORY_RANGE* r = ranges; r->NumberOfBytes.QuadPart != 0; r++)
        {
            UINT64 start = r->BaseAddress.QuadPart & ~0xFFFULL;
            UINT64 end = r->BaseAddress.QuadPart + (UINT64)r->NumberOfBytes.QuadPart;
            for (UINT64 pa = start; pa < end;)
            {
                SIZE_T size = (SIZE_T)min((UINT64)kChunk, end - pa);
                PHYSICAL_ADDRESS base; base.QuadPart = pa;
                PUINT8 map = (PUINT8)MmMapIoSpaceEx(base, size, PAGE_READONLY);
                if (!map) { pa += 0x1000; continue; }
                for (SIZE_T off = 0; off + 0x1000 <= size; off += 0x1000)
                {
                    PUINT8 page = map + off;
                    if (!FindBytes(page, 0x1000, oldPat, oldLen)) continue;
                    const UINT64 gpa = pa + off;
                    if (AlreadyShadowed(gpa)) continue;
                    PVOID shadow = Utils::AllocatePageAligned(PAGE_SIZE);
                    if (!shadow) continue;
                    PUINT8 dst = (PUINT8)shadow;
                    RtlCopyMemory(dst, page, 0x1000);
                    ULONG replaced = 0;
                    for (ULONG i = 0; i + oldLen <= 0x1000;)
                    {
                        if (RtlCompareMemory(dst + i, oldPat, oldLen) == oldLen) {
                            RtlCopyMemory(dst + i, newPat, newLen);
                            i += oldLen; replaced++;
                        } else i++;
                    }
                    if (replaced) {
                        if (!EnqueueShadow(gpa, shadow, gen))
                            MmFreeContiguousMemory(shadow);
                    } else {
                        MmFreeContiguousMemory(shadow);
                    }
                }
                MmUnmapIoSpace(map, size);
                pa += size;
            }
        }
        ExFreePool(ranges);
    }
    static bool PatchSmbiosBlob(PUINT8 blob, UINT32 blobLen, const Request& q)
    {
        if (blobLen < 0x20 || blobLen > 0x0FF0) return false;
        UINT8 out[0x1000];
        UINT32 outLen = 8;
        RtlCopyMemory(out, blob, 8);
        UINT32 pos = 8;
        bool sawEnd = false;
        while (pos + 4 <= blobLen)
        {
            const UINT8 type = blob[pos];
            const UINT8 len = blob[pos + 1];
            if (len < 4 || pos + len > blobLen) return false;
            if (outLen + len > sizeof(out) - 2) return false;
            RtlCopyMemory(out + outLen, blob + pos, len);
            UINT8* nf = out + outLen;
            UINT32 sp = pos + len;
            char sbuf[512];
            UINT32 used = 0;
            UINT8 sc = 0;
            while (sp < blobLen && blob[sp] != 0 && sc < 16)
            {
                const char* s = (const char*)(blob + sp);
                UINT32 l = (UINT32)strlen(s);
                if (used + l + 1 > sizeof(sbuf)) return false;
                RtlCopyMemory(sbuf + used, s, l);
                sbuf[used + l] = 0;
                used += l + 1; sc++;
                sp += l + 1;
            }
            sp += 1;
            if (sp < blobLen && blob[sp] == 0) sp++;
            auto setStr = [&](UINT8 fieldOff, const char* repl)
            {
                if (fieldOff >= len || !repl || !*repl) return;
                const UINT8 idx = nf[fieldOff];
                if (idx == 0 || idx > sc) return;
                UINT32 o = 0;
                for (UINT8 k = 1; k < idx; k++) o += (UINT32)strlen(sbuf + o) + 1;
                if (o >= used) return;
                const UINT32 oldLen = (UINT32)strlen(sbuf + o);
                const UINT32 newLen = (UINT32)strlen(repl);
                if (newLen > oldLen) return;
                RtlCopyMemory(sbuf + o, repl, newLen);
                for (UINT32 p = newLen; p < oldLen; p++) sbuf[o + p] = ' ';
            };
            if (type == 0) {
                setStr(0x04, q.Mfg);
            } else if (type == 1) {
                setStr(0x04, q.Mfg);
                setStr(0x05, q.Product);
                setStr(0x07, q.Serial);
                if (len >= 0x18) RtlCopyMemory(nf + 0x08, q.Uuid, 16);
            } else if (type == 2) {
                setStr(0x04, q.Mfg);
                setStr(0x07, q.BoardSerial);
            } else if (type == 3) {
                setStr(0x06, q.ChassisSerial);
            }
            if (outLen + len + used + 1 > sizeof(out)) return false;
            RtlCopyMemory(out + outLen + len, sbuf, used);
            out[outLen + len + used] = 0;
            outLen += len + used + 1;
            pos = sp;
            if (type == 127) { sawEnd = true; break; }
        }
        if (!sawEnd && pos != blobLen) return false;
        if (outLen > blobLen) return false;
        const UINT32 lenField = outLen - 8;
        out[4] = (UINT8)(lenField);
        out[5] = (UINT8)(lenField >> 8);
        out[6] = (UINT8)(lenField >> 16);
        out[7] = (UINT8)(lenField >> 24);
        RtlZeroMemory(blob, blobLen);
        RtlCopyMemory(blob, out, outLen);
        return true;
    }
    static void ScanSmbios(const Request& q, LONG gen)
    {
        PHYSICAL_MEMORY_RANGE* ranges = MmGetPhysicalMemoryRanges();
        if (!ranges) return;
        const ULONG kChunk = 0x100000;
        for (PHYSICAL_MEMORY_RANGE* r = ranges; r->NumberOfBytes.QuadPart != 0; r++)
        {
            UINT64 start = r->BaseAddress.QuadPart & ~0xFFFULL;
            UINT64 end = r->BaseAddress.QuadPart + (UINT64)r->NumberOfBytes.QuadPart;
            for (UINT64 pa = start; pa < end;)
            {
                SIZE_T size = (SIZE_T)min((UINT64)kChunk, end - pa);
                PHYSICAL_ADDRESS base; base.QuadPart = pa;
                PUINT8 map = (PUINT8)MmMapIoSpaceEx(base, size, PAGE_READONLY);
                if (!map) { pa += 0x1000; continue; }
                for (SIZE_T pg = 0; pg + 0x1000 <= size; pg += 0x1000)
                {
                    PUINT8 page = map + pg;
                    const UINT64 gpa = pa + pg;
                    if (AlreadyShadowed(gpa)) continue;
                    for (SIZE_T o = 0; o < 0xF00; o++)
                    {
                        if ((page[o] > 1) || (page[o + 1] < 2) || (page[o + 1] > 3)) continue;
                        if (page[o + 2] > 9 || page[o + 3] > 9) continue;
                        const UINT32 len = *(const UINT32*)(page + o + 4);
                        if (len < 0x20 || len > 0x0FF0 || o + 8 + len > 0x1000) continue;
                        if (page[o + 8] != 0 || page[o + 9] < 0x10 || page[o + 9] > 0x40) continue;
                        PVOID shadow = Utils::AllocatePageAligned(PAGE_SIZE);
                        if (!shadow) break;
                        PUINT8 dst = (PUINT8)shadow;
                        RtlCopyMemory(dst, page, 0x1000);
                        if (PatchSmbiosBlob(dst + o, len, q)) {
                            if (EnqueueShadow(gpa, shadow, gen))
                                g_SmbiosSpoofed++;
                            else
                                MmFreeContiguousMemory(shadow);
                        } else {
                            MmFreeContiguousMemory(shadow);
                        }
                        break;
                    }
                }
                MmUnmapIoSpace(map, size);
                pa += size;
            }
        }
        ExFreePool(ranges);
    }
    static VOID WorkerThread(PVOID)
    {
        LARGE_INTEGER iv;
        iv.QuadPart = -20000;
        for (;;)
        {
            KeDelayExecutionThread(KernelMode, FALSE, &iv);
            if (InterlockedCompareExchange(&g_Req.State, 2, 1) != 1) continue;
            Request q = g_Req;
            const LONG gen = g_Gen;
            switch (q.Op)
            {
            case OpDisk:
                ScanReplace(q.A, q.LenA, q.B, q.LenB, gen);
                g_DiskSpoofed++;
                break;
            case OpMac:
                ScanReplace(q.A, q.LenA, q.B, q.LenB, gen);
                g_MacSpoofed++;
                break;
            case OpSmbios:
                ScanSmbios(q, gen);
                break;
            default: break;
            }
            InterlockedExchange(&g_Req.State, 0);
        }
    }
    bool Init()
    {
        RtlZeroMemory(&g_Req, sizeof(g_Req));
        HANDLE h = nullptr;
        NTSTATUS st = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, nullptr, nullptr, nullptr,
                                           WorkerThread, nullptr);
        if (NT_SUCCESS(st) && h) ZwClose(h);
        return NT_SUCCESS(st);
    }
    void RegisterVp(const ULONG cpu, SVM::PVIRTUAL_PROCESSOR_DATA vp)
    {
        if (cpu < kMaxVps) g_Vps[cpu] = vp;
    }
    void ProcessPendingAtExit(SVM::PVIRTUAL_PROCESSOR_DATA vp)
    {
        if (g_PendingCount <= 0) return;
        SVM::PSHARED_VIRTUAL_PROCESSOR_DATA shared = vp->HostStackLayout.SharedVpData;
        const LONG gen = g_Gen;
        for (;;)
        {
            const LONG idx = (LONG)_InterlockedDecrement(&g_PendingCount);
            if (idx < 0) { _InterlockedIncrement(&g_PendingCount); break; }
            if (idx >= (LONG)kMaxPending) continue;
            PendingPage p = g_Pending[idx];
            if (!p.ShadowVa) continue;
            if (p.Gen != gen) continue;
            const UINT64 shadowPa = MmGetPhysicalAddress(p.ShadowVa).QuadPart;
            InstallShadow(shared, p.Gpa, shadowPa);
        }
        for (ULONG i = 0; i < kMaxVps; i++)
            if (g_Vps[i]) g_Vps[i]->GuestVmcb.ControlArea.TlbControl = 1;
    }
    UINT64 HandleVmCall(SVM::PVIRTUAL_PROCESSOR_DATA vp, UINT64 command, UINT64 arg1, UINT64 arg2)
    {
        const UINT32 pageIdx = (UINT32)vp->HostStackLayout.ProcessorIndex;
        if (InterlockedCompareExchange(&g_Req.State, 3, 0) != 0) return 0xFFFFULL;
        if (arg2 == 0 || (arg2 & 0xFFFULL) != 0 || arg2 >= (1ULL << 48))
        {
            InterlockedExchange(&g_Req.State, 0);
            return 0xFFFFULL;
        }
        if (command == 100)
        {
            Request q; RtlZeroMemory(&q, sizeof(q));
            q.Op = OpSmbios;
            UINT8 raw[64 + 16 + 64 + 64 + 64 + 64];
            if (!GuestRead(pageIdx, arg2, arg1, raw, sizeof(raw)))
            {
                InterlockedExchange(&g_Req.State, 0);
                return 0xFFFFULL;
            }
            RtlCopyMemory(q.Serial, raw, 64);
            RtlCopyMemory(q.Uuid, raw + 64, 16);
            RtlCopyMemory(q.Mfg, raw + 80, 64);
            RtlCopyMemory(q.Product, raw + 144, 64);
            RtlCopyMemory(q.BoardSerial, raw + 208, 64);
            RtlCopyMemory(q.ChassisSerial, raw + 272, 64);
            q.Serial[63] = 0;
            q.Mfg[63] = 0;
            q.Product[63] = 0;
            q.BoardSerial[63] = 0;
            q.ChassisSerial[63] = 0;
            g_Req = q;
            InterlockedExchange(&g_Req.State, 1);
            return 0;
        }
        if (command == 101 || command == 102)
        {
            Request q; RtlZeroMemory(&q, sizeof(q));
            UINT8 raw[264];
            RtlZeroMemory(raw, sizeof(raw));
            const UINT32 rawLen = (command == 101) ? 260 : 16;
            if (!GuestRead(pageIdx, arg2, arg1, raw, rawLen))
            {
                InterlockedExchange(&g_Req.State, 0);
                return 0xFFFFULL;
            }
            if (command == 101) {
                q.Op = OpDisk;
                RtlCopyMemory(q.A, raw, 128);
                RtlCopyMemory(q.B, raw + 128, 128);
                q.A[127] = 0;
                q.B[127] = 0;
                q.LenA = (UINT32)strlen((const char*)q.A);
                q.LenB = (UINT32)strlen((const char*)q.B);
                if (q.LenA == 0 || q.LenA != q.LenB)
                {
                    InterlockedExchange(&g_Req.State, 0);
                    return 0xFFFFULL;
                }
            } else {
                q.Op = OpMac;
                RtlCopyMemory(q.A, raw, 6);
                RtlCopyMemory(q.B, raw + 6, 6);
                q.LenA = q.LenB = 6;
            }
            g_Req = q;
            InterlockedExchange(&g_Req.State, 1);
            return 0;
        }
        InterlockedExchange(&g_Req.State, 0);
        return 0xFFFFULL;
    }
    UINT64 UnspoofAllAtRoot(SVM::PVIRTUAL_PROCESSOR_DATA vp)
    {
        (void)vp;
        _InterlockedIncrement(&g_Gen);
        InterlockedExchange(&g_Req.State, 0);
        const LONG n = g_ShadowCount;
        for (LONG i = n - 1; i >= 0; i--)
            if (g_Shadows[i].Leaf) {
                InterlockedExchange64((volatile LONG64*)g_Shadows[i].Leaf, (LONG64)g_Shadows[i].Orig);
                g_Shadows[i].Leaf = nullptr;
            }
        _InterlockedExchange(&g_ShadowCount, 0);
        _InterlockedExchange(&g_ShadowGpaCount, 0);
        _InterlockedExchange(&g_PendingCount, 0);
        _InterlockedExchange(&g_PendingReserved, 0);
        g_DiskSpoofed = g_MacSpoofed = g_SmbiosSpoofed = 0;
        for (ULONG i = 0; i < kMaxVps; i++)
            if (g_Vps[i]) g_Vps[i]->GuestVmcb.ControlArea.TlbControl = 1;
        return 0;
    }
}
