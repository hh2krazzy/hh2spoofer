#include <ntifs.h>
#include "../hh2vi_spoof.h"
#include "../hh2vi_ad.h"
NTKERNELAPI
PHYSICAL_MEMORY_RANGE *
MmGetPhysicalMemoryRanges (
    VOID
    );
typedef struct _HH2_REQUEST
{
    LONG State;
    UINT32 Op;
    UINT32 LenA, LenB;
    UINT8 A[128];
    UINT8 B[128];
    char Serial[64];
    UINT8 Uuid[16];
    char Mfg[64];
    char Product[64];
    char BoardSerial[64];
    char ChassisSerial[64];
} HH2_REQUEST;
static HH2_REQUEST g_Req;
typedef struct _HH2_PAGE { UINT64 Gpa; PVOID ShadowVa; LONG Gen; } HH2_PAGE;
#define HH2_MAX_PENDING 256
static HH2_PAGE g_Pending[HH2_MAX_PENDING];
static volatile LONG g_PendingReserved;
static volatile LONG g_PendingCount;
static volatile LONG g_Generation;
#define HH2_MAX_SHADOW_GPA 512
static UINT64 g_ShadowGpa[HH2_MAX_SHADOW_GPA];
static volatile LONG g_ShadowGpaCount;
#define HH2_MAX_VPS 256
static void* g_Vps[HH2_MAX_VPS];
static volatile LONG g_VpCount;
static UINT32 g_DiskSpoofed, g_MacSpoofed, g_SmbiosSpoofed;
void Hh2SpoofRegisterVp(UINT32 cpu, void* vp)
{
    if (cpu < HH2_MAX_VPS) g_Vps[cpu] = vp;
    if (vp) _InterlockedIncrement(&g_VpCount);
}
static BOOLEAN AlreadyShadowed(UINT64 gpa)
{
    LONG i, n = g_ShadowGpaCount;
    if (n > HH2_MAX_SHADOW_GPA) n = HH2_MAX_SHADOW_GPA;
    for (i = 0; i < n; i++) if (g_ShadowGpa[i] == gpa) return TRUE;
    return FALSE;
}
static PVOID AllocateShadowPage(VOID)
{
    PHYSICAL_ADDRESS hi;
    hi.QuadPart = MAXULONG64;
    return MmAllocateContiguousMemory(PAGE_SIZE, hi);
}
static BOOLEAN EnqueueShadow(UINT64 gpa, PVOID shadowVa, LONG gen)
{
    LONG s = _InterlockedIncrement(&g_PendingReserved) - 1;
    LONG g;
    if (s >= HH2_MAX_PENDING) { _InterlockedDecrement(&g_PendingReserved); return FALSE; }
    if (gen != g_Generation) { _InterlockedDecrement(&g_PendingReserved); return FALSE; }
    g_Pending[s].Gpa = gpa;
    g_Pending[s].ShadowVa = shadowVa;
    g_Pending[s].Gen = gen;
    _InterlockedIncrement(&g_PendingCount);
    g = _InterlockedIncrement(&g_ShadowGpaCount) - 1;
    if (g < HH2_MAX_SHADOW_GPA) g_ShadowGpa[g] = gpa;
    return TRUE;
}
static PUCHAR FindBytes(PUCHAR buf, ULONG len, const UCHAR* pat, ULONG patLen)
{
    ULONG i;
    if (!patLen || patLen > len) return NULL;
    for (i = 0; i + patLen <= len; i++)
        if (buf[i] == pat[0] && RtlCompareMemory(buf + i, pat, patLen) == patLen)
            return buf + i;
    return NULL;
}
static VOID ScanReplace(const UCHAR* oldPat, ULONG oldLen, const UCHAR* newPat, ULONG newLen, LONG gen)
{
    PHYSICAL_MEMORY_RANGE* ranges;
    PHYSICAL_MEMORY_RANGE* r;
    const ULONG kChunk = 0x100000;
    if (oldLen == 0 || oldLen != newLen) return;
    ranges = MmGetPhysicalMemoryRanges();
    if (!ranges) return;
    for (r = ranges; r->NumberOfBytes.QuadPart != 0; r++) {
        UINT64 start = r->BaseAddress.QuadPart & ~0xFFFULL;
        UINT64 end = r->BaseAddress.QuadPart + (UINT64)r->NumberOfBytes.QuadPart;
        UINT64 pa = start;
        while (pa < end) {
            SIZE_T size = (SIZE_T)min((UINT64)kChunk, end - pa);
            PHYSICAL_ADDRESS base;
            PUCHAR map;
            SIZE_T off;
            base.QuadPart = pa;
            map = (PUCHAR)MmMapIoSpaceEx(base, size, PAGE_READONLY);
            if (!map) { pa += 0x1000; continue; }
            for (off = 0; off + 0x1000 <= size; off += 0x1000) {
                PUCHAR page = map + off;
                UINT64 gpa = pa + off;
                PUCHAR shadow;
                PUCHAR dst;
                ULONG replaced = 0, i;
                if (!FindBytes(page, 0x1000, oldPat, oldLen)) continue;
                if (AlreadyShadowed(gpa)) continue;
                shadow = (PUCHAR)AllocateShadowPage();
                if (!shadow) continue;
                dst = shadow;
                RtlCopyMemory(dst, page, 0x1000);
                for (i = 0; i + oldLen <= 0x1000; ) {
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
static BOOLEAN PatchSmbiosBlob(PUCHAR blob, UINT32 blobLen, const HH2_REQUEST* q)
{
    UCHAR out[0x1000];
    UINT32 outLen = 8, pos = 8;
    BOOLEAN sawEnd = FALSE;
    if (blobLen < 0x20 || blobLen > 0x0FF0) return FALSE;
    RtlCopyMemory(out, blob, 8);
    while (pos + 4 <= blobLen) {
        UINT8 type = blob[pos];
        UINT8 len = blob[pos + 1];
        PUCHAR nf;
        UINT32 sp;
        char sbuf[512];
        UINT32 used = 0;
        UINT8 sc = 0;
        UINT8 field;
        if (len < 4 || pos + len > blobLen) return FALSE;
        if (outLen + len > sizeof(out) - 2) return FALSE;
        RtlCopyMemory(out + outLen, blob + pos, len);
        nf = out + outLen;
        sp = pos + len;
        while (sp < blobLen && blob[sp] != 0 && sc < 16) {
            const char* s = (const char*)(blob + sp);
            UINT32 l = (UINT32)strlen(s);
            if (used + l + 1 > sizeof(sbuf)) return FALSE;
            RtlCopyMemory(sbuf + used, s, l);
            sbuf[used + l] = 0;
            used += l + 1; sc++;
            sp += l + 1;
        }
        sp += 1;
        if (sp < blobLen && blob[sp] == 0) sp++;
        for (field = 0; field < 2; field++) {
            struct { UINT8 off; const char* val; } repl[4];
            UINT8 nr = 0, ri;
            if (type == 0) {
                repl[0].off = 0x04; repl[0].val = q->Mfg; nr = 1;
            } else if (type == 1) {
                repl[0].off = 0x04; repl[0].val = q->Mfg;
                repl[1].off = 0x05; repl[1].val = q->Product;
                repl[2].off = 0x07; repl[2].val = q->Serial;
                nr = 3;
            } else if (type == 2) {
                repl[0].off = 0x04; repl[0].val = q->Mfg;
                repl[1].off = 0x07; repl[1].val = q->BoardSerial;
                nr = 2;
            } else if (type == 3) {
                repl[0].off = 0x06; repl[0].val = q->ChassisSerial;
                nr = 1;
            }
            for (ri = 0; ri < nr; ri++) {
                UINT8 off = repl[ri].off;
                const char* rv = repl[ri].val;
                UINT8 idx;
                UINT32 o = 0, oldLen, newLen, k;
                UINT8 bi;
                if (off >= len || !rv || !*rv) continue;
                idx = nf[off];
                if (idx == 0 || idx > sc) continue;
                for (bi = 1; bi < idx; bi++) o += (UINT32)strlen(sbuf + o) + 1;
                if (o >= used) continue;
                oldLen = (UINT32)strlen(sbuf + o);
                newLen = (UINT32)strlen(rv);
                if (newLen > oldLen) continue;
                RtlCopyMemory(sbuf + o, rv, newLen);
                for (k = newLen; k < oldLen; k++) sbuf[o + k] = ' ';
            }
            if (type == 1 && len >= 0x18) RtlCopyMemory(nf + 0x08, q->Uuid, 16);
            field = 2;
        }
        if (outLen + len + used + 1 > sizeof(out)) return FALSE;
        RtlCopyMemory(out + outLen + len, sbuf, used);
        out[outLen + len + used] = 0;
        outLen += len + used + 1;
        pos = sp;
        if (type == 127) { sawEnd = TRUE; break; }
    }
    if (!sawEnd && pos != blobLen) return FALSE;
    if (outLen > blobLen) return FALSE;
    {
        UINT32 lenField = outLen - 8;
        out[4] = (UCHAR)(lenField);
        out[5] = (UCHAR)(lenField >> 8);
        out[6] = (UCHAR)(lenField >> 16);
        out[7] = (UCHAR)(lenField >> 24);
    }
    RtlZeroMemory(blob, blobLen);
    RtlCopyMemory(blob, out, outLen);
    return TRUE;
}
static VOID ScanSmbios(const HH2_REQUEST* q, LONG gen)
{
    PHYSICAL_MEMORY_RANGE* ranges = MmGetPhysicalMemoryRanges();
    PHYSICAL_MEMORY_RANGE* r;
    const ULONG kChunk = 0x100000;
    if (!ranges) return;
    for (r = ranges; r->NumberOfBytes.QuadPart != 0; r++) {
        UINT64 start = r->BaseAddress.QuadPart & ~0xFFFULL;
        UINT64 end = r->BaseAddress.QuadPart + (UINT64)r->NumberOfBytes.QuadPart;
        UINT64 pa = start;
        while (pa < end) {
            SIZE_T size = (SIZE_T)min((UINT64)kChunk, end - pa);
            PHYSICAL_ADDRESS base;
            PUCHAR map;
            SIZE_T pg;
            base.QuadPart = pa;
            map = (PUCHAR)MmMapIoSpaceEx(base, size, PAGE_READONLY);
            if (!map) { pa += 0x1000; continue; }
            for (pg = 0; pg + 0x1000 <= size; pg += 0x1000) {
                PUCHAR page = map + pg;
                UINT64 gpa = pa + pg;
                SIZE_T o;
                if (AlreadyShadowed(gpa)) continue;
                for (o = 0; o < 0xF00; o++) {
                    UINT32 len;
                    PUCHAR shadow;
                    if ((page[o] > 1) || (page[o + 1] < 2) || (page[o + 1] > 3)) continue;
                    if (page[o + 2] > 9 || page[o + 3] > 9) continue;
                    len = *(const UINT32*)(page + o + 4);
                    if (len < 0x20 || len > 0x0FF0 || o + 8 + len > 0x1000) continue;
                    if (page[o + 8] != 0 || page[o + 9] < 0x10 || page[o + 9] > 0x40) continue;
                    shadow = (PUCHAR)AllocateShadowPage();
                    if (!shadow) break;
                    RtlCopyMemory(shadow, page, 0x1000);
                    if (PatchSmbiosBlob(shadow + o, len, q)) {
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
static VOID WorkerThread(PVOID Context)
{
    LARGE_INTEGER iv;
    UNREFERENCED_PARAMETER(Context);
    iv.QuadPart = -20000;
    for (;;) {
        KeDelayExecutionThread(KernelMode, FALSE, &iv);
        if (InterlockedCompareExchange(&g_Req.State, 2, 1) != 1) continue;
        {
            LONG gen = g_Generation;
            switch (g_Req.Op) {
            case 101:
                ScanReplace(g_Req.A, g_Req.LenA, g_Req.B, g_Req.LenB, gen);
                g_DiskSpoofed++;
                break;
            case 102:
                ScanReplace(g_Req.A, g_Req.LenA, g_Req.B, g_Req.LenB, gen);
                g_MacSpoofed++;
                break;
            case 100:
                ScanSmbios(&g_Req, gen);
                break;
            default: break;
            }
        }
        InterlockedExchange(&g_Req.State, 0);
    }
}
int Hh2SpoofInit(void)
{
    HANDLE h = NULL;
    NTSTATUS st;
    Hh2EptInitPool();
    RtlZeroMemory(&g_Req, sizeof(g_Req));
    st = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, WorkerThread, NULL);
    if (NT_SUCCESS(st) && h) ZwClose(h);
    return NT_SUCCESS(st) ? 1 : 0;
}
#define HH2_CR4_SMAP (1ULL << 21)
static BOOLEAN Hh2ReadUser(PVOID Dst, PVOID Src, SIZE_T Size)
{
    UINT64 cr4 = __readcr4();
    BOOLEAN ok = FALSE;
    __writecr4(cr4 & ~HH2_CR4_SMAP);
    __try {
        ProbeForRead(Src, Size, 1);
        RtlCopyMemory(Dst, Src, Size);
        ok = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    __writecr4(cr4);
    return ok;
}
UINT64 Hh2SpoofVmCall(UINT64 command, UINT64 arg1, UINT64 arg2)
{
    UINT64 savedCr3;
    UINT64 guestCr3;
    UINT8 raw[336];
    BOOLEAN ok;
    UNREFERENCED_PARAMETER(arg2);
    if (InterlockedCompareExchange(&g_Req.State, 3, 0) != 0) return 0xFFFFULL;
    if (command != 100 && command != 101 && command != 102) {
        InterlockedExchange(&g_Req.State, 0);
        return 0xFFFFULL;
    }
    if (arg1 < 0x10000 || arg1 > 0x7FFFFFFFFFFFULL) {
        InterlockedExchange(&g_Req.State, 0);
        return 0xFFFFULL;
    }
    guestCr3 = Hh2GuestCr3() & ~0xFFFULL;
    if (guestCr3 == 0 || guestCr3 >= (1ULL << 48)) {
        InterlockedExchange(&g_Req.State, 0);
        return 0xFFFFULL;
    }
    RtlZeroMemory(raw, sizeof(raw));
    savedCr3 = __readcr3();
    __writecr3(guestCr3);
    if (command == 100)
        ok = Hh2ReadUser(raw, (PVOID)arg1, 336);
    else if (command == 101)
        ok = Hh2ReadUser(raw, (PVOID)arg1, 260);
    else
        ok = Hh2ReadUser(raw, (PVOID)arg1, 16);
    __writecr3(savedCr3);
    if (!ok) {
        InterlockedExchange(&g_Req.State, 0);
        return 0xFFFFULL;
    }
    RtlZeroMemory(&g_Req, sizeof(g_Req));
    if (command == 100) {
        RtlCopyMemory(g_Req.Serial, raw, 64);
        RtlCopyMemory(g_Req.Uuid, raw + 64, 16);
        RtlCopyMemory(g_Req.Mfg, raw + 80, 64);
        RtlCopyMemory(g_Req.Product, raw + 144, 64);
        RtlCopyMemory(g_Req.BoardSerial, raw + 208, 64);
        RtlCopyMemory(g_Req.ChassisSerial, raw + 272, 64);
        g_Req.Serial[63] = 0;
        g_Req.Mfg[63] = 0;
        g_Req.Product[63] = 0;
        g_Req.BoardSerial[63] = 0;
        g_Req.ChassisSerial[63] = 0;
        g_Req.Op = 100;
    } else if (command == 101) {
        RtlCopyMemory(g_Req.A, raw, 128);
        RtlCopyMemory(g_Req.B, raw + 128, 128);
        g_Req.A[127] = 0;
        g_Req.B[127] = 0;
        g_Req.LenA = (UINT32)strlen((const char*)g_Req.A);
        g_Req.LenB = (UINT32)strlen((const char*)g_Req.B);
        if (g_Req.LenA == 0 || g_Req.LenA != g_Req.LenB) {
            InterlockedExchange(&g_Req.State, 0);
            return 0xFFFFULL;
        }
        g_Req.Op = 101;
    } else {
        RtlCopyMemory(g_Req.A, raw, 6);
        RtlCopyMemory(g_Req.B, raw + 6, 6);
        g_Req.LenA = g_Req.LenB = 6;
        g_Req.Op = 102;
    }
    InterlockedExchange(&g_Req.State, 1);
    return 0;
}
UINT64 Hh2SpoofUnspoof(void)
{
    InterlockedIncrement(&g_Generation);
    InterlockedExchange(&g_Req.State, 0);
    InterlockedExchange(&g_PendingCount, 0);
    InterlockedExchange(&g_PendingReserved, 0);
    InterlockedExchange(&g_ShadowGpaCount, 0);
    Hh2EptReset();
    Hh2EptFlush();
    g_DiskSpoofed = g_MacSpoofed = g_SmbiosSpoofed = 0;
    return 0;
}
void Hh2SpoofProcessPendingRoot(void)
{
    LONG idx;
    LONG c;
    LONG gen;
    if (g_PendingCount <= 0) return;
    if (!Hh2EptTryLock()) return;
    gen = g_Generation;
    for (;;) {
        idx = (LONG)_InterlockedDecrement(&g_PendingCount);
        if (idx < 0) { _InterlockedIncrement(&g_PendingCount); break; }
        if (idx >= HH2_MAX_PENDING) continue;
        {
            HH2_PAGE p = g_Pending[idx];
            UINT64 shadowPa;
            if (!p.ShadowVa) continue;
            if (p.Gen != gen) continue;
            shadowPa = MmGetPhysicalAddress(p.ShadowVa).QuadPart;
            for (c = 0; c < HH2_MAX_VPS; c++)
                if (g_Vps[c]) Hh2EptInstall(g_Vps[c], p.Gpa, shadowPa);
        }
    }
    Hh2EptFlush();
    Hh2EptUnlock();
}
