#include "shv.h"
#include "hh2vi_spoof.h"
void ShvInvEpt(UINT64 Type, void* Descriptor);
#define HH2_EPT_TABLES  256
#define HH2_EPT_SHADOWS 1024
static void*  g_EptPool[HH2_EPT_TABLES];
static UINT32 g_EptPoolUsed;
struct Hh2EptTbl { UINT64 Pa; UINT64* Va; };
static struct Hh2EptTbl g_EptTbl[HH2_EPT_TABLES];
static UINT32 g_EptTblCount;
struct Hh2EptShadow { volatile UINT64* Leaf; UINT64 Orig; };
static struct Hh2EptShadow g_EptShadow[HH2_EPT_SHADOWS];
static volatile long g_EptShadowCount;
static PSHV_VP_DATA g_FirstVp;
static volatile long g_EptLock;
int Hh2EptTryLock(void)
{
    return _InterlockedCompareExchange(&g_EptLock, 1, 0) == 0;
}
void Hh2EptUnlock(void)
{
    _InterlockedExchange(&g_EptLock, 0);
}
void Hh2EptInitPool(void)
{
    UINT32 i;
    g_EptPoolUsed = 0;
    g_EptTblCount = 0;
    g_EptShadowCount = 0;
    g_FirstVp = 0;
    for (i = 0; i < HH2_EPT_TABLES; i++) {
        g_EptPool[i] = ShvOsAllocateContigousAlignedMemory(PAGE_SIZE);
        if (g_EptPool[i]) __stosq((UINT64*)g_EptPool[i], 0, PAGE_SIZE / sizeof(UINT64));
    }
}
void* Hh2EptAllocTable(void)
{
    if (g_EptPoolUsed >= HH2_EPT_TABLES) return 0;
    return g_EptPool[g_EptPoolUsed++];
}
void Hh2EptReset(void)
{
    long n, i;
    long spins = 0;
    while (!Hh2EptTryLock()) {
        if (++spins > 2000000) return;
    }
    n = g_EptShadowCount;
    for (i = n - 1; i >= 0; i--) {
        if (g_EptShadow[i].Leaf) {
            *(g_EptShadow[i].Leaf) = g_EptShadow[i].Orig;
            g_EptShadow[i].Leaf = 0;
        }
    }
    g_EptShadowCount = 0;
    Hh2EptUnlock();
}
static UINT64* Hh2EptVaFromPa(UINT64 pa)
{
    UINT32 i;
    pa &= ~0xFFFULL;
    for (i = 0; i < g_EptTblCount; i++)
        if (g_EptTbl[i].Pa == pa) return g_EptTbl[i].Va;
    return 0;
}
void Hh2EptInstall(void* vpOpaque, UINT64 gpa, UINT64 shadowPa)
{
    PSHV_VP_DATA vp = (PSHV_VP_DATA)vpOpaque;
    UINT32 i, j, k;
    UINT64 old, flags, base2m, tablePa;
    UINT64* pt;
    if (!vp) return;
    if (!vp->EptControls) return;
    if (!g_FirstVp) g_FirstVp = vp;
    i = (UINT32)((gpa >> 30) & 0x1FF);
    j = (UINT32)((gpa >> 21) & 0x1FF);
    k = (UINT32)((gpa >> 12) & 0x1FF);
    old = vp->Epde[i][j].AsUlonglong;
    flags = (old & 0x7FULL) & ~(1ULL << 7);
    if (old & (1ULL << 7)) {
        UINT64* tbl = (UINT64*)Hh2EptAllocTable();
        UINT32 t;
        if (!tbl) return;
        tablePa = ShvOsGetPhysicalAddress(tbl);
        if (!tablePa) return;
        base2m = (gpa >> 21) & ~0x1FFULL;
        for (t = 0; t < 512; t++)
            tbl[t] = ((base2m + t) << 21) | flags;
        if (g_EptTblCount < HH2_EPT_TABLES) {
            g_EptTbl[g_EptTblCount].Pa = tablePa & ~0xFFFULL;
            g_EptTbl[g_EptTblCount].Va = tbl;
            g_EptTblCount++;
        }
        vp->Epde[i][j].AsUlonglong = (tablePa & ~0xFFFULL) | (flags & 0x7ULL);
        pt = tbl;
    } else {
        pt = Hh2EptVaFromPa(old & 0x000FFFFFFFFFF000ULL);
        if (!pt) return;
    }
    if (g_EptShadowCount >= HH2_EPT_SHADOWS) return;
    g_EptShadow[g_EptShadowCount].Leaf = &pt[k];
    g_EptShadow[g_EptShadowCount].Orig = pt[k];
    g_EptShadowCount++;
    pt[k] = (pt[k] & ~0x000FFFFFFFFFF000ULL) | (shadowPa & ~0xFFFULL);
    pt[k] &= ~(1ULL << 7);
}
void Hh2EptFlush(void)
{
    UINT64 eptp;
    struct { UINT64 eptp; UINT64 reserved; } desc;
    if (!g_FirstVp) return;
    if (!g_FirstVp->EptControls) return;
    eptp = (g_FirstVp->EptPml4PhysicalAddress & ~0xFFFULL) | (3ULL << 3) | 6ULL;
    desc.eptp = eptp;
    desc.reserved = 0;
    ShvInvEpt(2, &desc);
}
