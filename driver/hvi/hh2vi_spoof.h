#pragma once
#include <basetsd.h>
void   Hh2SpoofRegisterVp(UINT32 cpu, void* vp);
int    Hh2SpoofInit(void);
UINT64 Hh2SpoofVmCall(UINT64 command, UINT64 arg1, UINT64 arg2);
UINT64 Hh2SpoofUnspoof(void);
void   Hh2SpoofProcessPendingRoot(void);
void   Hh2EptInitPool(void);
void*  Hh2EptAllocTable(void);
void   Hh2EptInstall(void* vp, UINT64 gpa, UINT64 shadowPa);
void   Hh2EptFlush(void);
void   Hh2EptReset(void);
int    Hh2EptTryLock(void);
void   Hh2EptUnlock(void);
