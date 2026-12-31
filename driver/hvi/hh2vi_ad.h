#pragma once
#include <basetsd.h>
typedef struct _HH2_REGS
{
    UINT64 Rax;
    UINT64 Rbx;
    UINT64 Rcx;
    UINT64 Rdx;
    UINT64 Rsi;
    UINT64 Rdi;
    UINT64 Rbp;
    UINT64 R8;
    UINT64 R9;
    UINT64 R10;
    UINT64 R11;
    UINT64 R12;
    UINT64 R13;
    UINT64 R14;
    UINT64 R15;
} HH2_REGS, *PHH2_REGS;
void Hh2AdInit(UINT32 processorIndex);
void Hh2AdConfigure(UINT32 processorIndex, void* msrBitmapVa);
void Hh2AdEntry(UINT32 processorIndex);
void Hh2AdExit(UINT32 processorIndex);
int Hh2AdCpuid(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdMsrRead(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdMsrWrite(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdXsetbv(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdInvd(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdCrAccess(UINT32 processorIndex, HH2_REGS* regs);
int Hh2AdVmxInstruction(UINT32 processorIndex, HH2_REGS* regs);
UINT64 Hh2VmCall(UINT64 magic, UINT64 command, UINT64 arg1, UINT64 arg2);
UINT64 Hh2GuestCr3(VOID);
