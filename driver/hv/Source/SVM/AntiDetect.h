#pragma once
#include "../Global.h"
namespace AD
{
    void InitProcessor(ULONG processorIndex);
    void Configure(void* vmcb, void* msrpmVa, ULONG64 msrpmPa);
    void ExitEntry(ULONG processorIndex);
    void ExitExit(ULONG processorIndex, void* vmcb);
    bool HandleCpuid(ULONG processorIndex, void* vmcb, SVM::PGUEST_REGISTERS regs);
    bool HandleMsr(ULONG processorIndex, void* vmcb, SVM::PGUEST_REGISTERS regs);
    bool HandleXsetbv(ULONG processorIndex, void* vmcb, SVM::PGUEST_REGISTERS regs);
    bool HandleInvd(ULONG processorIndex, void* vmcb, SVM::PGUEST_REGISTERS regs);
}
