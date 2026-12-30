#include <ntifs.h>
#include "..\vmx_anti_detect.h"
#include "hh2vi_ad.h"
#define HH2_AD_MAX_PROCESSORS 64
static AD_VMX_VCPU_STATE g_vmxState[HH2_AD_MAX_PROCESSORS];
static void FromHh2(const HH2_REGS* in, VMX_GUEST_REGS* out)
{
    RtlZeroMemory(out, sizeof(*out));
    out->Rax = in->Rax; out->Rbx = in->Rbx; out->Rcx = in->Rcx; out->Rdx = in->Rdx;
    out->Rsi = in->Rsi; out->Rdi = in->Rdi; out->Rbp = in->Rbp;
    out->R8 = in->R8;   out->R9 = in->R9;   out->R10 = in->R10; out->R11 = in->R11;
    out->R12 = in->R12; out->R13 = in->R13; out->R14 = in->R14; out->R15 = in->R15;
}
static void ToHh2(const VMX_GUEST_REGS* in, HH2_REGS* out)
{
    out->Rax = in->Rax; out->Rbx = in->Rbx; out->Rcx = in->Rcx; out->Rdx = in->Rdx;
    out->Rsi = in->Rsi; out->Rdi = in->Rdi; out->Rbp = in->Rbp;
    out->R8 = in->R8;   out->R9 = in->R9;   out->R10 = in->R10; out->R11 = in->R11;
    out->R12 = in->R12; out->R13 = in->R13; out->R14 = in->R14; out->R15 = in->R15;
}
void Hh2AdInit(UINT32 processorIndex)
{
    if (processorIndex < HH2_AD_MAX_PROCESSORS)
        ad_vmx_init_vcpu(&g_vmxState[processorIndex], processorIndex);
}
void Hh2AdConfigure(UINT32 processorIndex, void* msrBitmapVa)
{
    if (processorIndex < HH2_AD_MAX_PROCESSORS)
        ad_vmx_configure_vmcs(&g_vmxState[processorIndex], (UINT8*)msrBitmapVa);
}
void Hh2AdEntry(UINT32 processorIndex)
{
    if (processorIndex < HH2_AD_MAX_PROCESSORS)
        ad_vmx_vmexit_entry(&g_vmxState[processorIndex]);
}
void Hh2AdExit(UINT32 processorIndex)
{
    if (processorIndex < HH2_AD_MAX_PROCESSORS)
        ad_vmx_vmexit_exit(&g_vmxState[processorIndex]);
}
#define HH2_AD_WRAP(ProcessIndex, Call, Regs)             \
    do {                                                  \
        VMX_GUEST_REGS r_;                                \
        if ((ProcessIndex) >= HH2_AD_MAX_PROCESSORS)      \
            return 0;                                     \
        FromHh2((Regs), &r_);                             \
        BOOLEAN ok_ = (Call);                             \
        ToHh2(&r_, (Regs));                               \
        return ok_ ? 1 : 0;                               \
    } while (0)
int Hh2AdCpuid(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_cpuid(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdMsrRead(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_msr_read(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdMsrWrite(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_msr_write(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdXsetbv(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_xsetbv(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdInvd(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_invd(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdCrAccess(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_cr_access(&g_vmxState[processorIndex], &r_), regs);
}
int Hh2AdVmxInstruction(UINT32 processorIndex, HH2_REGS* regs)
{
    HH2_AD_WRAP(processorIndex,
        ad_vmx_handle_vmx_instruction(&g_vmxState[processorIndex], &r_), regs);
}
static UINT64 Hh2LookupProcess(UINT64 ProcessId)
{
    PEPROCESS process = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)ProcessId, &process)) || !process)
        return 0;
    return (UINT64)process;
}
static UINT64 Hh2DirectoryBase(UINT64 Process)
{
    if (Process < 0xFFFF000000000000ULL)
        return 0;
    return *(volatile UINT64*)(Process + 0x28);
}
UINT64 Hh2VmCall(UINT64 magic, UINT64 command, UINT64 arg1, UINT64 arg2)
{
    UNREFERENCED_PARAMETER(arg2);
    if (magic != 0xfeed3ULL)
        return 0xFFFFULL;
    switch (command)
    {
    case 1:  return 0xdeadULL;
    case 2:  return Hh2LookupProcess(arg1);
    case 3:  return Hh2DirectoryBase(arg1);
    case 5:  return 0;
    case 106: return 0;
    default: return 0xFFFFULL;
    }
}
