#include "shv.h"
#include "hh2vi_ad.h"
#include "hh2vi_spoof.h"
DECLSPEC_NORETURN
VOID
KeBugCheckEx (
    _In_ UINT32 BugCheckCode,
    _In_ uintptr_t BugCheckParameter1,
    _In_ uintptr_t BugCheckParameter2,
    _In_ uintptr_t BugCheckParameter3,
    _In_ uintptr_t BugCheckParameter4
    );
static
VOID
ShvLoadHh2Regs (
    _In_ PCONTEXT Context,
    _Out_ PHH2_REGS Regs
    )
{
    Regs->Rax = Context->Rax; Regs->Rbx = Context->Rbx; Regs->Rcx = Context->Rcx;
    Regs->Rdx = Context->Rdx; Regs->Rsi = Context->Rsi; Regs->Rdi = Context->Rdi;
    Regs->Rbp = Context->Rbp;
    Regs->R8 = Context->R8;   Regs->R9 = Context->R9;   Regs->R10 = Context->R10;
    Regs->R11 = Context->R11; Regs->R12 = Context->R12; Regs->R13 = Context->R13;
    Regs->R14 = Context->R14; Regs->R15 = Context->R15;
}
static
VOID
ShvStoreHh2Regs (
    _In_ const HH2_REGS* Regs,
    _Inout_ PCONTEXT Context
    )
{
    Context->Rax = Regs->Rax; Context->Rbx = Regs->Rbx; Context->Rcx = Regs->Rcx;
    Context->Rdx = Regs->Rdx; Context->Rsi = Regs->Rsi; Context->Rdi = Regs->Rdi;
    Context->Rbp = Regs->Rbp;
    Context->R8 = Regs->R8;   Context->R9 = Regs->R9;   Context->R10 = Regs->R10;
    Context->R11 = Regs->R11; Context->R12 = Regs->R12; Context->R13 = Regs->R13;
    Context->R14 = Regs->R14; Context->R15 = Regs->R15;
}
uintptr_t
FORCEINLINE
ShvVmxRead (
    _In_ UINT32 VmcsFieldId
    )
{
    size_t FieldData;
    __vmx_vmread(VmcsFieldId, &FieldData);
    return FieldData;
}
DECLSPEC_NORETURN
VOID
ShvVmxResume (
    VOID
    )
{
    if (__vmx_vmresume() != 0)
    {
        const UINT32 errorCode = (UINT32)ShvVmxRead(VM_INSTRUCTION_ERROR);
        ShvOsDebugPrint("SHV: VMRESUME failed (VM-instruction error 0x%X)\n", errorCode);
        KeBugCheckEx(0x564D5253u, errorCode, 0, 0, 0);
    }
    for (;;) { }
}
INT32
ShvVmxLaunch (
    VOID
    )
{
    INT32 failureCode;
    __vmx_vmlaunch();
    failureCode = (INT32)ShvVmxRead(VM_INSTRUCTION_ERROR);
    __vmx_off();
    return failureCode;
}
VOID
ShvVmxHandleInvd (
    VOID
    )
{
    __wbinvd();
}
VOID
ShvVmxHandleCpuid (
    _In_ PSHV_VP_STATE VpState
    )
{
    INT32 cpu_info[4];
    if ((VpState->VpRegs->Rax == 0x41414141) &&
        (VpState->VpRegs->Rcx == 0x42424242) &&
        ((ShvVmxRead(GUEST_CS_SELECTOR) & RPL_MASK) == DPL_SYSTEM))
    {
        VpState->ExitVm = TRUE;
        return;
    }
    __cpuidex(cpu_info, (INT32)VpState->VpRegs->Rax, (INT32)VpState->VpRegs->Rcx);
    if (VpState->VpRegs->Rax == 1)
    {
        cpu_info[2] |= HYPERV_HYPERVISOR_PRESENT_BIT;
    }
    else if (VpState->VpRegs->Rax == HYPERV_CPUID_INTERFACE)
    {
        cpu_info[0] = ' vhS';
    }
    VpState->VpRegs->Rax = cpu_info[0];
    VpState->VpRegs->Rbx = cpu_info[1];
    VpState->VpRegs->Rcx = cpu_info[2];
    VpState->VpRegs->Rdx = cpu_info[3];
}
VOID
ShvVmxHandleXsetbv (
    _In_ PSHV_VP_STATE VpState
    )
{
    _xsetbv((UINT32)VpState->VpRegs->Rcx,
            VpState->VpRegs->Rdx << 32 |
            VpState->VpRegs->Rax);
}
VOID
ShvVmxHandleVmx (
    _In_ PSHV_VP_STATE VpState
    )
{
    VpState->GuestEFlags |= 0x1;
    __vmx_vmwrite(GUEST_RFLAGS, VpState->GuestEFlags);
}
VOID
ShvVmxHandleExit (
    _In_ PSHV_VP_STATE VpState
    )
{
    UINT8 advanced = FALSE;
    const UINT32 processorIndex = (UINT32)ShvOsGetCurrentProcessorNumber();
    HH2_REGS adRegs;
    Hh2SpoofProcessPendingRoot();
    switch (VpState->ExitReason)
    {
    case EXIT_REASON_CPUID:
        if ((VpState->VpRegs->Rax == 0x41414141) &&
            (VpState->VpRegs->Rcx == 0x42424242) &&
            ((ShvVmxRead(GUEST_CS_SELECTOR) & RPL_MASK) == DPL_SYSTEM))
        {
            VpState->GuestRip += ShvVmxRead(VM_EXIT_INSTRUCTION_LEN);
            VpState->ExitVm = TRUE;
            return;
        }
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdCpuid(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    case EXIT_REASON_INVD:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdInvd(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    case EXIT_REASON_XSETBV:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdXsetbv(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    case EXIT_REASON_MSR_READ:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdMsrRead(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    case EXIT_REASON_MSR_WRITE:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdMsrWrite(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    case EXIT_REASON_CR_ACCESS:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        if (Hh2AdCrAccess(processorIndex, &adRegs))
        {
            ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
            advanced = TRUE;
        }
        else
        {
            ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        }
        break;
    case EXIT_REASON_VMCALL: {
        const UINT64 magic = VpState->VpRegs->Rcx;
        UINT64 cmd = VpState->VpRegs->Rdx;
        if (magic != 0xfeed3ULL) {
            VpState->VpRegs->Rax = 0xFFFFULL;
        } else if (cmd == 100 || cmd == 101 || cmd == 102) {
            VpState->VpRegs->Rax = Hh2SpoofVmCall(cmd, VpState->VpRegs->R8, VpState->VpRegs->R9);
        } else if (cmd == 106) {
            VpState->VpRegs->Rax = Hh2SpoofUnspoof();
        } else {
            VpState->VpRegs->Rax = Hh2VmCall(magic, cmd, VpState->VpRegs->R8, VpState->VpRegs->R9);
        }
        break;
    }
    case EXIT_REASON_VMCLEAR:
    case EXIT_REASON_VMLAUNCH:
    case EXIT_REASON_VMPTRLD:
    case EXIT_REASON_VMPTRST:
    case EXIT_REASON_VMREAD:
    case EXIT_REASON_VMRESUME:
    case EXIT_REASON_VMWRITE:
    case EXIT_REASON_VMXOFF:
    case EXIT_REASON_VMXON:
        ShvLoadHh2Regs(VpState->VpRegs, &adRegs);
        Hh2AdVmxInstruction(processorIndex, &adRegs);
        ShvStoreHh2Regs(&adRegs, VpState->VpRegs);
        advanced = TRUE;
        break;
    default:
        break;
    }
    if (advanced == FALSE)
    {
        VpState->GuestRip += ShvVmxRead(VM_EXIT_INSTRUCTION_LEN);
        __vmx_vmwrite(GUEST_RIP, VpState->GuestRip);
    }
}
DECLSPEC_NORETURN
VOID
ShvVmxEntryHandler (
    _In_ PCONTEXT Context
    )
{
    SHV_VP_STATE guestContext;
    PSHV_VP_DATA vpData;
    Hh2AdEntry((UINT32)ShvOsGetCurrentProcessorNumber());
    Context->Rcx = *(UINT64*)((uintptr_t)Context - sizeof(Context->Rcx));
    vpData = (VOID*)((uintptr_t)(Context + 1) - KERNEL_STACK_SIZE);
    guestContext.GuestEFlags = ShvVmxRead(GUEST_RFLAGS);
    guestContext.GuestRip = ShvVmxRead(GUEST_RIP);
    guestContext.GuestRsp = ShvVmxRead(GUEST_RSP);
    guestContext.ExitReason = ShvVmxRead(VM_EXIT_REASON) & 0xFFFF;
    guestContext.VpRegs = Context;
    guestContext.ExitVm = FALSE;
    ShvVmxHandleExit(&guestContext);
    if (guestContext.ExitVm != FALSE)
    {
        Context->Rax = (uintptr_t)vpData >> 32;
        Context->Rbx = (uintptr_t)vpData & 0xFFFFFFFF;
        Context->Rcx = 0x43434343;
        ShvOsUnprepareProcessor(vpData);
        __writecr3(ShvVmxRead(GUEST_CR3));
        Context->Rsp = guestContext.GuestRsp;
        Context->Rip = (UINT64)guestContext.GuestRip;
        Context->EFlags = (UINT32)guestContext.GuestEFlags;
        __vmx_off();
    }
    else
    {
        Context->Rsp += sizeof(Context->Rcx);
        Hh2AdExit((UINT32)ShvOsGetCurrentProcessorNumber());
        Context->Rip = (UINT64)ShvVmxResume;
    }
    ShvOsRestoreContext(Context);
}
