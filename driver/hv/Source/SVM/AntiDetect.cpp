#include "AntiDetect.h"
extern "C" {
#include "../../../svm_anti_detect.h"
}
namespace AD
{
    static const ULONG kMaxProcessors = 256;
    static AD_VCPU_STATE g_state[kMaxProcessors];
    static void CopyToAd(const SVM::PGUEST_REGISTERS in, GUEST_REGS* out)
    {
        RtlZeroMemory(out, sizeof(*out));
        out->Rax = in->Rax; out->Rbx = in->Rbx; out->Rcx = in->Rcx; out->Rdx = in->Rdx;
        out->Rsi = in->Rsi; out->Rdi = in->Rdi;
        out->R8 = in->R8;  out->R9 = in->R9;  out->R10 = in->R10; out->R11 = in->R11;
        out->R12 = in->R12; out->R13 = in->R13; out->R14 = in->R14; out->R15 = in->R15;
        out->Rbp = in->Rbp;
    }
    static void CopyFromAd(const GUEST_REGS& in, const SVM::PGUEST_REGISTERS out)
    {
        out->Rax = in.Rax; out->Rbx = in.Rbx; out->Rcx = in.Rcx; out->Rdx = in.Rdx;
        out->Rsi = in.Rsi; out->Rdi = in.Rdi;
        out->R8 = in.R8;  out->R9 = in.R9;  out->R10 = in.R10; out->R11 = in.R11;
        out->R12 = in.R12; out->R13 = in.R13; out->R14 = in.R14; out->R15 = in.R15;
        out->Rbp = in.Rbp;
    }
    void InitProcessor(const ULONG processorIndex)
    {
        if (processorIndex < kMaxProcessors)
            ad_init_vcpu(&g_state[processorIndex], processorIndex);
    }
    void Configure(void* vmcb, void* msrpmVa, const ULONG64 msrpmPa)
    {
        ad_configure_vmcb(vmcb, msrpmVa, msrpmPa);
    }
    void ExitEntry(const ULONG processorIndex)
    {
        if (processorIndex < kMaxProcessors)
            ad_vmexit_entry(&g_state[processorIndex]);
    }
    void ExitExit(const ULONG processorIndex, void* vmcb)
    {
        if (processorIndex < kMaxProcessors)
            ad_vmexit_exit(&g_state[processorIndex], vmcb);
    }
    bool HandleCpuid(const ULONG processorIndex, void* vmcb, const SVM::PGUEST_REGISTERS regs)
    {
        if (processorIndex >= kMaxProcessors) return false;
        GUEST_REGS adRegs;
        CopyToAd(regs, &adRegs);
        const BOOLEAN handled = ad_handle_cpuid(&g_state[processorIndex], vmcb, &adRegs);
        CopyFromAd(adRegs, regs);
        return handled != FALSE;
    }
    bool HandleMsr(const ULONG processorIndex, void* vmcb, const SVM::PGUEST_REGISTERS regs)
    {
        if (processorIndex >= kMaxProcessors) return false;
        GUEST_REGS adRegs;
        CopyToAd(regs, &adRegs);
        const BOOLEAN handled = ad_handle_msr(&g_state[processorIndex], vmcb, &adRegs);
        CopyFromAd(adRegs, regs);
        return handled != FALSE;
    }
    bool HandleXsetbv(const ULONG processorIndex, void* vmcb, const SVM::PGUEST_REGISTERS regs)
    {
        if (processorIndex >= kMaxProcessors) return false;
        GUEST_REGS adRegs;
        CopyToAd(regs, &adRegs);
        const BOOLEAN handled = ad_handle_xsetbv(&g_state[processorIndex], vmcb, &adRegs);
        CopyFromAd(adRegs, regs);
        return handled != FALSE;
    }
    bool HandleInvd(const ULONG processorIndex, void* vmcb, const SVM::PGUEST_REGISTERS regs)
    {
        if (processorIndex >= kMaxProcessors) return false;
        GUEST_REGS adRegs;
        CopyToAd(regs, &adRegs);
        const BOOLEAN handled = ad_handle_invd(&g_state[processorIndex], vmcb, &adRegs);
        CopyFromAd(adRegs, regs);
        return handled != FALSE;
    }
}
