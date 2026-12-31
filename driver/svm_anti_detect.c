#include "svm_anti_detect.h"
static __forceinline void svm_advance_rip(PAD_VCPU_STATE state, void* vmcb, UINT32 fallback_len)
{
    if (state->has_nrips) {
        UINT64 nr = VMCB_U64(vmcb, VMCB_CTRL_NEXT_RIP);
        if (nr) {
            VMCB_U64(vmcb, VMCB_GUEST_RIP) = nr;
            return;
        }
    }
    VMCB_U64(vmcb, VMCB_GUEST_RIP) += fallback_len;
}
NTSTATUS ad_init_vcpu(PAD_VCPU_STATE state, ULONG processor_index)
{
    INT32 regs[4];
    if (!state) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(state, sizeof(*state));
    state->processor_index = processor_index;
    __cpuid(regs, 0);
    state->cpuid_max_leaf = regs[0];
    __cpuidex(regs, state->cpuid_max_leaf + 1, 0);
    state->cpuid_fallback[0] = regs[0];
    state->cpuid_fallback[1] = regs[1];
    state->cpuid_fallback[2] = regs[2];
    state->cpuid_fallback[3] = regs[3];
    __cpuid(regs, 1);
    state->cpuid_leaf1_ecx = regs[2];
    state->has_xsave = (((UINT32)state->cpuid_leaf1_ecx >> 26) & 1u) &&
                       (((UINT32)state->cpuid_leaf1_ecx >> 27) & 1u);
    state->xcr0_valid_mask = 0;
    if (state->has_xsave && state->cpuid_max_leaf >= 0xD) {
        __cpuidex(regs, 0xD, 0);
        state->xcr0_valid_mask = ((UINT64)(UINT32)regs[3] << 32) | (UINT64)(UINT32)regs[0];
    }
    state->efer_writable_mask = 0xE901ULL;
    __cpuid(regs, 0x80000000);
    if ((UINT32)regs[0] >= 0x80000021)
        state->efer_writable_mask |= 0x360000ULL;
    if ((UINT32)regs[0] >= 0x8000000A) {
        __cpuid(regs, 0x8000000A);
        state->has_nrips = ((UINT32)regs[3] >> 3) & 1u;
        state->has_tscrate = ((UINT32)regs[3] >> 4) & 1u;
    }
    state->host_xcr0 = state->has_xsave ? _xgetbv(0) : 1;
    state->guest_xcr0 = state->host_xcr0;
    state->xcr0_guest_dirty = 0;
    state->guest_tsc_adjust = 0;
    state->guest_tsc_aux = 0;
    state->guest_tsc_ratio = TSC_RATIO_DEFAULT;
    state->guest_vm_cr = 0;
    state->guest_vm_hsave_pa = 0;
    state->tsc_offset = 0;
    return STATUS_SUCCESS;
}
void ad_vmexit_entry(PAD_VCPU_STATE state)
{
    if (state->has_xsave && state->guest_xcr0 != state->host_xcr0) {
        _xsetbv(0, state->host_xcr0);
    }
}
void ad_vmexit_exit(PAD_VCPU_STATE state, void* vmcb)
{
    if (state->has_xsave && state->xcr0_guest_dirty) {
        if (state->guest_xcr0 != state->host_xcr0)
            _xsetbv(0, state->guest_xcr0);
    }
    VMCB_U64(vmcb, VMCB_CTRL_TSC_OFFSET) = (UINT64)state->tsc_offset;
}
static void msrpm_set_intercept(void* msrpm_va, UINT32 msr, BOOLEAN read, BOOLEAN write)
{
    UINT32 base_msr;
    UINT32 byte_offset_base;
    if (msr <= 0x1FFF) {
        base_msr = 0;
        byte_offset_base = 0x0000;
    } else if (msr >= 0xC0000000 && msr <= 0xC0001FFF) {
        base_msr = 0xC0000000;
        byte_offset_base = 0x0800;
    } else if (msr >= 0xC0010000 && msr <= 0xC0011FFF) {
        base_msr = 0xC0010000;
        byte_offset_base = 0x1000;
    } else {
        return;
    }
    UINT32 index = msr - base_msr;
    UINT32 byte_off = byte_offset_base + (index * 2 / 8);
    UINT32 bit_off = (index * 2) % 8;
    UINT8* byte_ptr = (UINT8*)msrpm_va + byte_off;
    UINT8 mask = (UINT8)(3u << bit_off);
    *byte_ptr &= (UINT8)~mask;
    if (read)
        *byte_ptr |= (UINT8)(1u << bit_off);
    if (write)
        *byte_ptr |= (UINT8)(1u << (bit_off + 1));
}
void ad_configure_vmcb(void* vmcb, void* msrpm_va, UINT64 msrpm_pa)
{
    INT32 cpuid1[4];
    INT32 cpuidN[4];
    UINT32 has_tscrate = 0;
    if (!vmcb || !msrpm_va) return;
    if (!msrpm_pa || (msrpm_pa & 0xFFF)) return;
    __cpuid(cpuid1, 1);
    __cpuid(cpuidN, 0x80000000);
    if ((UINT32)cpuidN[0] >= 0x8000000A) {
        __cpuid(cpuidN, 0x8000000A);
        has_tscrate = ((UINT32)cpuidN[3] >> 4) & 1u;
    }
    UINT32 misc1 = VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC1);
    UINT32 misc2 = VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC2);
    misc1 |= INTERCEPT_CPUID;
    misc1 |= INTERCEPT_INVD;
    misc1 |= INTERCEPT_INVLPGA;
    misc1 |= INTERCEPT_MSR_PROT;
    misc1 &= ~INTERCEPT_RDTSC;
    misc2 &= ~INTERCEPT_RDTSCP;
    misc2 |= INTERCEPT_VMMCALL;
    misc2 |= INTERCEPT_VMRUN | INTERCEPT_VMLOAD | INTERCEPT_VMSAVE |
             INTERCEPT_STGI  | INTERCEPT_CLGI   | INTERCEPT_SKINIT;
    if (cpuid1[2] & (1 << 26))
        misc2 |= INTERCEPT_XSETBV;
    VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC1) = misc1;
    VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC2) = misc2;
    VMCB_U64(vmcb, VMCB_CTRL_MSR_PERM_BASE) = msrpm_pa;
    VMCB_U64(vmcb, VMCB_GUEST_EFER) |= EFER_SVME;
    msrpm_set_intercept(msrpm_va, MSR_TSC,          TRUE,  TRUE);
    msrpm_set_intercept(msrpm_va, MSR_TSC_ADJUST,   TRUE,  TRUE);
    msrpm_set_intercept(msrpm_va, MSR_DEBUGCTL,     TRUE,  TRUE);
    msrpm_set_intercept(msrpm_va, MSR_EFER,         TRUE,  TRUE);
    msrpm_set_intercept(msrpm_va, MSR_VM_CR,        TRUE,  TRUE);
    msrpm_set_intercept(msrpm_va, MSR_VM_HSAVE_PA,  TRUE,  TRUE);
    if (has_tscrate)
        msrpm_set_intercept(msrpm_va, MSR_TSC_RATIO, TRUE, TRUE);
}
BOOLEAN ad_handle_cpuid(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    INT32 result[4];
    UINT32 leaf = (UINT32)regs->Rax;
    UINT32 subleaf = (UINT32)regs->Rcx;
    __cpuidex(result, (INT32)leaf, (INT32)subleaf);
    if (leaf == 0x01) {
        result[2] &= (INT32)0x7FFFFFFF;
    }
    if (leaf >= 0x40000000 && leaf <= 0x4FFFFFFF) {
        result[0] = state->cpuid_fallback[0];
        result[1] = state->cpuid_fallback[1];
        result[2] = state->cpuid_fallback[2];
        result[3] = state->cpuid_fallback[3];
    }
    regs->Rax = (UINT64)(UINT32)result[0];
    regs->Rbx = (UINT64)(UINT32)result[1];
    regs->Rcx = (UINT64)(UINT32)result[2];
    regs->Rdx = (UINT64)(UINT32)result[3];
    svm_advance_rip(state, vmcb, 2);
    return TRUE;
}
#define EFER_LMA_SVME       0x1400ULL
#define DEBUGCTL_WRITABLE   0x3FC3ULL
BOOLEAN ad_handle_msr(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    BOOLEAN is_write = (VMCB_U64(vmcb, VMCB_CTRL_EXITINFO1) & 1) != 0;
    UINT64 value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT64)(UINT32)regs->Rax;
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END) {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }
    if (msr == MSR_TSC) {
        if (!is_write) {
            UINT64 tsc = __rdtsc() + (UINT64)state->tsc_offset;
            regs->Rax = tsc & 0xFFFFFFFFULL;
            regs->Rdx = tsc >> 32;
        } else {
            UINT64 now = __rdtsc() + (UINT64)state->tsc_offset;
            INT64 d = (INT64)(value - now);
            state->tsc_offset += d;
            state->guest_tsc_adjust += (UINT64)d;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_TSC_ADJUST) {
        if (!is_write) {
            regs->Rax = state->guest_tsc_adjust & 0xFFFFFFFFULL;
            regs->Rdx = state->guest_tsc_adjust >> 32;
        } else {
            INT64 delta = (INT64)value - (INT64)state->guest_tsc_adjust;
            state->tsc_offset += delta;
            state->guest_tsc_adjust = value;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_DEBUGCTL) {
        if (is_write) {
            if (value & ~DEBUGCTL_WRITABLE) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            VMCB_U64(vmcb, VMCB_GUEST_DBGCTL) = value;
        } else {
            UINT64 v = VMCB_U64(vmcb, VMCB_GUEST_DBGCTL);
            regs->Rax = v & 0xFFFFFFFFULL;
            regs->Rdx = v >> 32;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_EFER) {
        if (!is_write) {
            UINT64 v = VMCB_U64(vmcb, VMCB_GUEST_EFER) & ~EFER_SVME;
            regs->Rax = v & 0xFFFFFFFFULL;
            regs->Rdx = v >> 32;
        } else {
            UINT64 wr = state->efer_writable_mask;
            UINT64 known = wr | EFER_LMA_SVME;
            if (value & ~known) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            UINT64 cur = VMCB_U64(vmcb, VMCB_GUEST_EFER);
            UINT64 nv = (cur & ~wr) | (value & wr);
            nv |= EFER_SVME;
            if ((cur & (1ULL << 10)) && !(nv & (1ULL << 8))) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            VMCB_U64(vmcb, VMCB_GUEST_EFER) = nv;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_TSC_RATIO) {
        if (!state->has_tscrate) {
            INJECT_GP_CODE(vmcb, 0);
            return TRUE;
        }
        if (!is_write) {
            regs->Rax = state->guest_tsc_ratio & 0xFFFFFFFFULL;
            regs->Rdx = state->guest_tsc_ratio >> 32;
        } else {
            if (value == 0 || (value & ~0xFFFFFFFFFFULL)) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            state->guest_tsc_ratio = value;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_VM_CR) {
        if (!is_write) {
            regs->Rax = state->guest_vm_cr & 0xFFFFFFFFULL;
            regs->Rdx = state->guest_vm_cr >> 32;
        } else {
            if ((value & ~0x1FULL) || (value & VM_CR_SVMDIS)) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            state->guest_vm_cr = value;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    if (msr == MSR_VM_HSAVE_PA) {
        if (!is_write) {
            regs->Rax = state->guest_vm_hsave_pa & 0xFFFFFFFFULL;
            regs->Rdx = state->guest_vm_hsave_pa >> 32;
        } else {
            if (value & 0xFFFULL) {
                INJECT_GP_CODE(vmcb, 0);
                return TRUE;
            }
            state->guest_vm_hsave_pa = value;
        }
        svm_advance_rip(state, vmcb, 2);
        return TRUE;
    }
    INJECT_GP_CODE(vmcb, 0);
    return TRUE;
}
static BOOLEAN xcr0_value_valid(UINT64 v)
{
    if ((v & 3ULL) != 3ULL) return FALSE;
    if ((v & 4ULL) && !(v & 2ULL)) return FALSE;
    if (!!(v & 8ULL) != !!(v & 16ULL)) return FALSE;
    if (v & 0xE0ULL) {
        if ((v & 0xE0ULL) != 0xE0ULL) return FALSE;
        if (!(v & 4ULL)) return FALSE;
    }
    if (!!(v & (1ULL << 17)) != !!(v & (1ULL << 18))) return FALSE;
    if ((v & (1ULL << 19)) && (v & 0x18ULL)) return FALSE;
    return TRUE;
}
BOOLEAN ad_handle_xsetbv(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 xcr_index = (UINT32)regs->Rcx;
    UINT64 xcr_value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT64)(UINT32)regs->Rax;
    if (!state->has_xsave) {
        INJECT_UD(vmcb);
        return TRUE;
    }
    if (xcr_index != 0) {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }
    if (xcr_value & ~state->xcr0_valid_mask) {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }
    if (!xcr0_value_valid(xcr_value)) {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }
    state->guest_xcr0 = xcr_value;
    state->xcr0_guest_dirty = (xcr_value != state->host_xcr0) ? 1u : 0u;
    svm_advance_rip(state, vmcb, 3);
    return TRUE;
}
BOOLEAN ad_handle_invd(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(regs);
    __wbinvd();
    svm_advance_rip(state, vmcb, 2);
    return TRUE;
}
BOOLEAN ad_handle_rdtsc(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT64 tsc = __rdtsc() + (UINT64)state->tsc_offset;
    regs->Rax = tsc & 0xFFFFFFFFULL;
    regs->Rdx = tsc >> 32;
    svm_advance_rip(state, vmcb, 2);
    return TRUE;
}
BOOLEAN ad_handle_rdtscp(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 aux = 0;
    UINT64 tsc = __rdtscp(&aux) + (UINT64)state->tsc_offset;
    regs->Rax = tsc & 0xFFFFFFFFULL;
    regs->Rdx = tsc >> 32;
    regs->Rcx = (UINT64)aux;
    svm_advance_rip(state, vmcb, 3);
    return TRUE;
}
