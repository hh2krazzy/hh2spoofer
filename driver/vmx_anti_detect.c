#include "vmx_anti_detect.h"
static __forceinline void vmx_advance_rip(void)
{
    size_t rip = 0, len = 0;
    __vmx_vmread(VMX_GUEST_RIP, &rip);
    __vmx_vmread(VMX_VM_EXIT_INSTRUCTION_LEN, &len);
    __vmx_vmwrite(VMX_GUEST_RIP, rip + len);
}
NTSTATUS ad_vmx_init_vcpu(PAD_VMX_VCPU_STATE state, ULONG processor_index)
{
    int regs[4];
    if (!state) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(state, sizeof(*state));
    state->processor_index = processor_index;
    state->host_cr4 = __readcr4();
    __cpuid(regs, 0);
    state->cpuid_max_leaf = regs[0];
    __cpuid(regs, 1);
    state->cpuid_leaf1_ecx = regs[2];
    __cpuidex(regs, state->cpuid_max_leaf + 1, 0);
    state->cpuid_fallback[0] = regs[0];
    state->cpuid_fallback[1] = regs[1];
    state->cpuid_fallback[2] = regs[2];
    state->cpuid_fallback[3] = regs[3];
    state->has_xsave = 0;
    if ((state->cpuid_max_leaf >= 0xD) &&
        ((state->cpuid_leaf1_ecx & ((1 << 26) | (1 << 27))) == ((1 << 26) | (1 << 27)))) {
        __cpuidex(regs, 0xD, 0);
        state->xcr0_valid_mask = ((UINT64)(UINT32)regs[3] << 32) | (UINT64)(UINT32)regs[0];
        state->has_xsave = 1;
    } else {
        state->xcr0_valid_mask = 0x1;
    }
    state->host_xcr0 = state->has_xsave ? _xgetbv(0) : 1;
    state->guest_xcr0 = state->host_xcr0;
    state->xcr0_guest_dirty = 0;
    state->tsc_offset = 0;
    state->guest_tsc_adjust = 0;
    state->guest_tsc_aux = 0;
    state->guest_rtit_ctl = 0;
    state->guest_rtit_status = 0;
    state->guest_pebs_enable = 0;
    state->guest_misc_enable = (UINT64)__readmsr(MSR_MISC_ENABLE);
    return STATUS_SUCCESS;
}
void ad_vmx_vmexit_entry(PAD_VMX_VCPU_STATE state)
{
    if (state->has_xsave && state->guest_xcr0 != state->host_xcr0)
        _xsetbv(0, state->host_xcr0);
}
void ad_vmx_vmexit_exit(PAD_VMX_VCPU_STATE state)
{
    if (state->has_xsave && state->xcr0_guest_dirty) {
        if (state->guest_xcr0 != state->host_xcr0)
            _xsetbv(0, state->guest_xcr0);
    }
    __vmx_vmwrite(VMX_TSC_OFFSET, (size_t)state->tsc_offset);
}
static __forceinline BOOLEAN vmx_guest_is_cpl0(void)
{
    size_t cs = 0;
    __vmx_vmread(VMX_GUEST_CS_SELECTOR, &cs);
    return ((cs & 3u) == 0) ? TRUE : FALSE;
}
void ad_vmx_configure_vmcs(PAD_VMX_VCPU_STATE state, UINT8* msr_bitmap_va)
{
    size_t ctl = 0, mask = 0, shadow = 0;
    __vmx_vmread(VMX_CR4_GUEST_HOST_MASK, &mask);
    mask |= CR4_VMXE;
    __vmx_vmwrite(VMX_CR4_GUEST_HOST_MASK, mask);
    __vmx_vmread(VMX_CR4_READ_SHADOW, &shadow);
    shadow &= ~(size_t)CR4_VMXE;
    if (shadow == 0)
        shadow = (size_t)(state->host_cr4 & ~CR4_VMXE);
    __vmx_vmwrite(VMX_CR4_READ_SHADOW, shadow);
    if (!msr_bitmap_va) return;
    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(msr_bitmap_va);
    if (pa.QuadPart == 0 || (pa.QuadPart & 0xFFF) != 0)
        return;
    #define SET_READ_LOW(msr)  msr_bitmap_va[(msr) >> 3] |= (1u << ((msr) & 7))
    #define SET_WRITE_LOW(msr) msr_bitmap_va[0x800 + ((msr) >> 3)] |= (1u << ((msr) & 7))
    SET_READ_LOW(MSR_TSC);
    SET_WRITE_LOW(MSR_TSC);
    SET_READ_LOW(MSR_DEBUGCTL);
    SET_WRITE_LOW(MSR_DEBUGCTL);
    SET_READ_LOW(MSR_MISC_ENABLE);
    SET_WRITE_LOW(MSR_MISC_ENABLE);
    SET_READ_LOW(MSR_TSC_ADJUST);
    SET_WRITE_LOW(MSR_TSC_ADJUST);
    SET_READ_LOW(MSR_RTIT_CTL);
    SET_WRITE_LOW(MSR_RTIT_CTL);
    SET_READ_LOW(MSR_RTIT_STATUS);
    SET_WRITE_LOW(MSR_RTIT_STATUS);
    SET_READ_LOW(MSR_PEBS_ENABLE);
    SET_WRITE_LOW(MSR_PEBS_ENABLE);
    #undef SET_READ_LOW
    #undef SET_WRITE_LOW
    __vmx_vmwrite(VMX_MSR_BITMAP, (size_t)pa.QuadPart);
    UINT64 cap = __readmsr(0x482);
    UINT32 allowed = (UINT32)(cap >> 32);
    UINT32 required = (UINT32)cap;
    const UINT32 want = CPU_BASED_USE_MSR_BITMAPS | CPU_BASED_USE_TSC_OFFSETTING;
    __vmx_vmread(VMX_CPU_BASED_CTLS, &ctl);
    ctl |= required;
    if ((allowed & want) == want)
        ctl |= want;
    __vmx_vmwrite(VMX_CPU_BASED_CTLS, ctl);
    UINT64 exitCap = __readmsr(0x483);
    UINT64 entryCap = __readmsr(0x484);
    UINT64 hostDbg = __readmsr(0x1D9);
    size_t ec = 0, en = 0;
    __vmx_vmwrite(0x00004C02ULL , (size_t)hostDbg);
    __vmx_vmread(VMX_VM_EXIT_CTLS, &ec);
    ec |= (UINT32)exitCap;
    if ((UINT32)(exitCap >> 32) & 0x4u) ec |= 0x4u;
    __vmx_vmwrite(VMX_VM_EXIT_CTLS, ec);
    __vmx_vmread(VMX_VM_ENTRY_CTLS, &en);
    en |= (UINT32)entryCap;
    if ((UINT32)(entryCap >> 32) & 0x4u) en |= 0x4u;
    __vmx_vmwrite(VMX_VM_ENTRY_CTLS, en);
}
BOOLEAN ad_vmx_handle_cpuid(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    int cpu_info[4];
    UINT32 leaf = (UINT32)regs->Rax;
    UINT32 subleaf = (UINT32)regs->Rcx;
    if (leaf >= 0x40000000 && leaf <= 0x4FFFFFFF) {
        regs->Rax = (UINT64)(UINT32)state->cpuid_fallback[0];
        regs->Rbx = (UINT64)(UINT32)state->cpuid_fallback[1];
        regs->Rcx = (UINT64)(UINT32)state->cpuid_fallback[2];
        regs->Rdx = (UINT64)(UINT32)state->cpuid_fallback[3];
        vmx_advance_rip();
        return TRUE;
    }
    __cpuidex(cpu_info, (int)leaf, (int)subleaf);
    if (leaf == 1)
        cpu_info[2] &= (int)0x7FFFFFFF;
    regs->Rax = (UINT64)(UINT32)cpu_info[0];
    regs->Rbx = (UINT64)(UINT32)cpu_info[1];
    regs->Rcx = (UINT64)(UINT32)cpu_info[2];
    regs->Rdx = (UINT64)(UINT32)cpu_info[3];
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_msr_read(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    UINT64 value = 0;
    if (!vmx_guest_is_cpl0()) {
        VMX_INJECT_GP();
        return TRUE;
    }
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END) {
        VMX_INJECT_GP();
        return TRUE;
    }
    switch (msr) {
    case MSR_TSC:             value = __rdtsc() + (UINT64)state->tsc_offset; break;
    case MSR_DEBUGCTL: {
        size_t v = 0;
        __vmx_vmread(VMX_GUEST_DEBUGCTL, &v);
        value = (UINT64)v;
        break;
    }
    case MSR_MISC_ENABLE:     value = state->guest_misc_enable; break;
    case MSR_TSC_ADJUST:      value = state->guest_tsc_adjust; break;
    case MSR_RTIT_CTL:        value = state->guest_rtit_ctl; break;
    case MSR_RTIT_STATUS:     value = state->guest_rtit_status; break;
    case MSR_PEBS_ENABLE:     value = state->guest_pebs_enable; break;
    default:
        VMX_INJECT_GP();
        return TRUE;
    }
    regs->Rax = (UINT64)(UINT32)(value & 0xFFFFFFFFULL);
    regs->Rdx = (UINT64)(UINT32)(value >> 32);
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_msr_write(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    UINT64 value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT64)(UINT32)regs->Rax;
    if (!vmx_guest_is_cpl0()) {
        VMX_INJECT_GP();
        return TRUE;
    }
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END) {
        VMX_INJECT_GP();
        return TRUE;
    }
    switch (msr) {
    case MSR_TSC: {
        UINT64 now = __rdtsc() + (UINT64)state->tsc_offset;
        INT64 d = (INT64)(value - now);
        state->tsc_offset += d;
        state->guest_tsc_adjust += (UINT64)d;
        break;
    }
    case MSR_DEBUGCTL:
        if (value & ~0x3FC3ULL) {
            VMX_INJECT_GP();
            return TRUE;
        }
        __vmx_vmwrite(VMX_GUEST_DEBUGCTL, (size_t)value);
        break;
    case MSR_MISC_ENABLE:
        state->guest_misc_enable = value;
        break;
    case MSR_TSC_ADJUST: {
        INT64 delta = (INT64)value - (INT64)state->guest_tsc_adjust;
        state->tsc_offset += delta;
        state->guest_tsc_adjust = value;
        break;
    }
    case MSR_RTIT_CTL:
        state->guest_rtit_ctl = value;
        break;
    case MSR_RTIT_STATUS:
        state->guest_rtit_status = value;
        break;
    case MSR_PEBS_ENABLE:
        state->guest_pebs_enable = value;
        break;
    default:
        VMX_INJECT_GP();
        return TRUE;
    }
    vmx_advance_rip();
    return TRUE;
}
static BOOLEAN vmx_xcr0_value_valid(UINT64 v)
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
BOOLEAN ad_vmx_handle_xsetbv(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 xcr = (UINT32)regs->Rcx;
    UINT64 value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT64)(UINT32)regs->Rax;
    if (!vmx_guest_is_cpl0()) { VMX_INJECT_GP(); return TRUE; }
    if (!state->has_xsave) { VMX_INJECT_UD(); return TRUE; }
    if (xcr != 0) { VMX_INJECT_GP(); return TRUE; }
    if (value & ~state->xcr0_valid_mask) { VMX_INJECT_GP(); return TRUE; }
    if (!vmx_xcr0_value_valid(value)) { VMX_INJECT_GP(); return TRUE; }
    state->guest_xcr0 = value;
    state->xcr0_guest_dirty = (value != state->host_xcr0) ? 1u : 0u;
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_invd(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(state);
    UNREFERENCED_PARAMETER(regs);
    __wbinvd();
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_rdtsc(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT64 tsc = __rdtsc() + (UINT64)state->tsc_offset;
    regs->Rax = (UINT64)(UINT32)(tsc & 0xFFFFFFFFULL);
    regs->Rdx = (UINT64)(UINT32)(tsc >> 32);
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_rdtscp(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 aux = 0;
    UINT64 tsc = __rdtscp(&aux) + (UINT64)state->tsc_offset;
    regs->Rax = (UINT64)(UINT32)(tsc & 0xFFFFFFFFULL);
    regs->Rcx = (UINT64)aux;
    regs->Rdx = (UINT64)(UINT32)(tsc >> 32);
    vmx_advance_rip();
    return TRUE;
}
BOOLEAN ad_vmx_handle_vmx_instruction(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(state);
    UNREFERENCED_PARAMETER(regs);
    VMX_INJECT_UD();
    return TRUE;
}
static UINT64* vmx_gp_reg_ptr(PVMX_GUEST_REGS regs, UINT32 reg_index)
{
    switch (reg_index) {
    case 0:  return &regs->Rax;
    case 1:  return &regs->Rcx;
    case 2:  return &regs->Rdx;
    case 3:  return &regs->Rbx;
    case 5:  return &regs->Rbp;
    case 6:  return &regs->Rsi;
    case 7:  return &regs->Rdi;
    case 8:  return &regs->R8;
    case 9:  return &regs->R9;
    case 10: return &regs->R10;
    case 11: return &regs->R11;
    case 12: return &regs->R12;
    case 13: return &regs->R13;
    case 14: return &regs->R14;
    case 15: return &regs->R15;
    default: return NULL;
    }
}
BOOLEAN ad_vmx_handle_cr_access(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    size_t qualification = 0;
    __vmx_vmread(VMX_EXIT_QUALIFICATION, &qualification);
    UINT32 cr_num = (UINT32)(qualification & 0xF);
    UINT32 access_type = (UINT32)((qualification >> 4) & 0x3);
    UINT32 reg_index = (UINT32)((qualification >> 8) & 0xF);
    UINT64* reg_ptr = vmx_gp_reg_ptr(regs, reg_index);
    UINT64 reg_value = 0;
    if (reg_index == 4) {
        size_t rsp = 0;
        __vmx_vmread(VMX_GUEST_RSP, &rsp);
        reg_value = (UINT64)rsp;
    } else if (reg_ptr) {
        reg_value = *reg_ptr;
    } else {
        VMX_INJECT_GP();
        return TRUE;
    }
    if (cr_num != 4)
        return FALSE;
    if (!vmx_guest_is_cpl0()) {
        VMX_INJECT_GP();
        return TRUE;
    }
    if (access_type == 0) {
        UINT64 fixed0 = __readmsr(0x488);   /* IA32_VMX_CR4_FIXED0: bits that must be 1 */
        UINT64 fixed1 = __readmsr(0x489);   /* IA32_VMX_CR4_FIXED1: bits that may be 1 */
        UINT64 candidate = reg_value | CR4_VMXE;
        if ((candidate & ~fixed1) != 0 || ((candidate | fixed0) != candidate) ||
            !(candidate & (1ULL << 5))) {   /* PAE must stay set for IA-32e guests */
            VMX_INJECT_GP();
            return TRUE;
        }
        __vmx_vmwrite(VMX_GUEST_CR4, (size_t)candidate);
        __vmx_vmwrite(VMX_CR4_READ_SHADOW, (size_t)(candidate & ~CR4_VMXE));
    } else if (access_type == 1) {
        size_t shadow = 0;
        __vmx_vmread(VMX_CR4_READ_SHADOW, &shadow);
        if (reg_index == 4)
            __vmx_vmwrite(VMX_GUEST_RSP, shadow);
        else
            *reg_ptr = (UINT64)shadow;
    } else {
        return FALSE;
    }
    UNREFERENCED_PARAMETER(state);
    vmx_advance_rip();
    return TRUE;
}
