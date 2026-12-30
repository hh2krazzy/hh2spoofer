/*
 * vmx_anti_detect.c — Intel VT-x anti-detection implementation
 *
 * Mirrors svm_anti_detect.c but uses VMCS field writes instead of VMCB offsets.
 */

#include "vmx_anti_detect.h"

/* Advance guest RIP past the faulting instruction. Must be called from
 * every exit handler that returns TRUE WITHOUT injecting an exception.
 * Injecting macros set VM_ENTRY_INSTRUCTION_LEN=0, so caller does NOT
 * call this after an injection path. */
static __forceinline void vmx_advance_rip(void)
{
    size_t rip = 0, len = 0;
    __vmx_vmread(VMX_GUEST_RIP, &rip);
    __vmx_vmread(VMX_VM_EXIT_INSTRUCTION_LEN, &len);
    __vmx_vmwrite(VMX_GUEST_RIP, rip + len);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * One-time init per logical processor
 * ═══════════════════════════════════════════════════════════════════════════ */

NTSTATUS ad_vmx_init_vcpu(PAD_VMX_VCPU_STATE state, ULONG processor_index)
{
    int regs[4];

    if (!state) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(state, sizeof(*state));
    state->processor_index = processor_index;
    state->host_cr4 = __readcr4();

    /* Capture bare-metal CPUID max standard leaf */
    __cpuid(regs, 0);
    state->cpuid_max_leaf = regs[0];

    /* Capture leaf 1 ECX (feature flags — needed to mask hypervisor bit) */
    __cpuid(regs, 1);
    state->cpuid_leaf1_ecx = regs[2];

    /* Capture fallback leaf response (what unimplemented leaves return).
     * On bare metal, CPUID with a leaf > max returns the highest valid leaf
     * data. Query one leaf past max to get this fallback pattern. */
    __cpuid(regs, state->cpuid_max_leaf + 1);
    state->cpuid_fallback[0] = regs[0];
    state->cpuid_fallback[1] = regs[1];
    state->cpuid_fallback[2] = regs[2];
    state->cpuid_fallback[3] = regs[3];

    /* Capture XCR0 valid mask from CPUID leaf 0xD, sub-leaf 0 */
    if (state->cpuid_max_leaf >= 0xD) {
        __cpuidex(regs, 0xD, 0);
        state->xcr0_valid_mask = ((UINT64)regs[3] << 32) | (UINT32)regs[0];
    } else {
        state->xcr0_valid_mask = 0x1; /* x87 only */
    }

    return STATUS_SUCCESS;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * TSC compensation — tracks cycles spent in VMEXIT handler
 * ═══════════════════════════════════════════════════════════════════════════ */

void ad_vmx_vmexit_entry(PAD_VMX_VCPU_STATE state)
{
    state->tsc_at_exit = __rdtsc();
}

void ad_vmx_vmexit_exit(PAD_VMX_VCPU_STATE state)
{
    UINT64 exit_duration = __rdtsc() - state->tsc_at_exit;
    state->accumulated_exit_tsc += exit_duration;

    /* Apply negative TSC offset so guest sees as if no time passed in host */
    INT64 offset = -(INT64)state->accumulated_exit_tsc;
    __vmx_vmwrite(VMX_TSC_OFFSET, (size_t)offset);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * VMCS configuration — hide VMXE, set MSR bitmap, wire intercepts
 * ═══════════════════════════════════════════════════════════════════════════ */

void ad_vmx_configure_vmcs(PAD_VMX_VCPU_STATE state, UINT8* msr_bitmap_va)
{
    /*
     * CR4 shadow: hide VMXE bit from guest.
     * Guest-host mask bit = 1 → access to that bit causes VMEXIT.
     * Read shadow value is what guest sees when reading CR4.
     */
    __vmx_vmwrite(VMX_CR4_GUEST_HOST_MASK, CR4_VMXE);
    __vmx_vmwrite(VMX_CR4_READ_SHADOW, state->host_cr4 & ~CR4_VMXE);

    /* MSR bitmap layout — 4 × 1KB regions:
     *   [0x000-0x3FF] read  low  (MSRs 0x00000000-0x00001FFF)
     *   [0x400-0x7FF] read  high (MSRs 0xC0000000-0xC0001FFF)
     *   [0x800-0xBFF] write low
     *   [0xC00-0xFFF] write high
     * A set bit = intercept that MSR access.
     * MSRs outside both ranges always VMEXIT.
     */
    if (msr_bitmap_va) {
        /* Clear bitmap — default pass-through */
        RtlZeroMemory(msr_bitmap_va, 4096);

        #define SET_READ_LOW(msr)  msr_bitmap_va[(msr) >> 3] |= (1u << ((msr) & 7))
        #define SET_WRITE_LOW(msr) msr_bitmap_va[0x800 + ((msr) >> 3)] |= (1u << ((msr) & 7))

        /* Intercept TSC read — need to inject offset consistency */
        SET_READ_LOW(MSR_TSC);

        /* Intercept DEBUGCTL — guest may probe LBR bits */
        SET_READ_LOW(MSR_DEBUGCTL);
        SET_WRITE_LOW(MSR_DEBUGCTL);

        /* Intercept MISC_ENABLE — Turbo bit 38 probe */
        SET_READ_LOW(MSR_MISC_ENABLE);
        SET_WRITE_LOW(MSR_MISC_ENABLE);

        /* Intercept TSC_ADJUST */
        SET_READ_LOW(MSR_TSC_ADJUST);
        SET_WRITE_LOW(MSR_TSC_ADJUST);

        /* Intel PT must be disabled — intercept RTIT_CTL */
        SET_READ_LOW(MSR_RTIT_CTL);
        SET_WRITE_LOW(MSR_RTIT_CTL);

        /* PEBS — intercept writes to disable precise sampling */
        SET_WRITE_LOW(MSR_PEBS_ENABLE);

        /* Synthetic Hyper-V MSR range (0x40000000+) automatically VMEXITs
         * because it falls outside both low and high bitmap ranges. */

        #undef SET_READ_LOW
        #undef SET_WRITE_LOW
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * CPUID handler — strip HV present bit, spoof hypervisor leaves
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_cpuid(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    int cpu_info[4];
    UINT32 leaf = (UINT32)regs->Rax;
    UINT32 subleaf = (UINT32)regs->Rcx;

    /* Hypervisor interface range 0x40000000 - 0x4000FFFF: return
     * bare-metal fallback (what an unimplemented leaf returns). */
    if (leaf >= 0x40000000 && leaf <= 0x4000FFFF) {
        regs->Rax = state->cpuid_fallback[0];
        regs->Rbx = state->cpuid_fallback[1];
        regs->Rcx = state->cpuid_fallback[2];
        regs->Rdx = state->cpuid_fallback[3];
        return TRUE;
    }

    /* Everything else: execute real CPUID */
    __cpuidex(cpu_info, (int)leaf, (int)subleaf);

    /* Leaf 1: clear ECX bit 31 (hypervisor present). Leave bit 5 (VMX)
     * reported as-is for consistency; VMREAD #UD handler defeats probes. */
    if (leaf == 1) {
        cpu_info[2] &= ~(1 << 31);
    }

    regs->Rax = (UINT32)cpu_info[0];
    regs->Rbx = (UINT32)cpu_info[1];
    regs->Rcx = (UINT32)cpu_info[2];
    regs->Rdx = (UINT32)cpu_info[3];
    vmx_advance_rip();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * MSR handlers
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_msr_read(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    UINT64 value;

    /* Synthetic Hyper-V range: must #GP on bare metal */
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* TSC read: apply the same offset we've been accumulating */
    if (msr == MSR_TSC) {
        value = __readmsr(MSR_TSC) - state->accumulated_exit_tsc;
        regs->Rax = value & 0xFFFFFFFF;
        regs->Rdx = (value >> 32) & 0xFFFFFFFF;
        vmx_advance_rip();
        return TRUE;
    }

    /* Intel PT disabled — report as off */
    if (msr == MSR_RTIT_CTL || msr == MSR_RTIT_STATUS) {
        regs->Rax = 0;
        regs->Rdx = 0;
        vmx_advance_rip();
        return TRUE;
    }

    /* DEBUGCTL read — never expose real host DEBUGCTL to guest.
     * Return 0 (LBR/BTF/BTS off); guest writes land in VMCS guest field only. */
    if (msr == MSR_DEBUGCTL) {
        size_t v = 0;
        __vmx_vmread(VMX_GUEST_DEBUGCTL, &v);
        regs->Rax = (UINT32)(v & 0xFFFFFFFF);
        regs->Rdx = (UINT32)((UINT64)v >> 32);
        vmx_advance_rip();
        return TRUE;
    }

    /* MISC_ENABLE read — return fixed Intel-plausible value, never host MSR */
    if (msr == MSR_MISC_ENABLE) {
        regs->Rax = 0x00850088;  /* FastStrings + TM1 */
        regs->Rdx = 0;
        vmx_advance_rip();
        return TRUE;
    }

    /* TSC_ADJUST read — report 0 (no bias), never host MSR */
    if (msr == MSR_TSC_ADJUST) {
        regs->Rax = 0;
        regs->Rdx = 0;
        vmx_advance_rip();
        return TRUE;
    }

    /* PEBS_ENABLE read — report disabled */
    if (msr == MSR_PEBS_ENABLE) {
        regs->Rax = 0;
        regs->Rdx = 0;
        vmx_advance_rip();
        return TRUE;
    }

    /* Any other MSR that reached us was outside the bitmap allow-list or
     * unknown — inject #GP (matches bare-metal RDMSR on invalid MSR). */
    VMX_INJECT_GP();
    return TRUE;
}

BOOLEAN ad_vmx_handle_msr_write(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    UINT64 value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT32)regs->Rax;

    UNREFERENCED_PARAMETER(state);

    /* Synthetic range: #GP */
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* Silently drop Intel PT writes (keep it disabled). Also drop any
     * other intercepted-but-not-whitelisted write — do NOT let the guest
     * modify real host MSRs (MISC_ENABLE.FastStrings, PEBS_ENABLE, etc.) */
    if (msr == MSR_RTIT_CTL ||
        msr == MSR_MISC_ENABLE ||
        msr == MSR_TSC_ADJUST ||
        msr == MSR_PEBS_ENABLE)
    {
        UNREFERENCED_PARAMETER(value);
        vmx_advance_rip();
        return TRUE;
    }

    /* DEBUGCTL write: update ONLY the VMCS guest field, never the real
     * host MSR. Guest observes the value it wrote on subsequent reads. */
    if (msr == MSR_DEBUGCTL) {
        __vmx_vmwrite(VMX_GUEST_DEBUGCTL, (size_t)value);
        vmx_advance_rip();
        return TRUE;
    }

    /* No other MSRs are in the intercept bitmap; if we got an exit for one
     * it was the synthetic range above or an unknown MSR — treat unknown
     * as #GP to match bare-metal RDMSR/WRMSR on invalid addresses. */
    VMX_INJECT_GP();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * XSETBV — validate XCR0 value exactly like bare metal
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_xsetbv(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 xcr = (UINT32)regs->Rcx;
    UINT64 value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT32)regs->Rax;

    /* Only XCR0 (index 0) is valid */
    if (xcr != 0) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* Bit 0 (x87) must always be set */
    if (!(value & 1)) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* AVX (bit 2) requires SSE (bit 1) */
    if ((value & (1ULL << 2)) && !(value & (1ULL << 1))) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* AVX-512 state (bits 5 opmask, 6 ZMM_Hi256, 7 Hi16_ZMM) must be set
     * together AND require AVX (bit 2). Per Intel SDM Vol 3. */
    if (value & 0xE0) {
        if ((value & 0xE0) != 0xE0 || !(value & (1ULL << 2))) {
            VMX_INJECT_GP();
            return TRUE;
        }
    }

    /* Reserved bits (not in supported mask) must be clear */
    if (value & ~state->xcr0_valid_mask) {
        VMX_INJECT_GP();
        return TRUE;
    }

    /* Valid — execute real XSETBV */
    _xsetbv(0, value);
    vmx_advance_rip();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * INVD — use WBINVD (real INVD would wipe host's dirty cachelines → BSOD)
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_invd(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(state);
    UNREFERENCED_PARAMETER(regs);

    /* Real INVD on the host context would discard dirty host cachelines
     * (VMCS backing, kernel stack, dispatcher data) without writeback →
     * silent corruption or BSOD. WBINVD flushes and invalidates safely. */
    __wbinvd();
    vmx_advance_rip();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * RDTSC / RDTSCP fallback handlers
 * (normally TSC_OFFSET in VMCS handles these without exit)
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_rdtsc(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT64 tsc = __rdtsc() - state->accumulated_exit_tsc;
    regs->Rax = tsc & 0xFFFFFFFF;
    regs->Rdx = (tsc >> 32) & 0xFFFFFFFF;
    vmx_advance_rip();
    return TRUE;
}

BOOLEAN ad_vmx_handle_rdtscp(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UINT32 aux;
    UINT64 tsc = __rdtscp(&aux) - state->accumulated_exit_tsc;
    regs->Rax = tsc & 0xFFFFFFFF;
    regs->Rcx = aux;
    regs->Rdx = (tsc >> 32) & 0xFFFFFFFF;
    vmx_advance_rip();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * VMX instruction handler — inject #UD exactly like bare metal
 *
 * On bare metal, VMREAD/VMWRITE/etc raise #UD. Under VMX root, they succeed.
 * EAC uses this difference as a detection probe. We inject #UD to mimic
 * bare metal behavior.
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_vmx_handle_vmx_instruction(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(state);
    UNREFERENCED_PARAMETER(regs);
    VMX_INJECT_UD();
    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * CR access handler — mask CR4.VMXE from guest
 *
 * Exit qualification layout for CR access:
 *   bits [3:0]   CR number (0, 3, 4, 8)
 *   bits [5:4]   Access type (0=MOV to CR, 1=MOV from CR, 2=CLTS, 3=LMSW)
 *   bits [11:8]  GP register (0=RAX, ..., 15=R15)
 * ═══════════════════════════════════════════════════════════════════════════ */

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

    UINT32 cr_num = qualification & 0xF;
    UINT32 access_type = (qualification >> 4) & 0x3;
    UINT32 reg_index = (qualification >> 8) & 0xF;

    /* Rsp from VMCS if accessed via register 4 (Rsp) */
    UINT64* reg_ptr = vmx_gp_reg_ptr(regs, reg_index);
    UINT64 reg_value = 0;
    if (reg_index == 4) {
        size_t rsp = 0;
        __vmx_vmread(VMX_GUEST_RSP, &rsp);
        reg_value = rsp;
    } else if (reg_ptr) {
        reg_value = *reg_ptr;
    }

    /* We only care about CR4 here */
    if (cr_num != 4) {
        return FALSE;  /* let caller handle other CR exits */
    }

    if (access_type == 0) {
        /* MOV to CR4 — guest CR4 reflects what the guest wrote but VMXE
         * stays on (hardware requires VMXE for VMX operation). Guest
         * never sees VMXE because the shadow masks it. */
        __vmx_vmwrite(VMX_GUEST_CR4, (size_t)(reg_value | CR4_VMXE));
        __vmx_vmwrite(VMX_CR4_READ_SHADOW, (size_t)(reg_value & ~CR4_VMXE));
    } else if (access_type == 1) {
        /* MOV from CR4 — guest gets shadow (VMXE=0) */
        size_t shadow = 0;
        __vmx_vmread(VMX_CR4_READ_SHADOW, &shadow);
        if (reg_index == 4) {
            __vmx_vmwrite(VMX_GUEST_RSP, shadow);
        } else if (reg_ptr) {
            *reg_ptr = shadow;
        }
    } else {
        /* CLTS / LMSW on CR4 — pass through by letting caller handle */
        UNREFERENCED_PARAMETER(state);
        return FALSE;
    }

    UNREFERENCED_PARAMETER(state);
    vmx_advance_rip();
    return TRUE;
}
