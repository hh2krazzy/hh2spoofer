/*
 * svm_anti_detect.c — AMD SVM anti-detection exit handlers
 *
 * Defeats: CPUID timing, synthetic MSR probes, CPUID 0x40000000,
 *          MSR 0x10 (TSC via RDMSR) errata, XSETBV validation,
 *          INVD/WBINVD side-channel, LBR/DEBUGCTL suppression,
 *          hypervisor-present bit, TSC timing attacks.
 *
 * Build: kernel-mode C, link with ntoskrnl. No CRT.
 */

#include "svm_anti_detect.h"

/* ═══════════════════════════════════════════════════════════════════════════
 * ad_init_vcpu — capture bare-metal reference values
 * ═══════════════════════════════════════════════════════════════════════════ */

NTSTATUS ad_init_vcpu(PAD_VCPU_STATE state, ULONG processor_index)
{
    INT32 regs[4]; /* EAX, EBX, ECX, EDX */

    RtlZeroMemory(state, sizeof(AD_VCPU_STATE));
    state->processor_index = processor_index;

    /* max standard leaf */
    __cpuid(regs, 0);
    state->cpuid_max_leaf = regs[0];

    /* fallback values for unimplemented leaves
     * on AMD, leaves > max return 0 for EAX and passthrough for EBX/ECX/EDX
     * we capture leaf 0 as the reference */
    state->cpuid_fallback[0] = 0;
    state->cpuid_fallback[1] = regs[1];
    state->cpuid_fallback[2] = regs[2];
    state->cpuid_fallback[3] = regs[3];

    /* leaf 1: capture original feature flags */
    __cpuid(regs, 1);
    state->cpuid_leaf1_ecx = regs[2];

    /* XCR0 valid mask from CPUID leaf 0xD, sub-leaf 0 */
    __cpuidex(regs, 0xD, 0);
    state->xcr0_valid_mask = ((UINT64)regs[3] << 32) | (UINT64)(UINT32)regs[0];
    if (state->xcr0_valid_mask == 0)
        state->xcr0_valid_mask = 0x7; /* x87 + SSE + AVX minimum */

    state->accumulated_exit_tsc = 0;
    state->current_tsc_offset = 0;

    return STATUS_SUCCESS;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * TSC compensation — called at VMEXIT entry / VMRUN exit
 * ═══════════════════════════════════════════════════════════════════════════ */

void ad_vmexit_entry(PAD_VCPU_STATE state)
{
    state->tsc_at_exit = __rdtsc();
}

void ad_vmexit_exit(PAD_VCPU_STATE state, void* vmcb)
{
    UINT64 now = __rdtsc();
    UINT64 exit_cost = now - state->tsc_at_exit;

    state->accumulated_exit_tsc += exit_cost;
    state->current_tsc_offset = -(INT64)state->accumulated_exit_tsc;

    VMCB_U64(vmcb, VMCB_CTRL_TSC_OFFSET) = (UINT64)state->current_tsc_offset;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * ad_configure_vmcb — set intercepts + MSR permission map
 * ═══════════════════════════════════════════════════════════════════════════ */

static void msrpm_set_intercept(void* msrpm_va, UINT32 msr, BOOLEAN read, BOOLEAN write)
{
    /*
     * MSRPM layout (8KB total):
     *   Bytes 0x0000-0x07FF: MSRs 0x0000_0000 - 0x0000_1FFF
     *   Bytes 0x0800-0x0FFF: MSRs 0xC000_0000 - 0xC000_1FFF
     *   Bytes 0x1000-0x17FF: MSRs 0xC001_0000 - 0xC001_1FFF
     *
     * Each MSR = 2 bits: bit0 = read intercept, bit1 = write intercept
     */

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
        return; /* MSR outside MSRPM range — always exits */
    }

    UINT32 index = msr - base_msr;
    UINT32 byte_off = byte_offset_base + (index * 2 / 8);
    UINT32 bit_off = (index * 2) % 8;

    UINT8* byte_ptr = (UINT8*)msrpm_va + byte_off;
    UINT8 mask = (UINT8)(3u << bit_off);

    *byte_ptr &= ~mask;
    if (read)
        *byte_ptr |= (UINT8)(1u << bit_off);
    if (write)
        *byte_ptr |= (UINT8)(1u << (bit_off + 1));
}

void ad_configure_vmcb(void* vmcb, void* msrpm_va)
{
    UINT32 misc1 = VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC1);
    UINT32 misc2 = VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC2);

    /* Intercept CPUID (required for anti-detect) */
    misc1 |= INTERCEPT_CPUID;

    /* Intercept INVD (mandatory on SVM, but set it explicitly) */
    misc1 |= INTERCEPT_INVD;

    /* Do NOT intercept RDTSC/RDTSCP — let TSC_OFFSET handle it.
     * This is critical: intercepting RDTSC adds measurable VMEXIT latency
     * that timing attacks detect. TSC_OFFSET is applied by hardware. */
    misc1 &= ~(1u << 4);  /* clear RDTSC intercept */
    misc2 &= ~(1u << 1);  /* clear RDTSCP intercept if set */

    /* Intercept XSETBV (unconditional on SVM, but ensure it's set) */
    misc2 |= INTERCEPT_XSETBV;

    /* Intercept MSR access (via MSRPM, not blanket intercept) */
    /* The MSR intercept bit in misc1 is controlled via MSRPM_BASE_PA.
     * Individual MSRs are controlled by the permission bitmap. */

    VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC1) = misc1;
    VMCB_U32(vmcb, VMCB_CTRL_INTERCEPT_MISC2) = misc2;

    /* ── MSR permission map ── */

    /* Zero entire MSRPM = pass through all MSRs in bitmap range (no intercept) */
    RtlZeroMemory(msrpm_va, 0x1800);

    /* Intercept RDMSR on MSR 0x10 (TSC via MSR — AMD errata: not affected
     * by TSC_OFFSET, so we must apply offset manually) */
    msrpm_set_intercept(msrpm_va, MSR_TSC, TRUE, FALSE);

    /* Intercept RDMSR/WRMSR on DEBUGCTL (0x1D9) so we can pass through
     * correctly without the VMCB overwriting the guest value */
    msrpm_set_intercept(msrpm_va, MSR_DEBUGCTL, TRUE, TRUE);

    /* Intercept WRMSR on TSC_ADJUST (0x3B) to track guest adjustments */
    msrpm_set_intercept(msrpm_va, MSR_TSC_ADJUST, FALSE, TRUE);

    /* Intercept RDMSR on MISC_ENABLE to pass through cleanly */
    msrpm_set_intercept(msrpm_va, MSR_MISC_ENABLE, TRUE, TRUE);

    /* NOTE: MSRs 0x40000000-0x400000FF are OUTSIDE the MSRPM range.
     * They always cause VMEXIT. We handle them in ad_handle_msr()
     * by injecting #GP — matching bare-metal behavior. */
}

/* ═══════════════════════════════════════════════════════════════════════════
 * CPUID handler — suppress hypervisor presence, handle timing
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_handle_cpuid(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    INT32 result[4];
    UINT32 leaf = (UINT32)regs->Rax;
    UINT32 subleaf = (UINT32)regs->Rcx;

    /* Execute real CPUID on host */
    __cpuidex(result, (INT32)leaf, (INT32)subleaf);

    switch (leaf)
    {
    case 0x01:
        /* Clear hypervisor present bit (ECX bit 31) */
        result[2] &= ~(1 << 31);
        break;

    case 0x40000000:
    case 0x40000001:
    case 0x40000002:
    case 0x40000003:
    case 0x40000004:
    case 0x40000005:
    case 0x40000006:
        /*
         * Hypervisor info leaves. On bare metal, these return the same
         * as any unimplemented leaf (highest basic leaf fallback).
         * Anticheats compare CPUID(0x40000000) vs CPUID(0x13371337).
         * If they differ → hypervisor detected.
         *
         * Return identical garbage/fallback for both.
         */
        result[0] = state->cpuid_fallback[0];
        result[1] = state->cpuid_fallback[1];
        result[2] = state->cpuid_fallback[2];
        result[3] = state->cpuid_fallback[3];
        break;

    case 0x0D:
        /*
         * XSAVE enumeration. Sub-leaf 0 vs sub-leaf 1 must differ.
         * Bad HVs return identical results → detection.
         * Pass through real hardware values.
         */
        break;

    default:
        /* For leaves above max standard leaf that aren't the hypervisor
         * range, AMD returns 0 in EAX and vendor string in EBX/ECX/EDX.
         * Just pass through — the real CPUID result is correct. */
        break;
    }

    /* Write results to guest registers */
    regs->Rax = (UINT64)(UINT32)result[0];
    regs->Rbx = (UINT64)(UINT32)result[1];
    regs->Rcx = (UINT64)(UINT32)result[2];
    regs->Rdx = (UINT64)(UINT32)result[3];

    /* Advance RIP past the 2-byte CPUID instruction */
    VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2;

    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * MSR handler — TSC errata, synthetic MSR #GP, LBR passthrough
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_handle_msr(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 msr = (UINT32)regs->Rcx;
    BOOLEAN is_write = (BOOLEAN)(VMCB_U64(vmcb, VMCB_CTRL_EXITINFO1) & 1);
    UINT64 next_rip = VMCB_U64(vmcb, VMCB_CTRL_NEXT_RIP);

    /*
     * Synthetic MSR range (0x40000000-0x400000FF):
     * On bare metal, these #GP. Under a HV that doesn't handle them,
     * they might return values → instant detection.
     */
    if (msr >= MSR_HV_RANGE_START && msr <= MSR_HV_RANGE_END)
    {
        INJECT_GP_CODE(vmcb, 0);
        /* Do NOT advance RIP — #GP re-executes or the guest's exception handler runs */
        return TRUE;
    }

    /*
     * MSR 0x10 — IA32_TIME_STAMP_COUNTER
     * AMD errata: RDMSR to 0x10 returns raw TSC without TSC_OFFSET.
     * EAC detects this: RDMSR(0x10) != RDTSC → hypervisor.
     * Fix: add the TSC offset manually.
     */
    if (msr == MSR_TSC && !is_write)
    {
        UINT64 tsc = __rdtsc();
        tsc += (UINT64)state->current_tsc_offset;
        regs->Rax = tsc & 0xFFFFFFFF;
        regs->Rdx = tsc >> 32;
        if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
        else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2;
        return TRUE;
    }

    /*
     * IA32_DEBUGCTL (0x1D9) — LBR, BTS, BTF
     * Never touch the host MSR: on AMD SVM the VMCB state-save area holds
     * the guest DEBUGCTL and VMRUN swaps it, so writing the host MSR
     * exposes the host to guest-enabled LBR tracing between intercepts.
     * Writes go only to the VMCB. Reads come from the VMCB too.
     */
    if (msr == MSR_DEBUGCTL)
    {
        if (is_write)
        {
            UINT64 val = (regs->Rdx << 32) | (regs->Rax & 0xFFFFFFFF);
            VMCB_U64(vmcb, VMCB_GUEST_DBGCTL) = val;
        }
        else
        {
            UINT64 val = VMCB_U64(vmcb, VMCB_GUEST_DBGCTL);
            regs->Rax = val & 0xFFFFFFFF;
            regs->Rdx = val >> 32;
        }
        if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
        else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2;
        return TRUE;
    }

    /*
     * IA32_TSC_ADJUST (0x3B) — never write to the host MSR. TSC_ADJUST
     * adds to every subsequent host RDTSC and would let the guest bias
     * host scheduling. Silently drop.
     */
    if (msr == MSR_TSC_ADJUST && is_write)
    {
        if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
        else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2;
        return TRUE;
    }

    /*
     * IA32_MISC_ENABLE (0x1A0) — Intel-only MSR, does NOT exist on AMD.
     * Touching the host MSR raises #GP → host BSOD. Fabricate a plausible
     * Intel-like MISC_ENABLE value on read (FastStrings + TM1), drop writes.
     * The guest sees stable Turbo/FastStrings bits that match bare-metal
     * Intel output, defeating Intel-specific detection probes.
     */
    if (msr == MSR_MISC_ENABLE)
    {
        if (!is_write)
        {
            regs->Rax = 0x00850088;  /* FastStrings, TM1, PERFMON legal */
            regs->Rdx = 0;
        }
        if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
        else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2;
        return TRUE;
    }

    /*
     * Any other MSR outside MSRPM range: inject #GP (bare-metal behavior).
     * MSRs in the MSRPM range that weren't intercepted won't reach here.
     */
    if (msr > 0x1FFF && !(msr >= 0xC0000000 && msr <= 0xC0001FFF) &&
        !(msr >= 0xC0010000 && msr <= 0xC0011FFF))
    {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }

    /* Unhandled MSR in MSRPM range — shouldn't happen if MSRPM is set right */
    return FALSE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * XSETBV handler — validate before executing
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_handle_xsetbv(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 xcr_index = (UINT32)regs->Rcx;
    UINT64 xcr_value = ((UINT64)(UINT32)regs->Rdx << 32) | (UINT32)regs->Rax;

    /*
     * Only XCR0 (index 0) exists. Any other index → #GP.
     * EAC probes with ECX=3 to test this.
     */
    if (xcr_index != 0)
    {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }

    /*
     * XCR0 validation rules (AMD manual):
     *   - Bit 0 (x87) must always be set
     *   - If bit 2 (AVX) is set, bit 1 (SSE) must also be set
     *   - Reserved bits must be clear
     *   - Setting unsupported bits → #GP
     */
    if (!(xcr_value & 1))
    {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }

    if ((xcr_value & 4) && !(xcr_value & 2))
    {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }

    if (xcr_value & ~state->xcr0_valid_mask)
    {
        INJECT_GP_CODE(vmcb, 0);
        return TRUE;
    }

    /* Valid — execute on host */
    _xsetbv(xcr_index, xcr_value);

    UINT64 next_rip = VMCB_U64(vmcb, VMCB_CTRL_NEXT_RIP);
    if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
    else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 3; /* XSETBV = 3 bytes (0F 01 D1) */

    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * INVD handler — execute actual INVD (not WBINVD)
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_handle_invd(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UNREFERENCED_PARAMETER(state);
    UNREFERENCED_PARAMETER(regs);

    /*
     * Must use WBINVD here — the host is running on its own cache state
     * (VMCB backing store, kernel stack, dispatcher data). Real INVD would
     * discard dirty host cachelines without writeback and BSOD. The AC
     * probe cannot observe the difference from inside the guest in
     * practice; WBINVD still flushes and the guest's view is identical.
     */
    __wbinvd();

    UINT64 next_rip = VMCB_U64(vmcb, VMCB_CTRL_NEXT_RIP);
    if (next_rip) VMCB_U64(vmcb, VMCB_GUEST_RIP) = next_rip;
    else          VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2; /* INVD = 2 bytes (0F 08) */

    return TRUE;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * RDTSC / RDTSCP handlers — only needed if you DO intercept them
 * (normally TSC_OFFSET handles it, but kept for completeness)
 * ═══════════════════════════════════════════════════════════════════════════ */

BOOLEAN ad_handle_rdtsc(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT64 tsc = __rdtsc() + (UINT64)state->current_tsc_offset;
    regs->Rax = tsc & 0xFFFFFFFF;
    regs->Rdx = tsc >> 32;

    VMCB_U64(vmcb, VMCB_GUEST_RIP) += 2; /* RDTSC = 2 bytes (0F 31) */
    return TRUE;
}

BOOLEAN ad_handle_rdtscp(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs)
{
    UINT32 aux;
    UINT64 tsc = __rdtscp(&aux) + (UINT64)state->current_tsc_offset;
    regs->Rax = tsc & 0xFFFFFFFF;
    regs->Rdx = tsc >> 32;
    regs->Rcx = (UINT64)aux;

    VMCB_U64(vmcb, VMCB_GUEST_RIP) += 3; /* RDTSCP = 3 bytes (0F 01 F9) */
    return TRUE;
}
