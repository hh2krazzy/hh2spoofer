#pragma once

/*
 * svm_anti_detect.h — AMD SVM anti-detection module for hh2spoofer
 *
 * Integrates with an AMD SVM hypervisor VMEXIT handler.
 *
 *   ad_init_vcpu()     — once per LP during HV setup
 *   ad_configure_vmcb() — during VMCB init, wires intercepts + MSRPM
 *   ad_vmexit_entry()  — snapshot TSC at exit entry
 *   ad_handle_*()      — dispatched by exit code
 *   ad_vmexit_exit()   — apply TSC offset before VMRUN
 */

#include <ntddk.h>
#include <intrin.h>

/* ═══════════════════════════════════════════════════════════════════════════
 * AMD SVM VMCB layout (relevant offsets)
 * ═══════════════════════════════════════════════════════════════════════════ */

#define VMCB_CTRL_INTERCEPT_MISC1   0x00C
#define VMCB_CTRL_INTERCEPT_MISC2   0x010
#define VMCB_CTRL_MSR_PERM_BASE     0x058
#define VMCB_CTRL_TSC_OFFSET        0x050
#define VMCB_CTRL_EXITCODE          0x070
#define VMCB_CTRL_EXITINFO1         0x078
#define VMCB_CTRL_EXITINFO2         0x080
#define VMCB_CTRL_EVENTINJ          0x0A8
#define VMCB_CTRL_NEXT_RIP          0x0C8

/* Intercept bits in MISC1 (offset 0x00C) */
#define INTERCEPT_CPUID             (1u << 18)
#define INTERCEPT_INVD              (1u << 22)
#define INTERCEPT_RDTSC             (1u << 4)   /* bit 4 of the RDTSC/etc group */

/* Intercept bits in MISC2 (offset 0x010) */
#define INTERCEPT_VMRUN             (1u << 0)
#define INTERCEPT_VMMCALL           (1u << 1)
#define INTERCEPT_XSETBV            (1u << 7)
#define INTERCEPT_RDTSCP            (1u << 1)   /* bit 1 of the second misc group, but actually... */

/* VMEXIT codes */
#define VMEXIT_EXCP_DB              0x41
#define VMEXIT_EXCP_GP              0x4D
#define VMEXIT_RDTSC                0x6E
#define VMEXIT_RDPMC                0x6F
#define VMEXIT_CPUID                0x72
#define VMEXIT_INVD                 0x76
#define VMEXIT_MSR                  0x7C
#define VMEXIT_VMMCALL              0x81
#define VMEXIT_RDTSCP               0x87
#define VMEXIT_WBINVD               0x89
#define VMEXIT_XSETBV               0x8D
#define VMEXIT_NPF                  0x400

/* MSR addresses */
#define MSR_TSC                     0x00000010
#define MSR_APIC_BASE               0x0000001B
#define MSR_DEBUGCTL                0x000001D9
#define MSR_PERF_EVT_SEL0           0x00000186
#define MSR_PERF_CTR0               0x000000C1
#define MSR_MPERF                   0x000000E7
#define MSR_APERF                   0x000000E8
#define MSR_MISC_ENABLE             0x000001A0
#define MSR_TSC_ADJUST              0x0000003B
#define MSR_HV_RANGE_START          0x40000000
#define MSR_HV_RANGE_END            0x400000FF
#define MSR_EFER                    0xC0000080
#define MSR_STAR                    0xC0000081
#define MSR_LSTAR                   0xC0000082
#define MSR_IRPERF                  0xC00000E9

/* Event injection */
#define EVENTINJ_VALID              (1ull << 31)
#define EVENTINJ_TYPE_EXCEPTION     (3ull << 8)
#define EVENTINJ_ERROR_VALID        (1ull << 11)
#define EVENTINJ_GP                 0x0D
#define EVENTINJ_UD                 0x06

#define INJECT_GP(vmcb)             \
    (*(UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_ERROR_VALID | EVENTINJ_GP)

#define INJECT_GP_CODE(vmcb, code)  \
    (*(UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_ERROR_VALID | EVENTINJ_GP | \
        ((UINT64)(code) << 32))

#define INJECT_UD(vmcb)             \
    (*(UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_UD)

/* ═══════════════════════════════════════════════════════════════════════════
 * VMCB accessor macros — raw byte offsets
 * ═══════════════════════════════════════════════════════════════════════════ */

#define VMCB_U64(vmcb, off)   (*(volatile UINT64*)((UINT8*)(vmcb) + (off)))
#define VMCB_U32(vmcb, off)   (*(volatile UINT32*)((UINT8*)(vmcb) + (off)))

/* VMCB state save area offsets */
#define VMCB_GUEST_RAX              0x5F8
#define VMCB_GUEST_RIP              0x578
#define VMCB_GUEST_RSP              0x5D8  /* actually DBGCTL */
#define VMCB_GUEST_RFLAGS           0x570
#define VMCB_GUEST_CR0              0x588
#define VMCB_GUEST_CR2              0x640
#define VMCB_GUEST_CR3              0x650
#define VMCB_GUEST_CR4              0x668
#define VMCB_GUEST_EFER             0x690
#define VMCB_GUEST_DR6              0x560
#define VMCB_GUEST_DR7              0x558
#define VMCB_GUEST_DBGCTL           0x5D8

/* ═══════════════════════════════════════════════════════════════════════════
 * Per-VCPU anti-detection state
 * ═══════════════════════════════════════════════════════════════════════════ */

typedef struct _AD_VCPU_STATE {
    /* TSC compensation */
    UINT64 tsc_at_exit;
    UINT64 accumulated_exit_tsc;
    INT64  current_tsc_offset;

    /* Bare-metal CPUID reference values (captured at init) */
    INT32  cpuid_max_leaf;
    INT32  cpuid_fallback[4]; /* EAX/EBX/ECX/EDX for leaf > max */
    INT32  cpuid_leaf1_ecx;   /* original leaf 1 ECX (to know feature bits) */

    /* XCR0 valid mask (from CPUID leaf 0xD) */
    UINT64 xcr0_valid_mask;

    ULONG  processor_index;
} AD_VCPU_STATE, *PAD_VCPU_STATE;

/* ═══════════════════════════════════════════════════════════════════════════
 * API — dispatched from the VMEXIT handler
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * One-time init per logical processor. Call during HV setup on each core.
 * Captures bare-metal CPUID reference values.
 */
NTSTATUS ad_init_vcpu(PAD_VCPU_STATE state, ULONG processor_index);

/*
 * Call at the TOP of VMEXIT handler (before any exit-reason dispatch).
 * Snapshots TSC for timing compensation.
 */
void ad_vmexit_entry(PAD_VCPU_STATE state);

/*
 * Call just BEFORE VMRUN. Applies accumulated TSC offset to VMCB.
 */
void ad_vmexit_exit(PAD_VCPU_STATE state, void* vmcb);

/*
 * Configure VMCB intercepts and MSRPM for anti-detection.
 * Call once during VMCB initialization per VCPU.
 * msrpm = physical base of the MSR permission bitmap (8KB, page-aligned).
 */
void ad_configure_vmcb(void* vmcb, void* msrpm_va);

/*
 * Per-exit handlers. TRUE = handled, FALSE = caller handles (e.g. VMMCALL
 * routed to the host hypercall protocol).
 *
 * regs: GP-register context saved by the VMEXIT stub. Minimum fields
 *       Rax, Rbx, Rcx, Rdx, R8.
 */

typedef struct _GUEST_REGS {
    UINT64 Rax;
    UINT64 Rbx;
    UINT64 Rcx;
    UINT64 Rdx;
    UINT64 Rsi;
    UINT64 Rdi;
    UINT64 R8;
    UINT64 R9;
    UINT64 R10;
    UINT64 R11;
    UINT64 R12;
    UINT64 R13;
    UINT64 R14;
    UINT64 R15;
    UINT64 Rbp;
} GUEST_REGS, *PGUEST_REGS;

BOOLEAN ad_handle_cpuid(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);
BOOLEAN ad_handle_msr(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);
BOOLEAN ad_handle_xsetbv(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);
BOOLEAN ad_handle_invd(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);
BOOLEAN ad_handle_rdtsc(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);
BOOLEAN ad_handle_rdtscp(PAD_VCPU_STATE state, void* vmcb, PGUEST_REGS regs);

#ifdef __cplusplus
}
#endif
