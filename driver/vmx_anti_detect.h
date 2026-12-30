#pragma once

/*
 * vmx_anti_detect.h — Intel VT-x anti-detection module for hh2spoofer
 *
 * Intel equivalent of svm_anti_detect. Integrates with an Intel VT-x
 * hypervisor VMEXIT handler.
 *
 *   ad_vmx_init_vcpu()      — once per LP during HV setup
 *   ad_vmx_configure_vmcs() — once per VCPU after VMCS basics
 *   ad_vmx_vmexit_entry()   — snapshot TSC at exit entry
 *   ad_vmx_handle_*()       — dispatched by exit reason
 *   ad_vmx_vmexit_exit()    — apply TSC offset before VMRESUME
 */

#include <ntddk.h>
#include <intrin.h>

/* ═══════════════════════════════════════════════════════════════════════════
 * VMCS field encodings (16/32/64-bit selectors by field width)
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Control fields — 32-bit */
#define VMX_PIN_BASED_CTLS              0x00004000
#define VMX_CPU_BASED_CTLS              0x00004002
#define VMX_EXCEPTION_BITMAP            0x00004004
#define VMX_PAGE_FAULT_ERROR_MASK       0x00004006
#define VMX_PAGE_FAULT_ERROR_MATCH      0x00004008
#define VMX_CR3_TARGET_COUNT            0x0000400A
#define VMX_VM_EXIT_CTLS                0x0000400C
#define VMX_VM_ENTRY_CTLS               0x00004012
#define VMX_VM_ENTRY_INTR_INFO          0x00004016
#define VMX_VM_ENTRY_EXCEPTION_ERROR    0x00004018
#define VMX_VM_ENTRY_INSTRUCTION_LEN    0x0000401A
#define VMX_SECONDARY_CPU_BASED_CTLS    0x0000401E
#define VMX_VM_INSTRUCTION_ERROR        0x00004400
#define VMX_EXIT_REASON                 0x00004402
#define VMX_VM_EXIT_INTR_INFO           0x00004404
#define VMX_VM_EXIT_INSTRUCTION_LEN     0x0000440C
#define VMX_VMX_INSTRUCTION_INFO        0x0000440E

/* Control fields — 64-bit */
#define VMX_MSR_BITMAP                  0x00002004
#define VMX_TSC_OFFSET                  0x00002010
#define VMX_EPT_POINTER                 0x0000201A

/* Natural-width fields */
#define VMX_CR0_GUEST_HOST_MASK         0x00006000
#define VMX_CR4_GUEST_HOST_MASK         0x00006002
#define VMX_CR0_READ_SHADOW             0x00006004
#define VMX_CR4_READ_SHADOW             0x00006006
#define VMX_EXIT_QUALIFICATION          0x00006400
#define VMX_GUEST_RSP                   0x0000681C
#define VMX_GUEST_RIP                   0x0000681E
#define VMX_GUEST_RFLAGS                0x00006820
#define VMX_GUEST_CR0                   0x00006800
#define VMX_GUEST_CR3                   0x00006802
#define VMX_GUEST_CR4                   0x00006804
#define VMX_GUEST_DEBUGCTL              0x00002802

/* ═══════════════════════════════════════════════════════════════════════════
 * Exit reasons
 * ═══════════════════════════════════════════════════════════════════════════ */

#define VMX_EXIT_EXCEPTION_NMI          0
#define VMX_EXIT_CPUID                  10
#define VMX_EXIT_INVD                   13
#define VMX_EXIT_RDTSC                  16
#define VMX_EXIT_VMCALL                 18
#define VMX_EXIT_VMCLEAR                19
#define VMX_EXIT_VMLAUNCH               20
#define VMX_EXIT_VMPTRLD                21
#define VMX_EXIT_VMPTRST                22
#define VMX_EXIT_VMREAD                 23
#define VMX_EXIT_VMRESUME               24
#define VMX_EXIT_VMWRITE                25
#define VMX_EXIT_VMXOFF                 26
#define VMX_EXIT_VMXON                  27
#define VMX_EXIT_CR_ACCESS              28
#define VMX_EXIT_MSR_READ               31
#define VMX_EXIT_MSR_WRITE              32
#define VMX_EXIT_RDTSCP                 51
#define VMX_EXIT_WBINVD                 54
#define VMX_EXIT_XSETBV                 55
#define VMX_EXIT_EPT_VIOLATION          48
#define VMX_EXIT_EPT_MISCONFIG          49

/* ═══════════════════════════════════════════════════════════════════════════
 * MSR addresses (shared with AMD — same architectural MSRs)
 * ═══════════════════════════════════════════════════════════════════════════ */

#define MSR_TSC                         0x00000010
#define MSR_APIC_BASE                   0x0000001B
#define MSR_FEATURE_CONTROL             0x0000003A
#define MSR_TSC_ADJUST                  0x0000003B
#define MSR_DEBUGCTL                    0x000001D9
#define MSR_MISC_ENABLE                 0x000001A0
#define MSR_PERF_GLOBAL_CTRL            0x0000038F
#define MSR_RTIT_CTL                    0x00000570  /* Intel PT — must trap */
#define MSR_RTIT_STATUS                 0x00000571
#define MSR_MPERF                       0x000000E7
#define MSR_APERF                       0x000000E8
#define MSR_HV_RANGE_START              0x40000000
#define MSR_HV_RANGE_END                0x400000FF
#define MSR_EFER                        0xC0000080

/* Intel PEBS */
#define MSR_PEBS_ENABLE                 0x000003F1
#define MSR_PEBS_LD_LAT                 0x000003F6

/* ═══════════════════════════════════════════════════════════════════════════
 * CR4 bits (Intel-specific detection: VMXE must be hidden)
 * ═══════════════════════════════════════════════════════════════════════════ */

#define CR4_VMXE                        (1ULL << 13)
#define CR4_SMXE                        (1ULL << 14)

/* ═══════════════════════════════════════════════════════════════════════════
 * VM-Entry interruption-information format
 * ═══════════════════════════════════════════════════════════════════════════ */

#define VMX_INTR_INFO_VALID             (1u << 31)
#define VMX_INTR_INFO_TYPE_HW_EXCEPTION (3u << 8)
#define VMX_INTR_INFO_ERROR_VALID       (1u << 11)

#define VMX_VECTOR_UD                   6
#define VMX_VECTOR_GP                   13

/* Inject #GP(0) into guest */
#define VMX_INJECT_GP() do { \
    __vmx_vmwrite(VMX_VM_ENTRY_INTR_INFO, \
        VMX_INTR_INFO_VALID | VMX_INTR_INFO_TYPE_HW_EXCEPTION | \
        VMX_INTR_INFO_ERROR_VALID | VMX_VECTOR_GP); \
    __vmx_vmwrite(VMX_VM_ENTRY_EXCEPTION_ERROR, 0); \
    __vmx_vmwrite(VMX_VM_ENTRY_INSTRUCTION_LEN, 0); \
} while (0)

/* Inject #UD into guest */
#define VMX_INJECT_UD() do { \
    __vmx_vmwrite(VMX_VM_ENTRY_INTR_INFO, \
        VMX_INTR_INFO_VALID | VMX_INTR_INFO_TYPE_HW_EXCEPTION | \
        VMX_VECTOR_UD); \
    __vmx_vmwrite(VMX_VM_ENTRY_INSTRUCTION_LEN, 0); \
} while (0)

/* ═══════════════════════════════════════════════════════════════════════════
 * Per-VCPU anti-detection state (Intel variant)
 * ═══════════════════════════════════════════════════════════════════════════ */

typedef struct _AD_VMX_VCPU_STATE {
    /* TSC compensation */
    UINT64 tsc_at_exit;
    UINT64 accumulated_exit_tsc;

    /* Bare-metal CPUID reference values (captured at init) */
    INT32  cpuid_max_leaf;
    INT32  cpuid_fallback[4];
    INT32  cpuid_leaf1_ecx;

    /* XCR0 valid mask (from CPUID leaf 0xD) */
    UINT64 xcr0_valid_mask;

    /* Original CR4 (to know which bits to expose/hide) */
    UINT64 host_cr4;

    ULONG  processor_index;
} AD_VMX_VCPU_STATE, *PAD_VMX_VCPU_STATE;

/* Guest register context (same layout as svm_anti_detect for easier integration) */
typedef struct _VMX_GUEST_REGS {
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
} VMX_GUEST_REGS, *PVMX_GUEST_REGS;

/* ═══════════════════════════════════════════════════════════════════════════
 * API
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS ad_vmx_init_vcpu(PAD_VMX_VCPU_STATE state, ULONG processor_index);

void ad_vmx_vmexit_entry(PAD_VMX_VCPU_STATE state);
void ad_vmx_vmexit_exit(PAD_VMX_VCPU_STATE state);

/*
 * Configure VMCS fields for anti-detection.
 * Sets CR4 shadow (hides VMXE), MSR bitmap, intercepts.
 * msr_bitmap_va = virtual pointer to 4KB MSR bitmap (page-aligned).
 */
void ad_vmx_configure_vmcs(PAD_VMX_VCPU_STATE state, UINT8* msr_bitmap_va);

/* Exit handlers — return TRUE if handled, FALSE for fallthrough */
BOOLEAN ad_vmx_handle_cpuid(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_msr_read(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_msr_write(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_xsetbv(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_invd(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_rdtsc(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);
BOOLEAN ad_vmx_handle_rdtscp(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);

/* Intel-specific: inject #UD for VMX instructions used as detection probes */
BOOLEAN ad_vmx_handle_vmx_instruction(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);

/* Intel-specific: CR access handler (mask VMXE bit in CR4 reads) */
BOOLEAN ad_vmx_handle_cr_access(PAD_VMX_VCPU_STATE state, PVMX_GUEST_REGS regs);

#ifdef __cplusplus
}
#endif
