#pragma once
#include <ntddk.h>
#include <intrin.h>
#define VMCB_CTRL_INTERCEPT_MISC1   0x00C
#define VMCB_CTRL_INTERCEPT_MISC2   0x010
#define VMCB_CTRL_MSR_PERM_BASE     0x048
#define VMCB_CTRL_TSC_OFFSET        0x050
#define VMCB_CTRL_EXITCODE          0x070
#define VMCB_CTRL_EXITINFO1         0x078
#define VMCB_CTRL_EXITINFO2         0x080
#define VMCB_CTRL_EVENTINJ          0x0A8
#define VMCB_CTRL_NEXT_RIP          0x0C8
#define INTERCEPT_RDTSC             (1u << 14)
#define INTERCEPT_CPUID             (1u << 18)
#define INTERCEPT_INVD              (1u << 22)
#define INTERCEPT_INVLPGA           (1u << 26)
#define INTERCEPT_MSR_PROT          (1u << 28)
#define INTERCEPT_VMRUN             (1u << 0)
#define INTERCEPT_VMMCALL           (1u << 1)
#define INTERCEPT_VMLOAD            (1u << 2)
#define INTERCEPT_VMSAVE            (1u << 3)
#define INTERCEPT_STGI              (1u << 4)
#define INTERCEPT_CLGI              (1u << 5)
#define INTERCEPT_SKINIT            (1u << 6)
#define INTERCEPT_RDTSCP            (1u << 7)
#define INTERCEPT_XSETBV            (1u << 13)
#define VMEXIT_EXCP_DB              0x41
#define VMEXIT_EXCP_GP              0x4D
#ifndef VMEXIT_RDTSC
#define VMEXIT_RDTSC                0x6E
#endif
#ifndef VMEXIT_RDPMC
#define VMEXIT_RDPMC                0x6F
#endif
#ifndef VMEXIT_CPUID
#define VMEXIT_CPUID                0x72
#endif
#ifndef VMEXIT_INVD
#define VMEXIT_INVD                 0x76
#endif
#ifndef VMEXIT_MSR
#define VMEXIT_MSR                  0x7C
#endif
#ifndef VMEXIT_VMMCALL
#define VMEXIT_VMMCALL              0x81
#endif
#ifndef VMEXIT_RDTSCP
#define VMEXIT_RDTSCP               0x87
#endif
#ifndef VMEXIT_WBINVD
#define VMEXIT_WBINVD               0x89
#endif
#ifndef VMEXIT_XSETBV
#define VMEXIT_XSETBV               0x8D
#endif
#ifndef VMEXIT_NPF
#define VMEXIT_NPF                  0x400
#endif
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
#define MSR_HV_RANGE_END            0x4FFFFFFF
#define MSR_EFER                    0xC0000080
#define MSR_STAR                    0xC0000081
#define MSR_LSTAR                   0xC0000082
#define MSR_TSC_AUX                 0xC0000103
#define MSR_TSC_RATIO               0xC0000104
#define MSR_VM_CR                   0xC0010114
#define MSR_VM_HSAVE_PA             0xC0010117
#define MSR_IRPERF                  0xC00000E9
#ifndef EFER_SVME
#define EFER_SVME                   (1ULL << 12)
#endif
#define VM_CR_SVMDIS                (1ULL << 4)
#define TSC_RATIO_DEFAULT           (1ULL << 32)
#define EVENTINJ_VALID              (1ull << 31)
#define EVENTINJ_TYPE_EXCEPTION     (3ull << 8)
#define EVENTINJ_ERROR_VALID        (1ull << 11)
#define EVENTINJ_GP                 0x0D
#define EVENTINJ_UD                 0x06
#define INJECT_GP(vmcb)             \
    (*(volatile UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_ERROR_VALID | EVENTINJ_GP)
#define INJECT_GP_CODE(vmcb, code)  \
    (*(volatile UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_ERROR_VALID | EVENTINJ_GP | \
        ((UINT64)(code) << 32))
#define INJECT_UD(vmcb)             \
    (*(volatile UINT64*)((UINT8*)(vmcb) + VMCB_CTRL_EVENTINJ) = \
        EVENTINJ_VALID | EVENTINJ_TYPE_EXCEPTION | EVENTINJ_UD)
#define VMCB_U64(vmcb, off)   (*(volatile UINT64*)((UINT8*)(vmcb) + (off)))
#define VMCB_U32(vmcb, off)   (*(volatile UINT32*)((UINT8*)(vmcb) + (off)))
#define VMCB_GUEST_EFER             0x4D0
#define VMCB_GUEST_CR4              0x548
#define VMCB_GUEST_CR3              0x550
#define VMCB_GUEST_CR0              0x558
#define VMCB_GUEST_DR7              0x560
#define VMCB_GUEST_DR6              0x568
#define VMCB_GUEST_RFLAGS           0x570
#define VMCB_GUEST_RIP              0x578
#define VMCB_GUEST_RSP              0x5D8
#define VMCB_GUEST_RAX              0x5F8
#define VMCB_GUEST_CR2              0x640
#define VMCB_GUEST_DBGCTL           0x670
typedef struct _AD_VCPU_STATE {
    INT32  cpuid_max_leaf;
    INT32  cpuid_fallback[4];
    INT32  cpuid_leaf1_ecx;
    UINT64 xcr0_valid_mask;
    UINT64 host_xcr0;
    UINT64 guest_xcr0;
    UINT32 xcr0_guest_dirty;
    UINT64 guest_tsc_adjust;
    UINT64 guest_tsc_aux;
    UINT64 guest_tsc_ratio;
    UINT64 guest_vm_cr;
    UINT64 guest_vm_hsave_pa;
    INT64  tsc_offset;
    UINT32 has_nrips;
    UINT32 has_tscrate;
    UINT32 has_xsave;
    UINT64 efer_writable_mask;
    ULONG  processor_index;
} AD_VCPU_STATE, *PAD_VCPU_STATE;
#ifdef __cplusplus
extern "C" {
#endif
NTSTATUS ad_init_vcpu(PAD_VCPU_STATE state, ULONG processor_index);
void ad_vmexit_entry(PAD_VCPU_STATE state);
void ad_vmexit_exit(PAD_VCPU_STATE state, void* vmcb);
void ad_configure_vmcb(void* vmcb, void* msrpm_va, UINT64 msrpm_pa);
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
