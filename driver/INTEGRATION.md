# SVM Anti-Detection Module — Integration Guide

## Files
- `svm_anti_detect.h` — header, structures, API
- `svm_anti_detect.c` — all exit handlers

## Integration Steps

### 1. Add to your driver build
Add both files to your kernel driver project. They require `ntddk.h` and `intrin.h` (standard WDK).

### 2. Allocate per-VCPU state
```c
// In your per-VCPU data structure:
AD_VCPU_STATE anti_detect;
```

### 3. Initialize on each core
```c
// During HV setup, on each logical processor:
ad_init_vcpu(&vcpu->anti_detect, KeGetCurrentProcessorNumber());
```

### 4. Configure VMCB
```c
// After creating VMCB and MSRPM for each VCPU:
ad_configure_vmcb(vcpu->vmcb, vcpu->msrpm_va);
```

### 5. Wire into VMEXIT handler
```c
void handle_vmexit(VCPU* vcpu)
{
    void* vmcb = vcpu->vmcb;
    GUEST_REGS* regs = &vcpu->guest_regs;
    AD_VCPU_STATE* ad = &vcpu->anti_detect;

    // FIRST: snapshot TSC
    ad_vmexit_entry(ad);

    UINT64 exit_code = *(UINT64*)((UINT8*)vmcb + 0x070);

    switch (exit_code)
    {
    case VMEXIT_CPUID:
        ad_handle_cpuid(ad, vmcb, regs);
        break;

    case VMEXIT_MSR:
        if (!ad_handle_msr(ad, vmcb, regs))
            your_msr_handler(vcpu);  // fallback for unhandled MSRs
        break;

    case VMEXIT_XSETBV:
        ad_handle_xsetbv(ad, vmcb, regs);
        break;

    case VMEXIT_INVD:
        ad_handle_invd(ad, vmcb, regs);
        break;

    case VMEXIT_VMMCALL:
        your_vmmcall_handler(vcpu); // your hypercall protocol
        break;

    case VMEXIT_NPF:
        your_npt_handler(vcpu);     // NPT shadow pages for spoofing
        break;

    // ... other exits ...
    }

    // LAST: apply TSC compensation before VMRUN
    ad_vmexit_exit(ad, vmcb);
}
```

## What Each Handler Defeats

| Handler | Detection Vector | AC Using It |
|---------|-----------------|-------------|
| `ad_handle_cpuid` | Leaf 0x40000000 brand, ECX.31 hypervisor bit, leaf comparison | EAC, BattlEye, Vanguard |
| `ad_handle_msr` (synthetic) | MSR 0x40000000+ probe → must #GP | EAC, BattlEye |
| `ad_handle_msr` (TSC) | RDMSR 0x10 ≠ RDTSC (AMD errata) | EAC |
| `ad_handle_msr` (DEBUGCTL) | LBR bit write/readback | EAC |
| `ad_handle_msr` (MISC_ENABLE) | Turbo bit 38 toggle | hvdetecc |
| `ad_handle_xsetbv` | Invalid XCR index/value must #GP | EAC, hvdetecc |
| `ad_handle_invd` | INVD vs WBINVD cache side-channel | hvdetecc |
| `ad_vmexit_exit` (TSC offset) | RDTSC/CPUID/RDTSC timing (~200 vs ~2000 cycles) | EAC, BattlEye |
| `ad_configure_vmcb` | Don't intercept RDTSC/RDTSCP (let TSC_OFFSET handle) | All |

## AMD SVM Advantages (already clean)
- No CR4.VMXE (Intel only, AMD uses EFER.SVME which is hidden)
- No PEBS (Intel only, AMD has IBS — not checked by ACs)
- No Intel PT (AMD doesn't have it)
- Bare metal Type-1 → no virtual PCI devices, real GPU present
- VMCALL instruction #UDs on AMD (only VMMCALL works)
