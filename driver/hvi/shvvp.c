#include "shv.h"
#include "hh2vi_spoof.h"
UINT8
ShvIsOurHypervisorPresent (
    VOID
    )
{
    INT32 cpuInfo[4];
    __cpuid(cpuInfo, 1);
    if (cpuInfo[2] & HYPERV_HYPERVISOR_PRESENT_BIT)
    {
        __cpuid(cpuInfo, HYPERV_CPUID_INTERFACE);
        if (cpuInfo[0] == ' vhS')
        {
            return TRUE;
        }
    }
    return FALSE;
}
VOID
ShvCaptureSpecialRegisters (
    _In_ PSHV_SPECIAL_REGISTERS SpecialRegisters
    )
{
    SpecialRegisters->Cr0 = __readcr0();
    SpecialRegisters->Cr3 = __readcr3();
    SpecialRegisters->Cr4 = __readcr4();
    SpecialRegisters->DebugControl = __readmsr(MSR_DEBUG_CTL);
    SpecialRegisters->MsrGsBase = __readmsr(MSR_GS_BASE);
    SpecialRegisters->SysenterCs = __readmsr(0x174);
    SpecialRegisters->SysenterEsp = __readmsr(0x175);
    SpecialRegisters->SysenterEip = __readmsr(0x176);
    SpecialRegisters->KernelDr7 = __readdr(7);
    _sgdt(&SpecialRegisters->Gdtr.Limit);
    __sidt(&SpecialRegisters->Idtr.Limit);
    _str(&SpecialRegisters->Tr);
    _sldt(&SpecialRegisters->Ldtr);
}
DECLSPEC_NORETURN
VOID
ShvVpRestoreAfterLaunch (
    VOID
    )
{
    PSHV_VP_DATA vpData;
    vpData = (PSHV_VP_DATA)((uintptr_t)_AddressOfReturnAddress() +
                            sizeof(CONTEXT) -
                            KERNEL_STACK_SIZE);
    vpData->ContextFrame.EFlags |= EFLAGS_ALIGN_CHECK;
    ShvOsRestoreContext(&vpData->ContextFrame);
}
INT32
ShvVpInitialize (
    _In_ PSHV_VP_DATA Data
    )
{
    INT32 status;
    status = ShvOsPrepareProcessor(Data);
    if (status != SHV_STATUS_SUCCESS)
    {
        return status;
    }
    ShvCaptureSpecialRegisters(&Data->SpecialRegisters);
    ShvOsCaptureContext(&Data->ContextFrame);
    if ((__readeflags() & EFLAGS_ALIGN_CHECK) == 0)
    {
        status = ShvVmxLaunchOnVp(Data);
    }
    return status;
}
VOID
ShvVpUnloadCallback (
    _In_ PSHV_CALLBACK_CONTEXT Context
    )
{
    INT32 cpuInfo[4];
    PSHV_VP_DATA vpData;
    UNREFERENCED_PARAMETER(Context);
    cpuInfo[0] = cpuInfo[1] = 0;
    __cpuidex(cpuInfo, 0x41414141, 0x42424242);
    if (cpuInfo[2] == 0x43434343)
    {
        vpData = (PSHV_VP_DATA)((UINT64)(UINT32)cpuInfo[0] << 32 | (UINT32)cpuInfo[1]);
        if (((uintptr_t)vpData >= 0xFFFF800000000000ULL) &&
            (((uintptr_t)vpData & (PAGE_SIZE - 1)) == 0))
        {
            ShvOsFreeContiguousAlignedMemory(vpData, sizeof(*vpData));
        }
    }
}
PSHV_VP_DATA
ShvVpAllocateData (
    _In_ UINT32 CpuCount
    )
{
    PSHV_VP_DATA data;
    data = ShvOsAllocateContigousAlignedMemory(sizeof(*data) * CpuCount);
    if (data != NULL)
    {
        __stosq((UINT64*)data, 0, (sizeof(*data) / sizeof(UINT64)) * CpuCount);
    }
    return data;
}
VOID
ShvVpFreeData (
    _In_ PSHV_VP_DATA Data,
    _In_ UINT32 CpuCount
    )
{
    ShvOsFreeContiguousAlignedMemory(Data, sizeof(*Data) * CpuCount);
}
VOID
ShvVpLoadCallback (
    _In_ PSHV_CALLBACK_CONTEXT Context
    )
{
    PSHV_VP_DATA vpData;
    INT32 status;
    vpData = NULL;
    if (!ShvVmxProbe())
    {
        status = SHV_STATUS_NOT_AVAILABLE;
        goto Failure;
    }
    vpData = ShvVpAllocateData(1);
    if (vpData == NULL)
    {
        status = SHV_STATUS_NO_RESOURCES;
        goto Failure;
    }
    vpData->SystemDirectoryTableBase = Context->Cr3;
    status = ShvVpInitialize(vpData);
    if (status != SHV_STATUS_SUCCESS)
    {
        goto Failure;
    }
    if ((__readeflags() & EFLAGS_ALIGN_CHECK) == 0)
    {
        status = SHV_STATUS_NOT_PRESENT;
        goto Failure;
    }
    Hh2SpoofRegisterVp((UINT32)ShvOsGetCurrentProcessorNumber(), vpData);
    _InterlockedIncrement((volatile long*)&Context->InitCount);
    return;
Failure:
    if (vpData != NULL)
    {
        ShvVpFreeData(vpData, 1);
    }
    Context->FailedCpu = ShvOsGetCurrentProcessorNumber();
    Context->FailureStatus = status;
    return;
}
