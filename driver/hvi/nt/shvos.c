#include <ntifs.h>
#include <stdarg.h>
#include "..\shv_x.h"
#include "..\hh2vi_spoof.h"
#pragma warning(disable:4221)
#pragma warning(disable:4204)
NTKERNELAPI
_IRQL_requires_max_(APC_LEVEL)
_IRQL_requires_min_(PASSIVE_LEVEL)
_IRQL_requires_same_
VOID
KeGenericCallDpc (
    _In_ PKDEFERRED_ROUTINE Routine,
    _In_opt_ PVOID Context
    );
NTKERNELAPI
_IRQL_requires_(DISPATCH_LEVEL)
_IRQL_requires_same_
VOID
KeSignalCallDpcDone (
    _In_ PVOID SystemArgument1
    );
NTKERNELAPI
_IRQL_requires_(DISPATCH_LEVEL)
_IRQL_requires_same_
LOGICAL
KeSignalCallDpcSynchronize (
    _In_ PVOID SystemArgument2
    );
DRIVER_INITIALIZE DriverEntry;
DECLSPEC_NORETURN
VOID
__cdecl
ShvOsRestoreContext2 (
    _In_ PCONTEXT ContextRecord,
    _In_opt_ struct _EXCEPTION_RECORD * ExceptionRecord
    );
VOID
ShvVmxCleanup (
    _In_ UINT16 Data,
    _In_ UINT16 Teb
    );
typedef struct _SHV_DPC_CONTEXT
{
    PSHV_CPU_CALLBACK Routine;
    struct _SHV_CALLBACK_CONTEXT* Context;
} SHV_DPC_CONTEXT, *PSHV_DPC_CONTEXT;
#define KGDT64_R3_DATA      0x28
#define KGDT64_R3_CMTEB     0x50
PVOID g_PowerCallbackRegistration;
static KEVENT g_SystemCr3Event;
static UINT64 g_SystemCr3;
static VOID ShvOsCaptureSystemCr3Thread (
    _In_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(Context);
    g_SystemCr3 = __readcr3();
    KeSetEvent(&g_SystemCr3Event, IO_NO_INCREMENT, FALSE);
}
UINT64 ShvOsGetSystemCr3 (
    VOID
    )
{
    HANDLE threadHandle = NULL;
    LARGE_INTEGER timeout;
    NTSTATUS status;
    g_SystemCr3 = 0;
    KeInitializeEvent(&g_SystemCr3Event, NotificationEvent, FALSE);
    status = PsCreateSystemThread(&threadHandle,
                                  THREAD_ALL_ACCESS,
                                  NULL,
                                  NULL,
                                  NULL,
                                  ShvOsCaptureSystemCr3Thread,
                                  NULL);
    if (!NT_SUCCESS(status) || (threadHandle == NULL))
    {
        return 0;
    }
    ZwClose(threadHandle);
    timeout.QuadPart = -50000000LL;
    status = KeWaitForSingleObject(&g_SystemCr3Event,
                                   Executive,
                                   KernelMode,
                                   FALSE,
                                   &timeout);
    if (status != STATUS_SUCCESS)
    {
        return 0;
    }
    return g_SystemCr3;
}
NTSTATUS
FORCEINLINE
ShvOsErrorToError (
    INT32 Error
    )
{
    if (Error == SHV_STATUS_NOT_AVAILABLE)
    {
        return STATUS_HV_FEATURE_UNAVAILABLE;
    }
    if (Error == SHV_STATUS_NO_RESOURCES)
    {
        return STATUS_HV_NO_RESOURCES;
    }
    if (Error == SHV_STATUS_NOT_PRESENT)
    {
        return STATUS_HV_NOT_PRESENT;
    }
    if (Error == SHV_STATUS_SUCCESS)
    {
        return STATUS_SUCCESS;
    }
    return STATUS_UNSUCCESSFUL;
}
VOID
ShvOsDpcRoutine (
    _In_ struct _KDPC *Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    PSHV_DPC_CONTEXT dpcContext = DeferredContext;
    UNREFERENCED_PARAMETER(Dpc);
    __analysis_assume(DeferredContext != NULL);
    __analysis_assume(SystemArgument1 != NULL);
    __analysis_assume(SystemArgument2 != NULL);
    dpcContext->Routine(dpcContext->Context);
    ShvVmxCleanup(KGDT64_R3_DATA | RPL_MASK, KGDT64_R3_CMTEB | RPL_MASK);
    KeSignalCallDpcSynchronize(SystemArgument2);
    KeSignalCallDpcDone(SystemArgument1);
}
INT32
ShvOsPrepareProcessor (
    _In_ PSHV_VP_DATA VpData
    )
{
    UNREFERENCED_PARAMETER(VpData);
    return SHV_STATUS_SUCCESS;
}
VOID
ShvOsUnprepareProcessor (
    _In_ PSHV_VP_DATA VpData
    )
{
    __lgdt(&VpData->SpecialRegisters.Gdtr.Limit);
    __lidt(&VpData->SpecialRegisters.Idtr.Limit);
}
VOID
PowerCallback (
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    UNREFERENCED_PARAMETER(CallbackContext);
    if (Argument1 != (PVOID)PO_CB_SYSTEM_STATE_LOCK)
    {
        return;
    }
    if (ARGUMENT_PRESENT(Argument2))
    {
        ShvLoad();
    }
    else
    {
        ShvUnload();
    }
}
VOID
ShvOsFreeContiguousAlignedMemory (
    _In_ PVOID BaseAddress,
    _In_ SIZE_T Size
    )
{
    UNREFERENCED_PARAMETER(Size);
    MmFreeContiguousMemory(BaseAddress);
}
PVOID
ShvOsAllocateContigousAlignedMemory (
    _In_ SIZE_T Size
    )
{
    PHYSICAL_ADDRESS lowest, highest;
    lowest.QuadPart = 0;
    highest.QuadPart = lowest.QuadPart - 1;
    return MmAllocateContiguousNodeMemory(Size,
                                          lowest,
                                          highest,
                                          lowest,
                                          PAGE_READWRITE,
                                          KeGetCurrentNodeNumber());
}
ULONGLONG
ShvOsGetPhysicalAddress (
    _In_ PVOID BaseAddress
    )
{
    return MmGetPhysicalAddress(BaseAddress).QuadPart;
}
VOID
ShvOsRunCallbackOnProcessors (
    _In_ PSHV_CPU_CALLBACK Routine,
    _In_opt_ PVOID Context
    )
{
    SHV_DPC_CONTEXT dpcContext;
    dpcContext.Routine = Routine;
    dpcContext.Context = Context;
    KeGenericCallDpc(ShvOsDpcRoutine, &dpcContext);
}
VOID
ShvOsRestoreContext(
    _In_ PCONTEXT ContextRecord
    )
{
    ShvOsRestoreContext2(ContextRecord, NULL);
}
VOID
ShvOsCaptureContext (
    _In_ PCONTEXT ContextRecord
    )
{
    RtlCaptureContext(ContextRecord);
}
INT32
ShvOsGetCurrentProcessorNumber (
    VOID
    )
{
    PROCESSOR_NUMBER number;
    number.Group = 0;
    number.Number = 0;
    number.Reserved = 0;
    KeGetCurrentProcessorNumberEx(&number);
    return (INT32)(number.Group * 64 + number.Number);
}
INT32
ShvOsGetActiveProcessorCount (
    VOID
    )
{
    return (INT32)KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
}
VOID
ShvOsDebugPrint (
    _In_ PCCH Format,
    ...
    )
{
    va_list arglist;
    va_start(arglist, Format);
    vDbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, Format, arglist);
    va_end(arglist);
}
VOID
DriverUnload (
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (g_PowerCallbackRegistration != NULL)
    {
        ExUnregisterCallback(g_PowerCallbackRegistration);
        g_PowerCallbackRegistration = NULL;
    }
    ShvUnload();
}
NTSTATUS
DriverEntry (
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;
    PCALLBACK_OBJECT callbackObject;
    UNICODE_STRING callbackName =
        RTL_CONSTANT_STRING(L"\\Callback\\PowerState");
    OBJECT_ATTRIBUTES objectAttributes =
        RTL_CONSTANT_OBJECT_ATTRIBUTES(&callbackName,
                                       OBJ_CASE_INSENSITIVE |
                                       OBJ_KERNEL_HANDLE);
    UNREFERENCED_PARAMETER(RegistryPath);
    if (DriverObject != NULL)
    {
        DriverObject->DriverUnload = DriverUnload;
    }
    status = ExCreateCallback(&callbackObject, &objectAttributes, FALSE, TRUE);
    if (!NT_SUCCESS(status))
    {
        return status;
    }
    g_PowerCallbackRegistration = ExRegisterCallback(callbackObject,
                                                     PowerCallback,
                                                     NULL);
    ObDereferenceObject(callbackObject);
    if (g_PowerCallbackRegistration == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ShvOsErrorToError(ShvLoad());
    if (NT_SUCCESS(status))
    {
        Hh2SpoofInit();
    }
    if (!NT_SUCCESS(status))
    {
        ExUnregisterCallback(g_PowerCallbackRegistration);
    }
    return status;
}
