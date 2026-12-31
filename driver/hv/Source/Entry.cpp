#include "Global.h"
#include "Spoof/Spoof.h"
NTSTATUS PreallocatePools()
{
    for (UINT32 i = 0; i < ARRAYSIZE(Global::PreallocatedPools); i++)
    {
        Global::PreallocatedPools[i] = Utils::AllocatePageAligned(Utils::PreallocatedPoolSize);
        if (!Global::PreallocatedPools[i])
            return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}
EXTERN_C NTSTATUS Entry()
{
    if (!Memory::PreparePages())
        return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS status = SVM::CheckSupport();
    if (!NT_SUCCESS(status))
        return status;
    status = PreallocatePools();
    if (!NT_SUCCESS(status))
        return status;
    Global::BlankPage = Utils::AllocatePageAligned(PAGE_SIZE);
    if (!Global::BlankPage)
        return STATUS_INSUFFICIENT_RESOURCES;
    Spoof::Init();
    HANDLE threadHandle;
    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, nullptr, nullptr, nullptr, SVM::VirtualizeAllProcessors, nullptr);
    if (!NT_SUCCESS(status))
        return status;
    return status;
}
