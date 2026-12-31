#include "../../Global.h"
#include "../../Spoof/Spoof.h"
__forceinline void HandleInvalid(const SVM::PVIRTUAL_PROCESSOR_DATA vpData, const SVM::PGUEST_CONTEXT guestContext)
{
    UNREFERENCED_PARAMETER(vpData);
    guestContext->VpRegs->Rax = 0xFFFF;
}
__forceinline void HandleCheckPresence(const SVM::PVIRTUAL_PROCESSOR_DATA vpData, const SVM::PGUEST_CONTEXT guestContext)
{
    UNREFERENCED_PARAMETER(vpData);
    guestContext->VpRegs->Rax = Shared::COMM_CHECK;
}
void HandleGetDirectoryBase(const SVM::PVIRTUAL_PROCESSOR_DATA vpData, const SVM::PGUEST_CONTEXT guestContext)
{
    const ULONG64 cr3 = vpData->GuestVmcb.StateSaveArea.Cr3 & ~0xFFFULL;
    guestContext->VpRegs->Rax = (cr3 != 0 && cr3 < (1ULL << 48)) ? cr3 : 0;
}
void HandleCopyProcessMemory(const SVM::PVIRTUAL_PROCESSOR_DATA vpData, const SVM::PGUEST_CONTEXT guestContext)
{
    UNREFERENCED_PARAMETER(vpData);
    const UINT32 processorIndex = static_cast<UINT32>(vpData->HostStackLayout.ProcessorIndex);
    const ULONG64 controlData = guestContext->VpRegs->R8;
    const ULONG64 currentProcessCr3 = guestContext->VpRegs->R9;
    Shared::COPY_MEMORY_DATA copyData = { 0 };
    SIZE_T bytesRead;
    NTSTATUS status = Memory::ReadProcessMemory(processorIndex, currentProcessCr3, controlData, &copyData, sizeof(Shared::COPY_MEMORY_DATA), &bytesRead);
    if (!NT_SUCCESS(status))
    {
        guestContext->VpRegs->Rax = Shared::ErrorCodes::ControlBlockReadFail;
        return;
    }
    if (copyData.NumberOfBytes > Shared::MAX_RW_SIZE)
    {
        guestContext->VpRegs->Rax = Shared::ErrorCodes::MemoryCopyTooLarge;
        return;
    }
    status = Memory::CopyProcessMemory(processorIndex, copyData.SourceDirectoryBase, copyData.SourceAddress, copyData.DestinationDirectoryBase, copyData.DestinationAddress, copyData.NumberOfBytes);
    if (!NT_SUCCESS(status))
    {
        guestContext->VpRegs->Rax = status == STATUS_ABANDONED ? Shared::ErrorCodes::MemoryCopyFailSource : Shared::ErrorCodes::MemoryCopyFailTarget;
        return;
    }
    guestContext->VpRegs->Rax = Shared::ErrorCodes::Success;
}
void HandleProtectSelf(const SVM::PVIRTUAL_PROCESSOR_DATA vpData, const SVM::PGUEST_CONTEXT guestContext)
{
    UNREFERENCED_PARAMETER(vpData);
    SVM::ProtectSelf(vpData->HostStackLayout.SharedVpData);
    vpData->GuestVmcb.ControlArea.VmcbClean &= 0xFFFFFFEF;
    vpData->GuestVmcb.ControlArea.TlbControl = 1;
    guestContext->VpRegs->Rax = Shared::ErrorCodes::Success;
}
void SVM::HandleVMCall(const PVIRTUAL_PROCESSOR_DATA vpData, const PGUEST_CONTEXT guestContext)
{
    const ULONG64 magic = guestContext->VpRegs->Rcx;
    if (magic == Shared::MAGIC)
    {
        const ULONG64 command = guestContext->VpRegs->Rdx;
        switch (command)
        {
        case Shared::CheckPresence:
            HandleCheckPresence(vpData, guestContext);
            break;
        case Shared::GetDirectoryBase:
            HandleGetDirectoryBase(vpData, guestContext);
            break;
        case Shared::CopyProcessMemory:
            HandleCopyProcessMemory(vpData, guestContext);
            break;
        case Shared::ProtectSelf:
            HandleProtectSelf(vpData, guestContext);
            break;
        case Shared::SpooferSpoofSMBIOS:
        case Shared::SpooferSpoofDiskSerial:
        case Shared::SpooferSpoofMAC:
            guestContext->VpRegs->Rax = Spoof::HandleVmCall(vpData, command,
                guestContext->VpRegs->R8, guestContext->VpRegs->R9);
            break;
        case Shared::SpooferUnspoofAll:
            guestContext->VpRegs->Rax = Spoof::UnspoofAllAtRoot(vpData);
            break;
        case Shared::SpooferGetSpoofStatus:
        case Shared::SpooferReadPhysical:
        case Shared::SpooferWritePhysical:
        case Shared::SpooferScanPhysical:
            HandleInvalid(vpData, guestContext);
            break;
        default:
            HandleInvalid(vpData, guestContext);
            break;
        }
    }
    else
    {
        InjectGeneralProtectionException(vpData);
        return;
    }
    {
        const UINT64 nextRip = vpData->GuestVmcb.ControlArea.NRip;
        vpData->GuestVmcb.StateSaveArea.Rip = (nextRip != 0)
            ? nextRip
            : (vpData->GuestVmcb.StateSaveArea.Rip + 3);
    }
}
