#pragma once
#include "../Global.h"
namespace Spoof
{
    bool Init();
    void RegisterVp(ULONG cpu, SVM::PVIRTUAL_PROCESSOR_DATA vp);
    UINT64 HandleVmCall(SVM::PVIRTUAL_PROCESSOR_DATA vp, UINT64 command, UINT64 arg1, UINT64 arg2);
    void ProcessPendingAtExit(SVM::PVIRTUAL_PROCESSOR_DATA vp);
    UINT64 UnspoofAllAtRoot(SVM::PVIRTUAL_PROCESSOR_DATA vp);
}
