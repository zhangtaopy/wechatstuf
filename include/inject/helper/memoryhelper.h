#pragma once
#include "include/processop_wrapper/ProcessOpWrapper.h"

namespace MemoryHelper
{
    static ADDR_T FindAndAllocNearBase(ProcessOpWrapper& ProcessHelper, ADDR_T pbBase, DWORD cbAlloc, DWORD flProtect)
    {
        if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X86) {
            ADDR_T Alloced = 0;
            if (!ProcessHelper->VirtualAllocExT(Alloced, cbAlloc, MEM_COMMIT | MEM_RESERVE, flProtect))
                return NULL;
            return Alloced;
        }
        else {
            MEMORY_BASIC_INFORMATION64 mbi;
            ZeroMemory(&mbi, sizeof(mbi));

            for (ADDR_T pbLast = pbBase;;
                pbLast = (ADDR_T)mbi.BaseAddress + mbi.RegionSize)
            {

                if (ProcessHelper->VirtualQueryExT(pbLast, reinterpret_cast<PVOID>(&mbi), sizeof(mbi)) <= 0)
                {
                    if (GetLastError() == ERROR_INVALID_PARAMETER)
                    {
                        break;
                    }
                    break;
                }

                if ((mbi.State != MEM_FREE)) {
                    continue;
                }

                ADDR_T pbAddress = (ADDR_T)(((ADDR_T)mbi.BaseAddress + 0xffff) & ~(ADDR_T)0xffff);

                for (; static_cast<ULONGLONG>(pbAddress) < mbi.BaseAddress + mbi.RegionSize; pbAddress += 0x10000)
                {
                    ADDR_T pbAlloc = pbAddress;
                    if (!ProcessHelper->VirtualAllocExT(pbAlloc, cbAlloc, MEM_RESERVE, flProtect))
                        continue;

                    if (!ProcessHelper->VirtualAllocExT(pbAlloc, cbAlloc, MEM_COMMIT, flProtect))
                        continue;

                    return pbAlloc;
                }
            }

        }

        return NULL;
    }
}