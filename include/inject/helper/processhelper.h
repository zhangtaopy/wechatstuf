#pragma once
#include <windows.h>
#include <TlHelp32.h>

namespace ProcessHelper
{
    static DWORD GetMainThreadId(DWORD pid)
    {
        DWORD				dwThreadId = 0;
        THREADENTRY32		te32 = { sizeof(te32) };

        HANDLE hThreadSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hThreadSnap == INVALID_HANDLE_VALUE)
        {
            return 0;
        }
        if (Thread32First(hThreadSnap, &te32))
        {
            do {
                if (pid == te32.th32OwnerProcessID)
                {
                    dwThreadId = te32.th32ThreadID;
                    break;
                }
            } while (Thread32Next(hThreadSnap, &te32));
        }
        CloseHandle(hThreadSnap);
        return dwThreadId;
    }
}