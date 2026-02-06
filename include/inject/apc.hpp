#pragma once
#include "inject_method_normal.h"
#include "helper/processhelper.h"

class APCInjectMethod : public InjectMethodNormal 
{
public:
    bool Inject(const InjectMethodParams& params) override 
    {
        bool bRet = false;
        HANDLE hThread = nullptr;

        if (params.uProcessId == 0
            || params.strDllName.empty())
            return false;

        ULONG tid = params.tid.value();
        if (tid == 0) {
            tid = ProcessHelper::GetMainThreadId(params.uProcessId);
        }

        if (tid == 0)
            return false;

        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, params.uProcessId);
        if (hProcess == nullptr) {
            return false;
        }

        do 
        {
            ProcessOpWrapper ProcessHelper(hProcess);
            if (!ProcessHelper)
                break;

            ADDR_T lpRemoteParam = 0;
            if (!ProcessHelper->VirtualAllocExT(lpRemoteParam, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                || lpRemoteParam == NULL) {
                break;
            }

            ADDR_T lpRemoteShellcode = 0;
            if (!ProcessHelper->VirtualAllocExT(lpRemoteShellcode, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
                || lpRemoteShellcode == NULL) {
                break;
            } 

            if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X64) {
                if (!SetupShellcodeAndParams<ADDR_T>(ProcessHelper, params, lpRemoteParam, lpRemoteShellcode)) {
                    break;
                }
            }
            else if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X86) {
                if (!SetupShellcodeAndParams<unsigned int>(ProcessHelper, params, lpRemoteParam, lpRemoteShellcode)) {
                    break;
                }
            }

            hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
            if (hThread == nullptr) {
                break;
            }
               

            bRet = ProcessHelper->QueueUserAPCT(hThread, lpRemoteShellcode, NULL);
        } while (0);

        if (hProcess) {
            CloseHandle(hProcess);
            hProcess = nullptr;
        }

        if (hThread) {
            CloseHandle(hThread);
            hThread = nullptr;
        }

        return bRet;
    }
};