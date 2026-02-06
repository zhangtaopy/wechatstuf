#pragma once
#include "inject_method_normal.h"

class RemoteThreadInjectMethod : public InjectMethodNormal 
{
public:
    bool Inject(const InjectMethodParams& params) override {
        bool bRet = false;
        HANDLE hRemoteThread = nullptr;

        if (params.uProcessId == 0
            || params.strDllName.empty())
            return false;

        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, params.uProcessId); 

        if (hProcess == nullptr) {
            return false;
        }

        do 
        {
            ProcessOpWrapper ProcessHelper(hProcess);
            if(!ProcessHelper)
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
            else if(ProcessHelper.GetTargetArch() == PROCESS_ARCH_X86) {
                if (!SetupShellcodeAndParams<unsigned int>(ProcessHelper, params, lpRemoteParam, lpRemoteShellcode)) {
                    break;
                }
            }

            bRet = ProcessHelper->CreateRemoteThreadT(hRemoteThread, lpRemoteShellcode, NULL, 0);
            if (!bRet) {
            }
        } while (0);

        if (hProcess) {
            CloseHandle(hProcess);
            hProcess = nullptr;
        }

        if (hRemoteThread) {
            CloseHandle(hRemoteThread);
            hRemoteThread = nullptr;
        }

        return bRet;
    }
};