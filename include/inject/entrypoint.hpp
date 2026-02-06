#pragma once
#include "inject_method_base.h"
#include "helper/memoryhelper.h"
#include "helper/pehelper.h"

class EntryPointInjectMethod : public InjectMethodBase 
{
public:
    bool Inject(const InjectMethodParams& params) override {
        bool bRet = false;
        if (!params.entrypoint.has_value())
            return false;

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
            if (!ProcessHelper)
                break;

            ADDR_T EntryPoint = params.entrypoint.value();
            if (EntryPoint == 0) {
                if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X64) {
                    PEHelper<DWORD64> peHelper(hProcess);
                    EntryPoint = peHelper.GetExeEntryPoint();
                }
                else if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X86) {
                    PEHelper<DWORD> peHelper(hProcess);
                    EntryPoint = peHelper.GetExeEntryPoint();
                }
            }

            if(EntryPoint == 0)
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

            if(ProcessHelper.GetTargetArch() == PROCESS_ARCH_X64) {
                if (!SetupShellcodeAndParams<ADDR_T>(ProcessHelper, params, lpRemoteParam, lpRemoteShellcode, EntryPoint)) {
                    break;
                }
            }
            else if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X86) {
                if (!SetupShellcodeAndParams<unsigned int>(ProcessHelper, params, lpRemoteParam, lpRemoteShellcode, EntryPoint)) {
                    break;
                }
            }

            BYTE bHookCode[5] = { 0 };
            if (!ConstructHookCode(ProcessHelper, EntryPoint, lpRemoteShellcode, bHookCode)) {
                break;
            }

            DWORD dwOldProtect = 0;
            if (!ProcessHelper->VirtualProtectExT(EntryPoint, 5, PAGE_EXECUTE_READWRITE, &dwOldProtect)) {
                break;
            }

            SIZE_T dwNumberOfBytes = 0;
            if (!ProcessHelper->WriteProcessMemoryT(EntryPoint, bHookCode, 5, &dwNumberOfBytes)
                || dwNumberOfBytes != 5) {
                break;
            }

            bRet = true;
        } while (0);

        return bRet;
    }

protected:

    bool ConstructHookCode(ProcessOpWrapper& ProcessHelper, ADDR_T EntryPoint, ADDR_T lpRemoteShellcode, PBYTE pHookCode)
    {
        ADDR_T pIntermediateJmpAddress = lpRemoteShellcode;
        if (ProcessHelper.GetTargetArch() == PROCESS_ARCH_X64) {
            pIntermediateJmpAddress = MemoryHelper::FindAndAllocNearBase(ProcessHelper, EntryPoint, 14, PAGE_EXECUTE_READWRITE);
            if (pIntermediateJmpAddress == NULL)
                return false;

            BYTE pStub[14] = { 0 };
            pStub[0] = 0x68;
            ULONGLONG uTempAddr = (ULONGLONG)lpRemoteShellcode;
            *(DWORD*)&pStub[1] = static_cast<DWORD>(uTempAddr);
            uTempAddr = uTempAddr >> 32;
            *(DWORD*)&pStub[5] = 0x042444C7;
            *(DWORD*)&pStub[9] = static_cast<DWORD>(uTempAddr);
            pStub[13] = 0xC3;

            if (!ProcessHelper->WriteProcessMemoryT(pIntermediateJmpAddress, pStub, 14, NULL)) {
                return false;
            }
        }

        pHookCode[0] = 0xE9;
        *(DWORD*)&pHookCode[1] = (DWORD)(static_cast<ULONG_PTR>(pIntermediateJmpAddress) - static_cast<ULONG_PTR>(EntryPoint) - 5);
        return true;
    }


    template<typename T>
    bool SetupShellcodeAndParams(
        ProcessOpWrapper& ProcessHelper,
        const InjectMethodParams& params,
        ADDR_T lpRemoteParam,
        ADDR_T lpRemoteShellcode,
        ADDR_T Entrypoint) {

        ShellCodeMaker::_EntrypointShellcodeParamT<T> Param = { 0 };
        int nLength = sizeof(WCHAR) * params.strDllName.length();

        wcscpy_s(Param.szFileName, MAX_PATH, params.strDllName.c_str());
        Param.ModuleFileName.Length = nLength;
        Param.ModuleFileName.MaximumLength = nLength + 2;
        Param.ModuleFileName.Buffer = static_cast<T>(lpRemoteParam);

        ADDR_T hNtdll = ProcessHelper->GetModuleHandleT(L"ntdll.dll");
        if (hNtdll == NULL)
            return false;

        Param.pfnLdrLoadDll = static_cast<T>(ProcessHelper->GetProcAddressT(hNtdll, "LdrLoadDll"));
        if (Param.pfnLdrLoadDll == NULL) {
            return false;
        }

        SIZE_T NumberOfBytesRead = 0;
        if (!ProcessHelper->ReadProcessMemoryT(Entrypoint, Param.EntryPointCode, 8, &NumberOfBytesRead)
            || NumberOfBytesRead != 8) {
            return false;
        }

        if (!ProcessHelper->WriteProcessMemoryT(lpRemoteParam, &Param, sizeof(Param), NULL)) {
            return false;
        }

        LPVOID lpCodeBuffer = new BYTE[MAXIMUN_SHELLCODE_SIZE];
        if (lpCodeBuffer == nullptr) {
            return false;
        }

        size_t Codelen = ShellCodeMaker::MakeEntrypointLoadDll<T>(
            static_cast<T>(lpRemoteParam), 
            static_cast<T>(Entrypoint), 
            reinterpret_cast<PVOID*>(&lpCodeBuffer));

        if (Codelen == 0) {
            return false;
        }

        BOOL ret = ProcessHelper->WriteProcessMemoryT(lpRemoteShellcode, lpCodeBuffer, Codelen, NULL);

        if (lpCodeBuffer) {
            delete[] lpCodeBuffer;
            lpCodeBuffer = nullptr;
        }

        return ret;
    }
};