#pragma once
#include "inject_method_base.h"
#include "include/processop_wrapper/ProcessOpWrapper.h"
#include "shellcodemaker.h"

class InjectMethodNormal : public InjectMethodBase 
{
public:
    virtual ~InjectMethodNormal() = default;
    virtual bool Inject(const InjectMethodParams& params) {
        return false;
    }

protected:
    template<typename T>
    bool SetupShellcodeAndParams(
        ProcessOpWrapper& ProcessHelper,
        const InjectMethodParams& params,
        ADDR_T lpRemoteParam,
        ADDR_T lpRemoteShellcode) {

        ShellCodeMaker::_NormalShellcodeParamT<T> Param = { 0 };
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

        if (!ProcessHelper->WriteProcessMemoryT(lpRemoteParam, &Param, sizeof(Param), NULL)) {
            return false;
        }

        LPVOID lpCodeBuffer = new BYTE[MAXIMUN_SHELLCODE_SIZE];
        if (lpCodeBuffer == nullptr) {
            return false;
        }

        size_t Codelen = ShellCodeMaker::MakeNormalLoaddll<T>(static_cast<T>(lpRemoteParam), reinterpret_cast<PVOID*>(&lpCodeBuffer));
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