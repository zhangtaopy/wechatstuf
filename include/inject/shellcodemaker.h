#pragma once
#include <windows.h>
#include "include/asmjit/Helper/AsmFactory.h"

namespace ShellCodeMaker
{
#define MAXIMUN_SHELLCODE_SIZE 0x1000

    template <class T>
    struct _UNICODE_STRING_T
    {
        union
        {
            struct
            {
                WORD Length;
                WORD MaximumLength;
            };
            T dummy;
        };
        T Buffer;
    };

    template <class T>
    struct _NormalShellcodeParamT
    {
        WCHAR szFileName[MAX_PATH];
        _UNICODE_STRING_T<T> ModuleFileName;
        T ModuleHandle;
        T pfnLdrLoadDll;
    };

    template <class T>
    struct _EntrypointShellcodeParamT
    {
        WCHAR szFileName[MAX_PATH];
        _UNICODE_STRING_T<T> ModuleFileName;
        BYTE EntryPointCode[8];
        T ModuleHandle;
        T pfnLdrLoadDll;
    };

    template <class T>
    static size_t MakeNormalLoaddll(IN T RemoteParam, OUT PVOID* pShellCode)
    {
        AsmHelperPtr Helper;
        size_t ret = 0;

        if(sizeof(T) == sizeof(DWORD64)) {
            Helper = AsmFactory::GetAssembler(mt_mod64);
        }
        else {
            Helper = AsmFactory::GetAssembler(mt_mod32);
        }

        if (!Helper)
            return 0;

        T ModuleName = RemoteParam + offsetof(_NormalShellcodeParamT<T>, ModuleFileName);
        T pfnLdrLoadDll = RemoteParam + offsetof(_NormalShellcodeParamT<T>, pfnLdrLoadDll);
        T ModuleHandle = RemoteParam + offsetof(_NormalShellcodeParamT<T>, ModuleHandle);

        IAsmHelper& a = *Helper;
        a.GenPrologue();
        a->mov_ptr(a->zax, pfnLdrLoadDll);
        a.GenCall(a->zax, { 0, 0, ModuleName, ModuleHandle });
        a.GenEpilogue();

        if (a->getCodeSize() <= MAXIMUN_SHELLCODE_SIZE) {
            ret = a->getCodeSize();
            memcpy_s(*pShellCode, MAXIMUN_SHELLCODE_SIZE, a->make(), a->getCodeSize());
        }

        return ret;
    }

    template <class T>
    static size_t MakeEntrypointLoadDll(IN T RemoteParam, T EntryPoint, OUT PVOID* pShellCode)
    {
        AsmHelperPtr Helper;
        size_t ret = 0;

        if (sizeof(T) == sizeof(DWORD64)) {
            Helper = AsmFactory::GetAssembler(mt_mod64);
        }
        else {
            Helper = AsmFactory::GetAssembler(mt_mod32);
        }

        if (!Helper)
            return 0;

        T ModuleName = RemoteParam + offsetof(_EntrypointShellcodeParamT<T>, ModuleFileName);
        T pfnLdrLoadDll = RemoteParam + offsetof(_EntrypointShellcodeParamT<T>, pfnLdrLoadDll);
        T ModuleHandle = RemoteParam + offsetof(_EntrypointShellcodeParamT<T>, ModuleHandle);
        T EntryPointCode = RemoteParam + offsetof(_EntrypointShellcodeParamT<T>, EntryPointCode);

        IAsmHelper& a = *Helper;
        a.GenRegSaver();

        //恢复原入口点
        a->mov(a->zdi, EntryPoint);
        a->mov(a->zsi, EntryPointCode);
        a->mov(asmjit::x86::eax, asmjit::x86::dword_ptr(a->zsi, 0));
        a->mov(asmjit::x86::dword_ptr(a->zdi, 0), asmjit::x86::eax);
        a->mov(asmjit::x86::eax, asmjit::x86::dword_ptr(a->zsi, 4));
        a->mov(asmjit::x86::dword_ptr(a->zdi, 4), asmjit::x86::eax);

        //call ldrloaddll
        a->mov_ptr(a->zax, pfnLdrLoadDll);
        a.GenCall(a->zax, { 0, 0, ModuleName, ModuleHandle });
        a.GenRegRecover();

        //返回entrypoint
        a.GenRetAddr(EntryPoint);

        if (a->getCodeSize() <= MAXIMUN_SHELLCODE_SIZE) {
            ret = a->getCodeSize();
            memcpy_s(*pShellCode, MAXIMUN_SHELLCODE_SIZE, a->make(), a->getCodeSize());
        }

        return ret;
    }
}
