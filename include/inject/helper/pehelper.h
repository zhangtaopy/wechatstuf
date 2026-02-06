#pragma once
#include "include/processop_wrapper/ProcessOpWrapper.h"

template <typename T>
struct TypeTraits;

template <>
struct TypeTraits<DWORD> {
    using NtHeadersType = IMAGE_NT_HEADERS32;
    using MemoryBasicInfoType = MEMORY_BASIC_INFORMATION32;
};

template <>
struct TypeTraits<DWORD64> {
    using NtHeadersType = IMAGE_NT_HEADERS64;
    using MemoryBasicInfoType = MEMORY_BASIC_INFORMATION64;
};

template <class T>
class PEHelper
{
    using NtHeadersType = typename TypeTraits<T>::NtHeadersType;
    using MemoryBasicInfoType = typename TypeTraits<T>::MemoryBasicInfoType;
public:
    PEHelper(HANDLE hProcess) : ProcessHelper_(hProcess) 
    {

    }

    ~PEHelper() {}

    T GetExeEntryPoint() 
    {
        T ExeModule = FindExe();
        if (ExeModule == 0)
            return NULL;

        return GetModuleEntryPoint(ExeModule);
    }

    T GetModuleEntryPoint(T module)
    {
        T EntryPoint = 0;
        BYTE* pbPeHead = new BYTE[4096];
        memset(pbPeHead, 0, 4096);

        do 
        {
            SIZE_T bytereads = 0;
            if(!ProcessHelper_->ReadProcessMemoryT(module, pbPeHead, 4096, &bytereads)
                || bytereads != 4096)
                break;

            PIMAGE_DOS_HEADER pDosHeader = NULL;
            pDosHeader = (PIMAGE_DOS_HEADER)pbPeHead;

            if(pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
                break;

            if(pDosHeader->e_lfanew > 4096)
                break;

            NtHeadersType* pNtHeader = NULL;
            pNtHeader = (NtHeadersType*)(pbPeHead + pDosHeader->e_lfanew);

            if(pNtHeader->Signature != IMAGE_NT_SIGNATURE)
                break;

            EntryPoint = module + pNtHeader->OptionalHeader.AddressOfEntryPoint;
        } while (0);

        if (pbPeHead != NULL){
            delete[] pbPeHead;
            pbPeHead = NULL;
        }

        return EntryPoint;
    }

protected:
    T FindExe()
    {
        MemoryBasicInfoType mbi = { 0 };

        for (T pbLast = 0x10000;;
            pbLast = mbi.BaseAddress + mbi.RegionSize) {
            if (ProcessHelper_->VirtualQueryExT(pbLast, &mbi, sizeof(mbi)) <= 0) {
                if (GetLastError() == ERROR_INVALID_PARAMETER) {
                    break;
                }
            }

            if (mbi.State != MEM_COMMIT
                || (mbi.Protect & PAGE_GUARD))
                continue;

            if (IsExe(pbLast)) {
                return pbLast;
            }
        }

        return NULL;
    }

    bool IsExe(T module)
    {
        IMAGE_DOS_HEADER idh = { 0 };

        if (!ProcessHelper_->ReadProcessMemoryT(module, &idh, sizeof(idh), NULL))
            return false;

        if (idh.e_magic != IMAGE_DOS_SIGNATURE)
            return false;

        NtHeadersType inh = { 0 };
        if (!ProcessHelper_->ReadProcessMemoryT(module + idh.e_lfanew, &inh, sizeof(inh), NULL))
            return false;

        if (inh.Signature != IMAGE_NT_SIGNATURE)
            return false;

        if (inh.FileHeader.Characteristics & IMAGE_FILE_DLL)
            return false;

        return true;
    }

private:
    ProcessOpWrapper ProcessHelper_;
};