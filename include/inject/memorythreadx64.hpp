#pragma once
#include "inject_method_base.h"
#include "helper/memoryinjecthelper.h"

constexpr auto SHELLCODE_SIZE = 4096;

class MemoryThreadx64InjectMethod : public InjectMethodBase
{
public:
    bool Inject(const InjectMethodParams& params) override {
        bool bRet = false;
        HANDLE hFile = INVALID_HANDLE_VALUE;
        PVOID buffer = nullptr;
        PVOID pShellcodeBuffer = nullptr;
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
            if (!ProcessHelper)
                break;

            hFile = CreateFile(params.strDllName.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (INVALID_HANDLE_VALUE == hFile) {
                break;
            }

            DWORD FileSize = GetFileSize(hFile, NULL);
            if (INVALID_FILE_SIZE == FileSize)
                break;

            buffer = VirtualAlloc(NULL, FileSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!buffer)
                break;

            DWORD read = 0;
            if (!ReadFile(hFile, buffer, FileSize, &read, NULL)) {
                break;
            }

            PIMAGE_DOS_HEADER pIDH = (PIMAGE_DOS_HEADER)buffer;

            if (pIDH->e_magic != IMAGE_DOS_SIGNATURE) {
                break;
            }


            PIMAGE_NT_HEADERS64 pINH = (PIMAGE_NT_HEADERS64)((LPBYTE)buffer + pIDH->e_lfanew);
            if (!(pINH->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
                break;
            }

            if (ProcessHelper.GetTargetArch() != PROCESS_ARCH_X64
                || pINH->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
                break;
            }

            ADDR_T image = 0;
            if (!ProcessHelper->VirtualAllocExT(image, pINH->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
                || image == 0) {
                break;
            }

            if (!ProcessHelper->WriteProcessMemoryT(image, buffer, pINH->OptionalHeader.SizeOfHeaders, NULL)) {
                break;
            }

            PIMAGE_SECTION_HEADER pISH = (PIMAGE_SECTION_HEADER)(pINH + 1);

            for (size_t i = 0; i < pINH->FileHeader.NumberOfSections; i++)
            {
                ProcessHelper->WriteProcessMemoryT(image + pISH[i].VirtualAddress,
                    (PVOID)((LPBYTE)buffer + pISH[i].PointerToRawData),
                    pISH[i].SizeOfRawData,
                    NULL);
            }

            ADDR_T mem = NULL;
            if (!ProcessHelper->VirtualAllocExT(mem, SHELLCODE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
                || mem == NULL) {
                break;
            }

            ADDR_T hNtdll = ProcessHelper->GetModuleHandleT(L"ntdll.dll");
            if (hNtdll == NULL)
                break;

            MANUAL_INJECT_NTDLLX64 ManualInject = { 0 };
            ManualInject.ImageBase = image;
            ManualInject.NtHeaders = image + pIDH->e_lfanew;
            ManualInject.BaseRelocation = image + pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
            ManualInject.ImportDirectory = image + pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            ManualInject.pfnGetProcedureAddress = ProcessHelper->GetProcAddressT(hNtdll, "LdrGetProcedureAddress");
            ManualInject.pfnLdrLoadDll = ProcessHelper->GetProcAddressT(hNtdll, "LdrLoadDll");
            ManualInject.pfnRtlInitAnsiString = ProcessHelper->GetProcAddressT(hNtdll, "RtlInitAnsiString");
            ManualInject.pfnRtlAnsiStringToUnicodeString = ProcessHelper->GetProcAddressT(hNtdll, "RtlAnsiStringToUnicodeString");
            ManualInject.pfnRtlFreeAnsiString = ProcessHelper->GetProcAddressT(hNtdll, "RtlFreeAnsiString");
            ManualInject.pfnRtlFreeUnicodeString = ProcessHelper->GetProcAddressT(hNtdll, "RtlFreeUnicodeString");

            if (ManualInject.pfnGetProcedureAddress == NULL
                || ManualInject.pfnLdrLoadDll == NULL
                || ManualInject.pfnRtlInitAnsiString == NULL
                || ManualInject.pfnRtlAnsiStringToUnicodeString == NULL
                || ManualInject.pfnRtlFreeAnsiString == NULL
                || ManualInject.pfnRtlFreeUnicodeString == NULL) {
                break;
            }

            if (!ProcessHelper->WriteProcessMemoryT(mem, &ManualInject, sizeof(ManualInject), NULL)) {
                break;
            }
                

            pShellcodeBuffer = VirtualAlloc(NULL, SHELLCODE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!pShellcodeBuffer)
                break;

            memset(pShellcodeBuffer, 0, SHELLCODE_SIZE);
            memcpy_s(pShellcodeBuffer, SHELLCODE_SIZE, byShellcode, _countof(byShellcode));
            if (!ProcessHelper->WriteProcessMemoryT(mem + sizeof(ManualInject), pShellcodeBuffer, _countof(byShellcode), NULL)) {
                break;
            }

            bRet = ProcessHelper->CreateRemoteThreadT(hRemoteThread, mem + sizeof(ManualInject), mem, 0);
        } while (0);

        if (hProcess != nullptr)
        {
            CloseHandle(hProcess);
        }

        if (hRemoteThread != nullptr)
        {
            CloseHandle(hRemoteThread);
        }

        if (hFile != INVALID_HANDLE_VALUE)
        {
            CloseHandle(hFile);
        }

        if (buffer)
        {
            VirtualFree(buffer, 0, MEM_RELEASE);
        }

        if (pShellcodeBuffer)
        {
            VirtualFree(pShellcodeBuffer, 0, MEM_RELEASE);
        }

        return bRet;
    }
};