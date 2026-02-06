#pragma once
#include <windows.h>
#include <winnt.h>
#include <Psapi.h>
#include "search_algorithm/search_algorithm.h"

#define PAGE_SIZE 0x1000				// i386, if IA64 then 0x2000
#define MM_SIZE_OF_LARGEST_IMAGE		((ULONG)0x77000000)
#define MM_MAXIMUM_IMAGE_HEADER (2 * PAGE_SIZE)
#define MM_MAXIMUM_IMAGE_SECTIONS                       \
    ((MM_MAXIMUM_IMAGE_HEADER - (PAGE_SIZE + sizeof(IMAGE_NT_HEADERS32))) /  \
    sizeof(IMAGE_SECTION_HEADER))
#define VALIDATE_NTHEADER(Hdr) {                                    \
    /* File alignment must be multiple of 512 and power of 2. */    \
    if (((((Hdr)->OptionalHeader).FileAlignment & 511) != 0) &&     \
    (((Hdr)->OptionalHeader).FileAlignment !=                   \
    ((Hdr)->OptionalHeader).SectionAlignment)) {               \
    goto Exit0;                                                 \
}                                                               \
    \
    if ((((Hdr)->OptionalHeader).FileAlignment == 0) ||	\
    (((Hdr)->OptionalHeader).SectionAlignment == 0)) {               \
    goto Exit0;                                                 \
    }                                                               \
    \
    if (((((Hdr)->OptionalHeader).FileAlignment - 1) &              \
    ((Hdr)->OptionalHeader).FileAlignment) != 0) {            \
    goto Exit0;                                                 \
}                                                               \
    \
    /*if (((Hdr)->OptionalHeader).SectionAlignment < ((Hdr)->OptionalHeader).FileAlignment) { \
goto Exit0;                                                 \
} */                                                              \
    \
    if (((Hdr)->OptionalHeader).SizeOfImage > MM_SIZE_OF_LARGEST_IMAGE) { \
    goto Exit0;                                                 \
    }                                                               \
    \
    if ((Hdr)->FileHeader.NumberOfSections > MM_MAXIMUM_IMAGE_SECTIONS) { \
    goto Exit0;                                                 \
    }                                                               \
    if (((Hdr)->FileHeader.Machine == 0) &&                         \
    ((Hdr)->FileHeader.SizeOfOptionalHeader == 0)) {                \
    /* This is a bogus DOS app which has a 32-bit portion */    \
    /* masquerading as a PE image. */                           \
    goto Exit0;                                                 \
}                                                               \
    if (((Hdr)->OptionalHeader).SizeOfHeaders >= ((Hdr)->OptionalHeader).SizeOfImage) { \
    goto Exit0;                                                 \
    }                                                               \
    \
}

namespace pe_info_search
{
    static int GetPeSectionArrangeBySectionName(PBYTE lpMem,UINT nSize, LPCSTR lpSectionName, DWORD& dwSectionOffset, DWORD& dwSectionSize)
    {
        int nResult = 0;
        int i = 0;
        IMAGE_DOS_HEADER	  stDosHeader;
        IMAGE_NT_HEADERS32	  stNtHeader;
        PIMAGE_SECTION_HEADER pSectionHeader = NULL;
        int   nSecNum = 0;
        PBYTE lpVirtualAddr  = 0;
        DWORD dwSizeOfImage  = 0;
        DWORD dwSizeOfHeader = 0;

        if(lpMem==NULL)
            goto Exit0;

        //获取PE头
        if(sizeof(IMAGE_DOS_HEADER) + 0x100 > nSize)
            goto Exit0;

        stDosHeader = *(PIMAGE_DOS_HEADER)lpMem;

        if (IMAGE_DOS_SIGNATURE != stDosHeader.e_magic)
            goto Exit0;
        if (stDosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS32) + 0x100 > nSize)
            goto Exit0;

        stNtHeader = *(PIMAGE_NT_HEADERS32)(lpMem + stDosHeader.e_lfanew);
        VALIDATE_NTHEADER(&stNtHeader);

        nSecNum            = stNtHeader.FileHeader.NumberOfSections;
        dwSizeOfImage      = stNtHeader.OptionalHeader.SizeOfImage;
        dwSizeOfHeader     = stNtHeader.OptionalHeader.SizeOfHeaders;

        // Section Header
        pSectionHeader = (PIMAGE_SECTION_HEADER)
            (lpMem
            + stDosHeader.e_lfanew 
            + sizeof(DWORD)
            + sizeof(IMAGE_FILE_HEADER)
            + stNtHeader.FileHeader.SizeOfOptionalHeader
            );

        if ((ULONG_PTR)pSectionHeader + nSecNum * sizeof(IMAGE_SECTION_HEADER) + 0x100 > (ULONG_PTR)lpMem + nSize)
        {
            goto Exit0;
        }

        //判断头部是否越界
        if(dwSizeOfHeader>dwSizeOfImage||dwSizeOfHeader>nSize)
        {
            goto Exit0;
        }

        //遍历PE各区段，找到相同得节名对应得区段
        for (i = 0; i < nSecNum; ++i)
        {
            if(pSectionHeader[i].VirtualAddress + pSectionHeader[i].SizeOfRawData > dwSizeOfImage)
            {
                goto Exit0;
            }
            if(pSectionHeader[i].PointerToRawData + pSectionHeader[i].SizeOfRawData > nSize)
            {
                goto Exit0;
            }

            if (!IsBadReadPtr(pSectionHeader[i].Name, sizeof(LPCSTR)) && _stricmp((LPCSTR)pSectionHeader[i].Name, lpSectionName) == 0)
            {
                dwSectionOffset = pSectionHeader[i].VirtualAddress;
                dwSectionSize = pSectionHeader[i].SizeOfRawData;
                nResult = 1;
                break;
            }
        }

Exit0:
        return nResult;
    }


    inline static BOOL BM_SearchSign(PBYTE pBuf,int nBufLen,PBYTE pbySignBuf,int nSignLen,BYTE Mask,PBYTE* pOutAddress)
    {
        int nRet = BM_SearchPackSign(pBuf, nBufLen, pbySignBuf, nSignLen, Mask);
        if(nRet == -1)
        {
            return FALSE;
        }
        *pOutAddress = pBuf + nRet;
        return TRUE;
    }

    static BOOL GetModuleInformationByPE(HMODULE hModule, LPMODULEINFO lpModInfo)
    {
        PIMAGE_DOS_HEADER pDosHeader = NULL;
        PIMAGE_NT_HEADERS pNtHeader = NULL;
        PBYTE pStart = (PBYTE)hModule;
        WORD wNumOfSec = 0;
        PIMAGE_SECTION_HEADER pSecLast = NULL;

        if (!pStart || ::IsBadWritePtr(lpModInfo, sizeof(MODULEINFO))) {
            return FALSE;
        }

        pDosHeader = (PIMAGE_DOS_HEADER)pStart;
        if (pDosHeader->e_magic != 0x5A4D) {
            return FALSE;
        }

        pNtHeader = (PIMAGE_NT_HEADERS)(pStart + pDosHeader->e_lfanew);
        if (pNtHeader->Signature != 0x4550) {
            return FALSE;
        }

        wNumOfSec = pNtHeader->FileHeader.NumberOfSections;
        if (wNumOfSec <= 0) {
            return 0;
        }

        pSecLast = &(IMAGE_FIRST_SECTION(pNtHeader)[wNumOfSec - 1]);

        lpModInfo->lpBaseOfDll = (LPVOID)pDosHeader;
        lpModInfo->SizeOfImage = pSecLast->SizeOfRawData + pSecLast->PointerToRawData;
        lpModInfo->EntryPoint = (LPVOID)(pStart + pNtHeader->OptionalHeader.AddressOfEntryPoint);
        return TRUE;
    }

    static BOOL SearchBack(PBYTE Address, DWORD Rang, PBYTE Pattern, DWORD PatternLength, PBYTE* pOutAddress)
    {
        DWORD i;
        for (i = 0; i < Rang; i++)
        {
            if (0 == memcmp(Address - i, Pattern, PatternLength))
            {
                *pOutAddress = Address - i;
                return TRUE;
            }
        }
        return FALSE;
    }
}