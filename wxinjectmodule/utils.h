#pragma once
#include <windows.h>
#include "winternl.h"
#include <string>

using RELOCTABLECALLBACK = BOOL(*)(
    LPBYTE pImageBase,
    ULONG ulImageSize,
    ULONG ulItemRVA,
    ULONG ulItemType,
    LPVOID lpParam,
    ULONG* pRetData);

namespace Utils
{
    BOOL GetLdrLoadModuleName(PUNICODE_STRING pModuleFileName, PULONG pFlags, std::wstring& strFile);
    std::wstring HexToString(PBYTE pData, ULONG ulSize);
}
