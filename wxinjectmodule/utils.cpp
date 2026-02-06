#include "pch.h"
#include "utils.h"
#include <string>
#include "include/search_algorithm/search_algorithm.h"

BOOL Utils::GetLdrLoadModuleName(PUNICODE_STRING pModuleFileName, PULONG pFlags, std::wstring& strFile)
{
    if (NULL == pModuleFileName)
    {
        return FALSE;
    }
    // 只处理flag为0的情况，其它形式的loadlibraryex都不管
    if ((pFlags != NULL && *pFlags != 0) || NULL == pModuleFileName->Buffer)
    {
        return FALSE;
    }
    strFile = pModuleFileName->Buffer;
    return TRUE;
}

std::wstring Utils::HexToString(PBYTE pData, ULONG ulSize)
{
    std::wstring strHex;
    WCHAR szTemp[4] = { 0 };
    for (ULONG i = 0; i < ulSize; i++)
    {
        wsprintf(szTemp, L"%02X", pData[i]);
        strHex.append(szTemp);
    }

    return std::move(strHex);
}
