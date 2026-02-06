#include "pch.h"
#include "WechatHook.h"
#include "pe_info_search.h"
#include "utils.h"

constexpr auto WECHAT_MODULE_NAME = L"weixin.dll";
setCipherKey_Type real_setCipherKey = NULL;
std::once_flag WechatHook::s_initFlag;

WechatHook::WechatHook()
{

}

WechatHook::~WechatHook()
{

}

BOOL WechatHook::DoHook()
{
    if (PublicHook::getInstancePtr()->InstallLdrLoadDllHook())
    {
        PublicHook::getInstancePtr()->AddOberserver(this);
    }
    else
    {
        m_Sender.Notify(static_cast<int>(ErrorCode::ldrloaddll_hook_failed), L"hook ldrloaddll fail");
    }

    HMODULE hModule = GetModuleHandle(WECHAT_MODULE_NAME);
    if (hModule != NULL)
    {
        HookWechatModule(hModule);
    }

    return TRUE;
}

BOOL WechatHook::ModuleLoadDispatch(LPCWSTR lpModuleName, HMODULE hModule)
{
    if (lpModuleName == nullptr)
        return FALSE;

    if (_wcsicmp(lpModuleName, WECHAT_MODULE_NAME) == 0)
    {
        HookWechatModule(hModule);
    }

    return TRUE;
}

BOOL WechatHook::HookWechatModule(HMODULE hModule)
{
    ErrorCode err = ErrorCode::success;
    real_setCipherKey = (setCipherKey_Type)SearchForHookAddress(hModule, err);
    if (real_setCipherKey == NULL)
    {
        m_Sender.Notify(static_cast<int>(err), L"");
        return FALSE;
    }

    DetourTransactionBegin();
    DetourUpdateThread(GetCurrentThread());
    DetourAttach(&(PVOID&)real_setCipherKey, setCipherKey_Proxy);
    LONG error = DetourTransactionCommit();

    return error == 0;
}

PBYTE WechatHook::SearchForHookAddress(HMODULE hModule, ErrorCode& err)
{
    PBYTE pAddr = NULL;
    PBYTE pModuleStart = reinterpret_cast<PBYTE>(hModule);
    DWORD dwRdataOffset = 0;
    DWORD dwTextOffset = 0;
    DWORD dwSize = 0;
    MODULEINFO mi = { 0 };
    const char Signature[] = "com.Tencent.WCDB.Config.Cipher";

    do 
    {
        //1. 找到字符串位置 com.Tencent.WCDB.Config.Cipher
        BOOL bRet = GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(mi));
        if (!bRet)
            break;

        int nRet = pe_info_search::GetPeSectionArrangeBySectionName(pModuleStart, mi.SizeOfImage, ".rdata", dwRdataOffset, dwSize);
        if(!nRet || !dwRdataOffset || !dwSize)
            break;

        PBYTE pStringAddr = NULL;
        bRet = pe_info_search::BM_SearchSign(pModuleStart + dwRdataOffset, dwSize, (PBYTE)Signature, strlen(Signature), 0xCC, &pStringAddr);
        if (!bRet || !pStringAddr) 
        {
            err = ErrorCode::search_string_failed;
            break;
        }
            

        //2. 查找引用，然后定位 unk_7FFCBEA05AE0，计算 unk_7FFCBEA05AE0实际位置
        /*
            .text:00007FFCB62D9F02 48 8D 0D D7 BB 72 08                    lea     rcx, unk_7FFCBEA05AE0
            .text:00007FFCB62D9F09 48 8D 15 B8 BC 62 06                    lea     rdx, aComTencentWcdb_6 ; "com.Tencent.WCDB.Config.Cipher"
            .text:00007FFCB62D9F10 E8 AB 52 28 FF                          call    sub_7FFCB555F1C0
        */
        nRet = pe_info_search::GetPeSectionArrangeBySectionName(pModuleStart, mi.SizeOfImage, ".text", dwTextOffset, dwSize);
        if (!nRet || !dwTextOffset || !dwSize)
            break;

        PBYTE pTextAddr = pModuleStart + dwTextOffset;
        BYTE OpCodeLeaRdx[] = { 0x48, 0x8D, 0x15 };
        std::vector<PBYTE> vecReferences;
        bRet = FindRefrence(pTextAddr, dwSize / 2, OpCodeLeaRdx, _countof(OpCodeLeaRdx), pStringAddr, TRUE, vecReferences);
        if (!bRet || vecReferences.empty())
        {
            err = ErrorCode::search_string_reference_failed;
            break;
        }

        PBYTE pLeaRcxAddr = vecReferences[0] - 7;
        if (pLeaRcxAddr[0] != 0x48 || pLeaRcxAddr[1] != 0x8D || pLeaRcxAddr[2] != 0x0D)
            break;

        DWORD dwOffset = *(DWORD*)(pLeaRcxAddr + 3);
        PBYTE pTargetAddr = vecReferences[0] + static_cast<int>(dwOffset);

        //3. 再次查找unk_7FFCBEA05AE0引用，定位setCipherKey
        vecReferences.clear();
        bRet = FindRefrence(pTextAddr, dwSize / 4, OpCodeLeaRdx, _countof(OpCodeLeaRdx), pTargetAddr, TRUE, vecReferences);
        if (!bRet || vecReferences.empty())
        {
            err = ErrorCode::search_target_reference_failed;
            break;
        }

        //4. 反向查找函数头
        if (!SearchFuncHead(vecReferences[0], pAddr))
        {
            err = ErrorCode::search_funchead_failed;
        }

    } while (0);

    return pAddr;
}

BOOL WechatHook::SearchFuncHead(PBYTE pAddr, PBYTE& pFuncHeadAddr)
{
    BYTE pattern[] = { 0xCC, 0xCC, 0xCC, 0xCC };
    if (pe_info_search::SearchBack(pAddr, 0x100, pattern, 4, &pFuncHeadAddr))
    {
        pFuncHeadAddr += 4;
        return TRUE;
    }

    return FALSE;
}

BOOL WechatHook::FindRefrence(
    PBYTE pTextSection, 
    DWORD dwSize, 
    PBYTE OpCode, 
    int nSize, 
    PBYTE pAddr, 
    BOOL bFoundOneBreak, 
    std::vector<PBYTE>& vecReferences)
{
#define INSTRUCTION_LEN 7 //lea r8, xxx | lea rdx, xxx
#define OFFSET_START 3 // 48 8D 15

    PBYTE pFoundAddr = NULL;
    DWORD dwStartOffset = 0;
    do
    {
        pe_info_search::BM_SearchSign(pTextSection + dwStartOffset, dwSize, OpCode, nSize, 0xCC, &pFoundAddr);
        if (pFoundAddr)
        {
            //超出范围 lea rdx,xxxxx  7字节指令
            if (pFoundAddr + INSTRUCTION_LEN > pTextSection + dwSize)
                break;

            //获取相对偏移
            DWORD dwRva = *(DWORD*)(pFoundAddr + OFFSET_START);

            //下一条指令位置
            ULONG_PTR nextIns = reinterpret_cast<ULONG_PTR>(pFoundAddr) + INSTRUCTION_LEN;

            if (nextIns + dwRva == reinterpret_cast<ULONG_PTR>(pAddr))
            {
                vecReferences.push_back(pFoundAddr);
                if (bFoundOneBreak)
                    break;
            }
            dwStartOffset = pFoundAddr - pTextSection + INSTRUCTION_LEN;
        }
    } while (pFoundAddr);

    return !vecReferences.empty();
}

void WechatHook::SetCipherKeyHandler(KeyData* pKeyData)
{
    std::call_once(s_initFlag, [this, pKeyData]() 
        {
            if (pKeyData->dwSize != 0x20
                || IsBadReadPtr(pKeyData->pDataBuf, 0x20))
            {
                m_Sender.Notify(static_cast<int>(ErrorCode::key_invalid), L"");
                return;
            }

            std::wstring strKey = Utils::HexToString(pKeyData->pDataBuf, 0x20);
            m_Sender.Notify(static_cast<int>(ErrorCode::success), strKey);
        });
}

void WechatHook::setCipherKey_Proxy(PVOID pThis, KeyData* keyData, PVOID pUnkown1, PVOID pUnkown2)
{
    WechatHook::getInstancePtr()->SetCipherKeyHandler(keyData);
    return real_setCipherKey(pThis, keyData, pUnkown1, pUnkown2);
}
