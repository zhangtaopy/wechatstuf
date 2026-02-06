#pragma once
#include "PublicHook.h"
#include <mutex>
#include "reply/Reply.h"
#include "errorcode.h"

struct KeyData
{
    PVOID pThis;
    PBYTE pDataBuf;
    DWORD dwSize;
};
using setCipherKey_Type = void(__fastcall*)(PVOID pThis, KeyData* keyData, PVOID pUnkown1, PVOID pUnkown2);


class WechatHook 
    : public Singleton<WechatHook>
    , public LdrLoadDll_Observer
{
public:
    WechatHook();
    ~WechatHook();

public:
    BOOL DoHook();

    virtual BOOL ModuleLoadDispatch(LPCWSTR lpModuleName, HMODULE hModule) override;

protected:
    BOOL HookWechatModule(HMODULE hModule);
    PBYTE SearchForHookAddress(HMODULE hModule, ErrorCode& err);
    BOOL SearchFuncHead(PBYTE pAddr, PBYTE& pFuncHeadAddr);
    BOOL FindRefrence(
        PBYTE pTextSection, 
        DWORD dwSize, 
        PBYTE OpCode, 
        int nSize, 
        PBYTE pAddr, 
        BOOL bFoundOneBreak,
        std::vector<PBYTE>& vecReferences);

    void SetCipherKeyHandler(KeyData* pKeyData);

private:
    static void setCipherKey_Proxy(PVOID pThis, KeyData* keyData, PVOID pUnkown1, PVOID pUnkown2);

private:
    static std::once_flag s_initFlag;
    Reply m_Sender;
};

