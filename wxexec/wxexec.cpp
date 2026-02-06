#include "wechatinfo.h"
#include "include\inject\inject_method_factory.h"
#include "include\reply\Reply.h"

constexpr auto INJECT_MODULE_NAME = L"wxim64.dll";

int main()
{
    WechatInfo info;
    if (!info.Init())
        return 0;

    std::wstring strWeixinPath = info.GetWeixinExePath();
    std::wstring strVersion = info.GetVersion();
    std::wcout << L"wechat version:" << strVersion.c_str() << std::endl;

    WCHAR szPath[MAX_PATH] = { 0 };
    wcscpy_s(szPath, MAX_PATH, strWeixinPath.c_str());

    WCHAR szInjectModule[MAX_PATH];
    GetModuleFileName(NULL, szInjectModule, MAX_PATH);
    PathRemoveFileSpec(szInjectModule);
    PathAppend(szInjectModule, INJECT_MODULE_NAME);

    if (!PathFileExists(szInjectModule))
        return 0;

    STARTUPINFO si = { 0 };
    si.cb = sizeof(STARTUPINFO);
    si.wShowWindow = SW_SHOW;
    PROCESS_INFORMATION pi = { 0 };
    BOOL bRet = CreateProcess(
        NULL,
        szPath,
        NULL,
        NULL,
        FALSE,
        CREATE_SUSPENDED,
        NULL,
        NULL,
        &si,
        &pi);

    if (bRet)
    {
        InjectMethodFactory factory;
        //for test
        //auto Injector = factory.CreateMethod(InjectType::entrypoint);
        auto Injector = factory.CreateMethod(InjectType::memorythreadx64);
        InjectMethodParams param;
        param.uProcessId = pi.dwProcessId;
        param.strDllName = szInjectModule;
        Injector->Inject(param);
        Reply receiver;
        receiver.Listen();
        ResumeThread(pi.hThread);

        std::cout << "按回车键继续..." << std::endl;
        std::cin.get();

        receiver.Stop();
        TerminateProcess(pi.hProcess, 0);
        if (pi.hProcess)
            CloseHandle(pi.hProcess);

        if (pi.hThread)
            CloseHandle(pi.hThread);
        
    }

}