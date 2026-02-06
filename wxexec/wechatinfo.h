#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <atlbase.h>
#include <sstream>

#pragma comment(lib, "version.lib")

constexpr auto WECHAT_REG_BASE = L"SOFTWARE\\Tencent\\Weixin";
constexpr auto WECHAT_REG_INSTALLPATH = L"InstallPath";
constexpr auto WECHAT_NAME = L"weixin.exe";

class WechatInfo
{
public:
    WechatInfo() {};

    ~WechatInfo() {};

    bool Init()
    {
        if (!GetWechatInstallPath())
            return false;

        if (!GetWechatVersion())
            return false;

        return true;
    }

    std::wstring GetInstallPath()
    {
        return m_strInstallPath;
    }

    std::wstring GetWeixinExePath()
    {
        std::wstring strWeixinExe = m_strInstallPath;
        return strWeixinExe.append(WECHAT_NAME);
    }

    std::wstring GetVersion()
    {
        return m_WeixinVer;
    }

protected:
    bool GetWechatInstallPath()
    {
        CRegKey regKey;
        LONG lReuslt = regKey.Open(HKEY_CURRENT_USER, WECHAT_REG_BASE, KEY_READ);
        if (lReuslt != 0)
            return false;

        WCHAR szInstallPath[MAX_PATH] = { 0 };
        ULONG bufferSize = MAX_PATH;
        lReuslt = regKey.QueryStringValue(WECHAT_REG_INSTALLPATH, szInstallPath, &bufferSize);
        if (lReuslt != 0)
            return false;

        m_strInstallPath = szInstallPath;
        return true;
    }

    std::wstring GetFileVersionString(const std::wstring& filePath) {
        DWORD handle = 0;
        DWORD size = GetFileVersionInfoSizeW(filePath.c_str(), &handle);

        if (size == 0) {
            return L"";
        }

        std::vector<BYTE> versionData(size);

        if (!GetFileVersionInfoW(filePath.c_str(), handle, size, versionData.data())) {
            return L"";
        }

        VS_FIXEDFILEINFO* fileInfo = nullptr;
        UINT fileInfoSize = 0;

        if (!VerQueryValueW(versionData.data(), L"\\",
            reinterpret_cast<LPVOID*>(&fileInfo), &fileInfoSize) ||
            fileInfoSize == 0) {
            return L"";
        }

        std::wstringstream ss;
        ss << HIWORD(fileInfo->dwFileVersionMS) << L"."
            << LOWORD(fileInfo->dwFileVersionMS) << L"."
            << HIWORD(fileInfo->dwFileVersionLS) << L"."
            << LOWORD(fileInfo->dwFileVersionLS);

        return ss.str();
    }

    bool GetWechatVersion()
    {
        if (m_strInstallPath.empty())
            return false;

        std::wstring strWechatExe = m_strInstallPath;
        strWechatExe.append(WECHAT_NAME);
        if (!PathFileExists(strWechatExe.c_str()))
            return false;

        m_WeixinVer = GetFileVersionString(strWechatExe);
        return true;
    }

private:
    std::wstring m_strInstallPath;
    std::wstring m_WeixinVer;
};