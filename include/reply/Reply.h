#pragma once

#include <Windows.h>
#include <string>
#include <thread>
#include <atomic>
#include <mutex>
#include <iostream>
#include <chrono>
#include <functional>

using Callback = std::function<void(int, const std::wstring&)>;
static constexpr const wchar_t* REGISTRY_PATH = L"CLSID\\{392FE335-EF1C-4108-929E-704A350214C6}";
static constexpr const wchar_t* REGISTRY_VALUE_RESULT = L"Result";
static constexpr const wchar_t* REGISTRY_VALUE_MSG = L"Message";
static constexpr const wchar_t* EVENT_NAME = L"Global\\{392FE335-EF1C-4108-929E-704A350214C6}";

class Reply {
public:
    Reply() {
        HKEY hKey;
        DWORD dwDisposition;
        LONG lResult = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            REGISTRY_PATH,
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS,
            nullptr,
            &hKey,
            &dwDisposition
        );

        if (lResult == ERROR_SUCCESS) {
            RegCloseKey(hKey);
        }
    }

    ~Reply() {
        Stop();
        CloseEvent();
        CleanupRegistry();
    }

    void SetCallback(Callback callback) {
        m_callback = std::move(callback);
    }

    void Notify(int nResult, const std::wstring& strMsg) {
        if (!CreateOrOpenEvent()) {
            return;
        }

        if (!SetRegistryValues(nResult, strMsg)) {
            return;
        }
        if (!SetEvent(m_hEvent)) {
            DWORD dwError = GetLastError();
            return;
        }
    }

    bool Listen() {
        if (m_bListening) {
            std::wcerr << L"Already listening" << std::endl;
            return false;
        }

        if (!CreateOrOpenEvent()) {
            std::wcerr << L"Failed to create/open event in Listen" << std::endl;
            return false;
        }

        m_bStopRequested = false;
        m_bListening = true;

        m_listenThread = std::thread(&Reply::ListenThreadFunc, this);

        std::wcout << L"[Listen] Started listening..." << std::endl;
        return true;
    }

    void Stop() {
        if (!m_bListening) {
            return;
        }

        m_bStopRequested = true;

        if (m_hEvent) {
            SetEvent(m_hEvent);
        }

        if (m_listenThread.joinable()) {
            m_listenThread.join();
        }

        m_bListening = false;
        std::wcout << L"[Listen] Stopped" << std::endl;
    }

    bool IsListening() const {
        return m_bListening;
    }

    int GetLastResult() const {
        std::lock_guard<std::mutex> lock(m_dataMutex);
        return m_nLastResult;
    }

    std::wstring GetLastMessage() const {
        std::lock_guard<std::mutex> lock(m_dataMutex);
        return m_strLastMsg;
    }

private:
    bool CreateOrOpenEvent() {
        if (m_hEvent) {
            return true;
        }

        m_hEvent = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, EVENT_NAME);

        if (!m_hEvent) {
            SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE };
            m_hEvent = CreateEventW(&sa, TRUE, FALSE, EVENT_NAME);

            if (!m_hEvent) {
                return false;
            }
        }

        return true;
    }

    void CloseEvent() {
        if (m_hEvent) {
            CloseHandle(m_hEvent);
            m_hEvent = nullptr;
        }
    }

    bool SetRegistryValues(int nResult, const std::wstring& strMsg) {
        HKEY hKey;
        LONG lResult = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            REGISTRY_PATH,
            0,
            KEY_WRITE,
            &hKey
        );

        if (lResult != ERROR_SUCCESS) {
            return false;
        }

        bool bSuccess = true;

        lResult = RegSetValueExW(
            hKey,
            REGISTRY_VALUE_RESULT,
            0,
            REG_DWORD,
            reinterpret_cast<const BYTE*>(&nResult),
            sizeof(nResult)
        );

        if (lResult != ERROR_SUCCESS) {
            bSuccess = false;
        }

        if (bSuccess) {
            lResult = RegSetValueExW(
                hKey,
                REGISTRY_VALUE_MSG,
                0,
                REG_SZ,
                reinterpret_cast<const BYTE*>(strMsg.c_str()),
                static_cast<DWORD>((strMsg.length() + 1) * sizeof(wchar_t))
            );

            if (lResult != ERROR_SUCCESS) {
                bSuccess = false;
            }
        }

        RegCloseKey(hKey);
        return bSuccess;
    }

    bool GetRegistryValues(int& nResult, std::wstring& strMsg) {
        HKEY hKey;
        LONG lResult = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            REGISTRY_PATH,
            0,
            KEY_READ,
            &hKey
        );

        if (lResult != ERROR_SUCCESS) {
            return false;
        }

        bool bSuccess = true;

        DWORD dwValue = 0;
        DWORD dwSize = sizeof(dwValue);
        DWORD dwType = 0;

        lResult = RegQueryValueExW(
            hKey,
            REGISTRY_VALUE_RESULT,
            nullptr,
            &dwType,
            reinterpret_cast<BYTE*>(&dwValue),
            &dwSize
        );

        if (lResult == ERROR_SUCCESS && dwType == REG_DWORD) {
            nResult = static_cast<int>(dwValue);
        }
        else {
            bSuccess = false;
        }

        if (bSuccess) {
            wchar_t szBuffer[4096] = { 0 };
            dwSize = sizeof(szBuffer);

            lResult = RegQueryValueExW(
                hKey,
                REGISTRY_VALUE_MSG,
                nullptr,
                &dwType,
                reinterpret_cast<BYTE*>(szBuffer),
                &dwSize
            );

            if (lResult == ERROR_SUCCESS && (dwType == REG_SZ || dwType == REG_EXPAND_SZ)) {
                strMsg = szBuffer;
            }
            else {
                bSuccess = false;
            }
        }

        RegCloseKey(hKey);
        return bSuccess;
    }

    bool CleanupRegistry() {
        HKEY hKey;
        LONG lResult = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            REGISTRY_PATH,
            0,
            KEY_WRITE,
            &hKey
        );

        if (lResult != ERROR_SUCCESS) {
            return true;
        }

        RegDeleteValueW(hKey, REGISTRY_VALUE_RESULT);
        RegDeleteValueW(hKey, REGISTRY_VALUE_MSG);

        RegCloseKey(hKey);
        return true;
    }

    void ListenThreadFunc() {
        std::wcout << L"[Thread] Started. TID: " << GetCurrentThreadId() << std::endl;

        while (!m_bStopRequested) {
            DWORD dwWaitResult = WaitForSingleObject(m_hEvent, 100);

            if (dwWaitResult == WAIT_OBJECT_0) {
                int nResult = 0;
                std::wstring strMsg;

                if (GetRegistryValues(nResult, strMsg)) {
                    {
                        std::lock_guard<std::mutex> lock(m_dataMutex);
                        m_nLastResult = nResult;
                        m_strLastMsg = strMsg;
                    }

                    std::wcout << L"[Thread] Received - Result: " << nResult
                        << L", Message: " << strMsg << std::endl;

                    CleanupRegistry();

                    ResetEvent(m_hEvent);

                    if (m_callback) {
                        m_callback(nResult, strMsg);
                    }
                }
            }
            else if (dwWaitResult == WAIT_FAILED) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

    // ½ûÖ¹¿½±´
    Reply(const Reply&) = delete;
    Reply& operator=(const Reply&) = delete;

private:
    HANDLE m_hEvent = nullptr;

    std::thread m_listenThread;

    std::atomic<bool> m_bListening{ false };
    std::atomic<bool> m_bStopRequested{ false };

    int m_nLastResult = 0;
    std::wstring m_strLastMsg;

    mutable std::mutex m_dataMutex;

    Callback m_callback;
};