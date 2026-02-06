#pragma once
#include <windows.h>
#include <optional>
#include <string>

struct InjectMethodParams
{
    std::wstring strDllName;
    ULONG uProcessId;
    std::optional<ULONG> tid;         // APC专用
    std::optional<__int64> entrypoint; // 入口点专用

    InjectMethodParams() {
        uProcessId = 0;
        tid = 0;
        entrypoint = 0;
    }
};

// 基类
class InjectMethodBase {
public:
    virtual ~InjectMethodBase() = default;
    virtual bool Inject(const InjectMethodParams& params) = 0;
};