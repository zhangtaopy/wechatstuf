#pragma once
enum class ErrorCode
{
    success = 0,
    ldrloaddll_hook_failed = 1,
    search_string_failed = 2,
    search_string_reference_failed = 3,
    search_target_reference_failed = 4,
    search_funchead_failed = 5,
    key_invalid = 6,
};