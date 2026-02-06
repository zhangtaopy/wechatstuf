#pragma once
#include "../Config.h"
#include <stdint.h>

// offsetof alternative
template<typename T, typename U>
constexpr size_t offsetOf( U T::*member )
{
    return reinterpret_cast<size_t>(&(reinterpret_cast<T*>(nullptr)->*member));
}

template<typename T, typename U>
constexpr uint64_t fieldPtr( uint64_t base, U T::*member )
{
    return base + offsetOf( member );
}

// CONTAINING_RECORD alternative
template<typename T, typename U>
constexpr uint64_t structBase( uint64_t ptr, U T::*member )
{
    return ptr - offsetOf( member );
}

// Type-unsafe cast.
template<typename _Tgt, typename _Src>
inline _Tgt brutal_cast( const _Src& src )
{
    static_assert(sizeof( _Tgt ) == sizeof( _Src ), "Operand size mismatch");
    union _u { _Src s; _Tgt t; } u;
    u.s = src;
    return u.t;
}

// Align value
inline size_t Align( size_t val, size_t alignment )
{
    return (val % alignment == 0) ? val : (val / alignment + 1) * alignment;
}
