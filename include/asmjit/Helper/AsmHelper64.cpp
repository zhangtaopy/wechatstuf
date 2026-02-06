#include "AsmHelper64.h"

#include <assert.h>

AsmHelper64::AsmHelper64()
    : IAsmHelper(asmjit::kArchX64)
    , _stackEnabled(true)
{
}

AsmHelper64::~AsmHelper64(void)
{
}

/// <summary>
/// Generate function prologue code
/// </summary>
/// <param name="switchMode">true if execution must be swithed to x64 mode</param>
void AsmHelper64::GenPrologue(bool switchMode /*= false*/)
{
    // If switch is required, function was called from x86 mode,
    // so arguments can't be saved in x64 way, because there is no shadow space on the stack
    if (switchMode)
    {
        SwitchTo64();

        // Align stack
        _assembler.and_(_assembler.zsp, 0xFFFFFFFFFFFFFFF0);
    }
    else
    {
        _assembler.mov(asmjit::host::qword_ptr(asmjit::host::rsp, 1 * sizeof(uint64_t)), asmjit::host::rcx);
        _assembler.mov(asmjit::host::qword_ptr(asmjit::host::rsp, 2 * sizeof(uint64_t)), asmjit::host::rdx);
        _assembler.mov(asmjit::host::qword_ptr(asmjit::host::rsp, 3 * sizeof(uint64_t)), asmjit::host::r8);
        _assembler.mov(asmjit::host::qword_ptr(asmjit::host::rsp, 4 * sizeof(uint64_t)), asmjit::host::r9);
    }
}

/// <summary>
/// Generate function epilogue code
/// </summary>
/// <param name="switchMode">true if execution must be swithed to x86 mode</param>
/// <param name="retSize">Stack change value</param>
void AsmHelper64::GenEpilogue(bool switchMode /*= false*/, int /*retSize = 0*/)
{
    if (switchMode)
    {
        SwitchTo86();
    }
    else
    {
        _assembler.mov(asmjit::host::rcx, asmjit::host::qword_ptr(asmjit::host::rsp, 1 * sizeof(uint64_t)));
        _assembler.mov(asmjit::host::rdx, asmjit::host::qword_ptr(asmjit::host::rsp, 2 * sizeof(uint64_t)));
        _assembler.mov(asmjit::host::r8, asmjit::host::qword_ptr(asmjit::host::rsp, 3 * sizeof(uint64_t)));
        _assembler.mov(asmjit::host::r9, asmjit::host::qword_ptr(asmjit::host::rsp, 4 * sizeof(uint64_t)));
    }

    _assembler.ret();
}

/// <summary>
/// Generate function call
/// </summary>
/// <param name="pFN">Function pointer</param>
/// <param name="args">Function arguments</param>
/// <param name="cc">Ignored</param>
void AsmHelper64::GenCall(const AsmFunctionPtr& pFN, const std::vector<AsmVariant>& args, eCalligConvention /*cc = CC_stdcall*/)
{
    //
    // reserve stack size (0x28 - minimal size for 4 registers and return address)
    // after call, stack must be aligned on 16 bytes boundary
    //
    size_t rsp_dif = (args.size() > 4) ? args.size() * sizeof(uint64_t) : 0x28;

    // align on (16 bytes - sizeof(return address))
    rsp_dif = Align(rsp_dif, 0x10);

    if (_stackEnabled)
        _assembler.sub(asmjit::host::rsp, rsp_dif + 8);

    // Set args
    for (int32_t i = 0; i < static_cast<int32_t>(args.size()); i++)
        PushArg(args[i], i);

    if (pFN.type == AsmVariant::imm)
    {
        _assembler.mov(asmjit::host::rax, pFN.imm_val64);
        _assembler.call(asmjit::host::rax);
    }
    else if (pFN.type == AsmVariant::reg)
    {
        _assembler.call(pFN.reg_val);
    }
    else
        assert("Invalid function pointer type" && false);

    if (_stackEnabled)
        _assembler.add(asmjit::host::rsp, rsp_dif + 8);
}

/// <summary>
/// Set stack reservation policy on call generation
/// </summary>
/// <param name="state">
/// If true - stack space will be reserved during each call generation
/// If false - no automatic stack reservation, user must allocate stack by hand
/// </param>
void AsmHelper64::EnableX64CallStack(bool state)
{
    _stackEnabled = state;
}

/// <summary>
/// Save all register for hookstub
/// </summary>
/// </param>
void AsmHelper64::GenRegSaver()
{
    _assembler.pushf(); //align to 0x10
    _assembler.pushf();
    _assembler.push(asmjit::host::rax);
    _assembler.push(asmjit::host::rbx);
    _assembler.push(asmjit::host::rcx);
    _assembler.push(asmjit::host::rdx);
    _assembler.push(asmjit::host::rsp);
    _assembler.push(asmjit::host::rbp);
    _assembler.push(asmjit::host::rsi);
    _assembler.push(asmjit::host::rdi);
    _assembler.push(asmjit::host::r8);
    _assembler.push(asmjit::host::r9);
    _assembler.push(asmjit::host::r10);
    _assembler.push(asmjit::host::r11);
    _assembler.push(asmjit::host::r12);
    _assembler.push(asmjit::host::r13);
    _assembler.push(asmjit::host::r14);
    _assembler.push(asmjit::host::r15);
}

/// <summary>
/// Recover all register after hookstub
/// </summary>
/// </param>
void AsmHelper64::GenRegRecover()
{
    _assembler.pop(asmjit::host::r15);
    _assembler.pop(asmjit::host::r14);
    _assembler.pop(asmjit::host::r13);
    _assembler.pop(asmjit::host::r12);
    _assembler.pop(asmjit::host::r11);
    _assembler.pop(asmjit::host::r10);
    _assembler.pop(asmjit::host::r9);
    _assembler.pop(asmjit::host::r8);
    _assembler.pop(asmjit::host::rdi);
    _assembler.pop(asmjit::host::rsi);
    _assembler.pop(asmjit::host::rbp);
    _assembler.pop(asmjit::host::rsp);
    _assembler.pop(asmjit::host::rdx);
    _assembler.pop(asmjit::host::rcx);
    _assembler.pop(asmjit::host::rbx);
    _assembler.pop(asmjit::host::rax);
    _assembler.popf();
    _assembler.popf();
}

void AsmHelper64::GenRetAddr(uint64_t retAddr)
{
    uint32_t ret1 = static_cast<uint32_t>(retAddr);
    _assembler.push(ret1);
    uint32_t ret2 = static_cast<uint32_t>(retAddr >> 32);
    _assembler.mov(asmjit::host::dword_ptr(asmjit::host::rsp, 4), ret2);
    _assembler.ret();
}

/// <summary>
/// Push function argument
/// </summary>
/// <param name="arg">Argument.</param>
/// <param name="regidx">Push type(register or stack)</param>
void AsmHelper64::PushArg(const AsmVariant& arg, int32_t index)
{
    switch (arg.type)
    {

    case AsmVariant::imm:
    case AsmVariant::structRet:
        PushArgp(arg.imm_val64, index);
        break;

    case AsmVariant::dataPtr:
    case AsmVariant::dataStruct:
        // Use new_imm_val when available. It's populated by remote call engine.
        PushArgp(arg.new_imm_val != 0 ? arg.new_imm_val : arg.imm_val64, index);
        break;

    case AsmVariant::imm_double:
        PushArgp(arg.getImm_double(), index, true);
        break;

    case AsmVariant::imm_float:
        PushArgp(arg.getImm_float(), index, true);
        break;

    case AsmVariant::mem_ptr:
        _assembler.lea(asmjit::host::rax, arg.mem_val);
        PushArgp(asmjit::host::rax, index);
        break;

    case AsmVariant::mem:
        PushArgp(arg.mem_val, index);
        break;

    case AsmVariant::reg:
        PushArgp(arg.reg_val, index);
        break;

    default:
        assert("Invalid argument type" && false);
        break;
    }
}

/// <summary>
/// Push function argument
/// </summary>
/// <param name="arg">Argument</param>
/// <param name="index">Argument index</param>
/// <param name="fpu">true if argument is a floating point value</param>
template<typename _Type>
void AsmHelper64::PushArgp(const _Type& arg, int32_t index, bool fpu /*= false*/)
{
    static const asmjit::GpReg regs[] = { asmjit::host::rcx, asmjit::host::rdx, asmjit::host::r8, asmjit::host::r9 };
    static const asmjit::XmmReg xregs[] = { asmjit::host::xmm0, asmjit::host::xmm1, asmjit::host::xmm2, asmjit::host::xmm3 };

    // Pass via register
    if (index < 4)
    {
        // Use XMM register
        if (fpu)
        {
            _assembler.mov(asmjit::host::rax, arg);
            _assembler.movq(xregs[index], asmjit::host::rax);
        }
        else
            _assembler.mov(regs[index], arg);
    }
    // Pass on stack
    else
    {
        _assembler.mov(asmjit::host::rax, arg);
        _assembler.mov(asmjit::host::qword_ptr(asmjit::host::rsp, index * sizeof(uint64_t)), asmjit::host::rax);
    }
}
