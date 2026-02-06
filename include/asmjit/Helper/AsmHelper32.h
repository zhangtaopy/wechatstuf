#pragma once
#include "../Config.h"
#include "IAsmHelper.h"

/// <summary>
/// 32 bit assembler helper
/// </summary>
class AsmHelper32 : public IAsmHelper
{
public:
    AsmHelper32();
    ~AsmHelper32(void);

    /// <summary>
    /// Generate function prologue code
    /// </summary>
    /// <param name="switchMode">Unused</param>
    virtual void GenPrologue(bool switchMode = false) override;

    /// <summary>
    ///  Generate function epilogue code
    /// </summary>
    /// <param name="switchMode">Unused</param>
    /// <param name="retSize">Stack change value</param>
    virtual void GenEpilogue(bool switchMode = false, int retSize = -1) override;

    /// <summary>
    /// Generate function call
    /// </summary>
    /// <param name="pFN">Function pointer</param>
    /// <param name="args">Function arguments</param>
    /// <param name="cc">Calling convention</param>
    virtual void GenCall(const AsmFunctionPtr& pFN, const std::vector<AsmVariant>& args, eCalligConvention cc = cc_stdcall) override;

    /// <summary>
    /// Does nothing under x86
    /// </summary>
    /// <param name="">Unused</param>
    virtual void EnableX64CallStack(bool) { }

    /// <summary>
    /// Save all register for hookstub
    /// </summary>
    /// </param>
    virtual void GenRegSaver() override;

    /// <summary>
    /// Recover all register after hookstub
    /// </summary>
    /// </param>
    virtual void GenRegRecover() override;

    /// <summary>
    /// Return to address
    /// </summary>
    /// </param>
    virtual void GenRetAddr(uint64_t retAddr) override;

private:
    AsmHelper32(const AsmHelper32&) = delete;
    AsmHelper32& operator = (const AsmHelper32&) = delete;

    /// <summary>
    /// Push function argument
    /// </summary>
    /// <param name="arg">Argument.</param>
    /// <param name="regidx">Push type(register or stack)</param>
    void PushArg(const AsmVariant& arg, eArgType regidx = at_stack);

    /// <summary>
    /// Push argument into function
    /// </summary>
    /// <param name="arg">Argument</param>
    /// <param name="index">Argument location</param>
    template<typename _Type>
    void PushArgp(_Type arg, eArgType index);
};

