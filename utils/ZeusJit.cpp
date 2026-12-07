#include "ZeusJit.h"
#include <cstring>
#include <string>
#include "ZeusPlatform.h"
#include "ZeusFunctionManager.h"
#include "ZeusLogger.h"

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#ifdef ZEUS_IS_WINDOWS
static bool ExecuteJitSafely(void* pExecMem)
{
    __try
    {
        reinterpret_cast<void(*)()>(pExecMem)();
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}
#endif

cell ZeusJit::Execute(void* pTarget, const std::vector<std::uint32_t>& vecStack, ZeusCallConv eConv, bool bReturnsFloat, void* pThisPointer, std::uint32_t uCalleePopBytes)
{
    std::vector<uint8_t> vecCode;
    uint32_t uArgCount = static_cast<uint32_t>(vecStack.size());

    // 1. Prologue
    vecCode.push_back(0x55); // push ebp
    vecCode.push_back(0x8B); // mov ebp, esp
    vecCode.push_back(0xEC);

    // 2. Push Arguments (Reverse Order)
    // We push EVERYTHING in vecStack, because the 'this' pointer 
    // was already extracted by ExecuteFunction on Windows!
    for (int i = (int)uArgCount - 1; i >= 0; i--)
    {
        vecCode.push_back(0x68); // push imm32
        uint32_t uVal = vecStack[i];
        vecCode.insert(vecCode.end(), (uint8_t*)&uVal, (uint8_t*)&uVal + 4);
    }

    // 3. Set ECX if Windows Thiscall
#ifdef ZEUS_IS_WINDOWS
    if (eConv == ZeusCall_Thiscall && pThisPointer != nullptr)
    {
        vecCode.push_back(0xB9); // mov ecx, imm32
        uint32_t uThis = reinterpret_cast<uint32_t>(pThisPointer);
        vecCode.insert(vecCode.end(), (uint8_t*)&uThis, (uint8_t*)&uThis + 4);
    }
#endif

    // 4. Call Function
    vecCode.push_back(0xB8); // mov eax, imm32
    uint32_t uTargetAddr = reinterpret_cast<uint32_t>(pTarget);
    vecCode.insert(vecCode.end(), (uint8_t*)&uTargetAddr, (uint8_t*)&uTargetAddr + 4);
    vecCode.push_back(0xFF); // call eax
    vecCode.push_back(0xD0);

    // 5. Caller Stack Cleanup (ONLY for Cdecl)
    // stdcall and thiscall clean their own stack on the RET instruction.
    // On Linux System V i386, struct-by-value callees execute RET 4 to pop the hidden sret pointer.
    if (eConv == ZeusCall_Cdecl && uArgCount > 0)
    {
        uint32_t uTotalStackBytes = uArgCount * 4;
        if (uTotalStackBytes > uCalleePopBytes)
        {
            uint32_t uCleanup = uTotalStackBytes - uCalleePopBytes;
            vecCode.push_back(0x81); // add esp, imm32
            vecCode.push_back(0xC4);
            vecCode.insert(vecCode.end(), (uint8_t*)&uCleanup, (uint8_t*)&uCleanup + 4);
        }
    }

    // 6. Capture Return Value
    static cell iResultInt = 0;
    static float flResultFloat = 0.0f;
    uint32_t pIntAddr = (uint32_t)&iResultInt;
    uint32_t pFloatAddr = (uint32_t)&flResultFloat;

    if (bReturnsFloat)
    {
        vecCode.push_back(0xD9); // fstp dword ptr [addr]
        vecCode.push_back(0x1D);
        vecCode.insert(vecCode.end(), (uint8_t*)&pFloatAddr, (uint8_t*)&pFloatAddr + 4);
    }
    else
    {
        vecCode.push_back(0xA3); // mov [addr], eax
        vecCode.insert(vecCode.end(), (uint8_t*)&pIntAddr, (uint8_t*)&pIntAddr + 4);
    }

    // 7. Epilogue
    vecCode.push_back(0x8B); // mov esp, ebp
    vecCode.push_back(0xE5);
    vecCode.push_back(0x5D); // pop ebp
    vecCode.push_back(0xC3); // ret

    // --- HEX DUMP DEBUG ---
    std::string strHex;
    char szBuf[4];
    for (auto b : vecCode)
    {
        sprintf(szBuf, "%02X ", b);
        strHex += szBuf;
    }

    #ifdef ZEUS_DEBUG
    Zeus::AmxxLogEx("[JIT] Generated Code: {}", strHex);
    #endif
    // ----------------------

    // 8. Cross-Platform Memory Allocation & Execution
    void* pExecMem = nullptr;
    size_t uSize = vecCode.size();

#ifdef ZEUS_IS_WINDOWS
    pExecMem = VirtualAlloc(nullptr, uSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#else
    pExecMem = mmap(nullptr, uSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif

    if (pExecMem && pExecMem != reinterpret_cast<void*>(-1)) // MAP_FAILED is (void*)-1
    {
        std::memcpy(pExecMem, vecCode.data(), uSize);

#ifdef ZEUS_IS_WINDOWS
        // Force Windows to refresh the CPU cache for this new code
        FlushInstructionCache(GetCurrentProcess(), pExecMem, uSize);

        // --- GOD MODE (Structured Exception Handling) ---
        // Call the isolated helper. If it returns false, it caught a crash.
        if (!ExecuteJitSafely(pExecMem))
        {
            #ifdef ZEUS_DEBUG
            Zeus::AmxxLogEx("[Zeus FATAL] CPU Exception caught! The target function crashed.");
            Zeus::AmxxLogEx("[Zeus FATAL] Check your pointers, class names, and calling conventions.");
            #endif
            iResultInt = 0;
            flResultFloat = 0.0f;
        }
        // ------------------------------------------------
#else
        // Linux execution
        __builtin___clear_cache(reinterpret_cast<char*>(pExecMem), reinterpret_cast<char*>(pExecMem) + uSize);
        reinterpret_cast<void(*)()>(pExecMem)();
#endif

        // Clean up the executable memory
#ifdef ZEUS_IS_WINDOWS
        VirtualFree(pExecMem, 0, MEM_RELEASE);
#else
        munmap(pExecMem, uSize);
#endif
    }

    return bReturnsFloat ? amx_ftoc(flResultFloat) : iResultInt;
}

void* ZeusJit::CreateThinStub(int iHookId, ZeusFunctionManager* pManager, void* pDispatcherAddr, int iRetBytes, bool bReturnsFloat)
{
    std::vector<uint8_t> vecCode;

    // --- THE TERMINAL GATEWAY ---
    // We do NOT use PUSHAD here because we must cleanly return EAX to the engine.

    // 1. Save Original ECX (Acts as Arg 3: pThisPtr for __thiscall)
    vecCode.push_back(0x51); // PUSH ECX

    // 2. Setup Dispatcher Arg 3 (pThisPtr)
    vecCode.push_back(0x51); // PUSH ECX

    // 3. Setup Dispatcher Arg 2 (pStack)
    // After pushing ECX twice, the Engine's Return Address is at ESP+8.
    // The Engine's first physical argument is at ESP+12.
    vecCode.push_back(0x8D); vecCode.push_back(0x44); vecCode.push_back(0x24); vecCode.push_back(0x0C); // LEA EAX, [ESP+12]
    vecCode.push_back(0x50); // PUSH EAX 

    // 4. Setup Dispatcher Arg 1 (iHookId)
    vecCode.push_back(0x68); // PUSH imm32
    vecCode.insert(vecCode.end(), (uint8_t*)&iHookId, (uint8_t*)&iHookId + 4);

    // 5. Call ZeusHookDispatcher(iHookId, pStack, pThisPtr)
    vecCode.push_back(0xB8); // MOV EAX, imm32
    uint32_t uDispAddr = reinterpret_cast<uint32_t>(pDispatcherAddr);
    vecCode.insert(vecCode.end(), (uint8_t*)&uDispAddr, (uint8_t*)&uDispAddr + 4);
    vecCode.push_back(0xFF); vecCode.push_back(0xD0); // CALL EAX

    // 6. Clean up the 3 Dispatcher arguments (12 bytes) from the stack
    vecCode.push_back(0x83); vecCode.push_back(0xC4); vecCode.push_back(0x0C); // ADD ESP, 12

    // 7. Restore the Original ECX
    vecCode.push_back(0x59); // POP ECX

    // 8. FPU Float Return Handling
    // If the engine expects a float, we MUST move the bits from EAX into the FPU register ST(0)
    if (bReturnsFloat)
    {
        vecCode.push_back(0x50); // PUSH EAX
        vecCode.push_back(0xD9); vecCode.push_back(0x04); vecCode.push_back(0x24); // FLD DWORD PTR [ESP]
        vecCode.push_back(0x83); vecCode.push_back(0xC4); vecCode.push_back(0x04); // ADD ESP, 4
    }

    // 9. Clean Engine Return
    // We RET directly to the engine caller, completely bypassing the original function 
    // unless ZeusHookDispatcher specifically called the Trampoline!
    if (iRetBytes > 0)
    {
        vecCode.push_back(0xC2); // RET imm16
        uint16_t uRet = static_cast<uint16_t>(iRetBytes);
        vecCode.insert(vecCode.end(), (uint8_t*)&uRet, (uint8_t*)&uRet + 2);
    }
    else
    {
        vecCode.push_back(0xC3); // RET
    }

    // --- Execute Block ---
    void* pExecMem = pManager->AllocateExecutableMemory(vecCode.size());

    if (pExecMem != nullptr)
    {
        std::memcpy(pExecMem, vecCode.data(), vecCode.size());

#ifdef ZEUS_IS_WINDOWS
        FlushInstructionCache(GetCurrentProcess(), pExecMem, vecCode.size());
#else
        __builtin___clear_cache(reinterpret_cast<char*>(pExecMem), reinterpret_cast<char*>(pExecMem) + vecCode.size());
#endif
    }

    return pExecMem;
}