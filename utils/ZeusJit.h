#ifndef ZEUS_JIT_H
#define ZEUS_JIT_H

#include <vector>
#include <cstdint>
#include "../amxxsdk/amxxmodule.h"
#include "ZeusFunctionManager.h" // Needed for ZeusCallConv

class ZeusJit
{
public:
    // Accept the enum instead of a bool to differentiate Thiscall from Stdcall
    static cell Execute(void* pAddress, const std::vector<std::uint32_t>& vecStack, ZeusCallConv eCallConv, bool bReturnsFloat, void* pThisPointer = nullptr, std::uint32_t uCalleePopBytes = 0);
    static void* CreateThinStub(int iHookId, ZeusFunctionManager* pManager, void* pDispatcherAddr, int iRetBytes, bool bReturnsFloat);
};

#endif