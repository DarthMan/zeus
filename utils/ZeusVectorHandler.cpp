#include "ZeusVectorHandler.h"

void ZeusVectorHandler::PushToStack(AMX* pAmx, cell iAmxAddr, int iElementCount, std::vector<std::uint32_t>& vecStack)
{
	cell* pPhysAddr = MF_GetAmxAddr(pAmx, iAmxAddr);

	if (pPhysAddr == nullptr)
	{
		return;
	}

	for (int i = 0; i < iElementCount; i++)
	{
		// Push the raw 32-bit bits into the stack vector
		vecStack.push_back(static_cast<std::uint32_t>(pPhysAddr[i]));
	}
}

void ZeusVectorHandler::PullFromReturn(AMX* pAmx, cell iAmxAddr, int iElementCount, void* pResultAddr)
{
	cell* pPhysAddr = MF_GetAmxAddr(pAmx, iAmxAddr);

	if (pPhysAddr == nullptr || pResultAddr == nullptr)
	{
		return;
	}

	float* pCplusVector = static_cast<float*>(pResultAddr);

	for (int i = 0; i < iElementCount; i++)
	{
		pPhysAddr[i] = *reinterpret_cast<cell*>(&pCplusVector[i]);
	}
}