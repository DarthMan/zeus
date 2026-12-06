#ifndef ZEUS_VECTOR_HANDLER_H
#define ZEUS_VECTOR_HANDLER_H

#include "../amxxsdk/amxxmodule.h"
#include <vector>
#include <cstdint>

class ZeusVectorHandler
{
public:
	// Translates a Pawn array (Float:vec[3]) into a C++ byte-buffer for the stack
	static void PushToStack(AMX* pAmx, cell iAmxAddr, int iElementCount, std::vector<std::uint32_t>& vecStack);

	// Translates a C++ return value (Vector) back into a Pawn array
	static void PullFromReturn(AMX* pAmx, cell iAmxAddr, int iElementCount, void* pResultAddr);
};

#endif // ZEUS_VECTOR_HANDLER_H