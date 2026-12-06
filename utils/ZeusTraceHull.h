#ifndef ZEUS_TRACE_HULL_H
#define ZEUS_TRACE_HULL_H

#include <string>
#include "../amxxsdk/amxxmodule.h"
#include "ZeusTraceManager.h"

struct ZeusModHullBounds
{
    bool bInitialized = false;
    bool bValid = false;
    float rgflMins[4][3] =
    {
        { 0.0f,   0.0f,   0.0f }, // BSP Hull 0: Point hull
        { -16.0f, -16.0f, -36.0f }, // BSP Hull 1: Standing player hull
        { -32.0f, -32.0f, -32.0f }, // BSP Hull 2: Large monster hull
        { -16.0f, -16.0f, -18.0f }  // BSP Hull 3: Crouching player hull
    };
    float rgflMaxs[4][3] =
    {
        { 0.0f,  0.0f,  0.0f },
        { 16.0f, 16.0f, 36.0f },
        { 32.0f, 32.0f, 32.0f },
        { 16.0f, 16.0f, 18.0f }
    };
};

class ZeusTraceHull
{
public:
    static cell ExecuteTraceHull(
        ZeusTraceManager* pTraceManager,
        AMX* hPlugin,
        const float rgflStart[3],
        const float rgflEnd[3],
        const float rgflMins[3],
        const float rgflMaxs[3],
        int iFlags,
        const std::string& strFilterCallback,
        cell cData,
        ZeusTraceType eTraceType
    );

    static void ResetHullBoundsCache();

private:
    static bool EnsureModHullBounds();

    static int SelectBspHull(
        const float rgflMins[3],
        const float rgflMaxs[3],
        float rgflOutOffset[3]
    );

    static bool TraceHullSubModel(
        ZeusTraceManager* pTraceManager,
        int iModelIndex,
        const float rgflOrigin[3],
        const float rgflAngles[3],
        const float rgflStart[3],
        const float rgflEnd[3],
        const float rgflMins[3],
        const float rgflMaxs[3],
        int iMask,
        int iVolumetricContents,
        ZeusTraceResult& stTrace
    );

    static bool TraceHullStudioModel(
        ZeusTraceManager* pTraceManager,
        edict_t* pEdict,
        const ZeusStudioHeader* pStudioHdr,
        const float rgflStart[3],
        const float rgflEnd[3],
        const float rgflMins[3],
        const float rgflMaxs[3],
        ZeusTraceResult& stTrace
    );

    static ZeusModHullBounds s_stHullBounds;
};

#endif // ZEUS_TRACE_HULL_H