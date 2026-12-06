// Keep C++ STL headers above amxxmodule.h to avoid legacy osdep.h macro collisions
#include <string>
#include <vector>
#include <format>
#include <math.h>
#include <string.h>
#include <stdlib.h>

#include "ZeusTraceHull.h"
#include "ZeusLogger.h"
#include "ZeusFunctionManager.h"
#include "ZeusUtils.h"

extern ZeusFunctionManager* g_pFunctionManager;

typedef int (*PFN_GETHULLBOUNDS)(int iHullNumber, float* pflMins, float* pflMaxs);

static constexpr int ZEUS_HULL_LIQUID_MASK = (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_SLIME | ZEUS_CONTENTS_LAVA);
static constexpr int32_t ZEUS_HULL_GOLDSRC_EMPTY = -1;
static constexpr float ZEUS_HULL_PI = 3.14159265358979323846f;

ZeusModHullBounds ZeusTraceHull::s_stHullBounds;

static inline float HullMax(float flA, float flB)
{
    return (flA > flB) ? flA : flB;
}

static inline float HullMin(float flA, float flB)
{
    return (flA < flB) ? flA : flB;
}

static inline float HullDot(const float rgflA[3], const float rgflB[3])
{
    return (rgflA[0] * rgflB[0]) + (rgflA[1] * rgflB[1]) + (rgflA[2] * rgflB[2]);
}

static inline void HullCopy(const float rgflSrc[3], float rgflDst[3])
{
    rgflDst[0] = rgflSrc[0];
    rgflDst[1] = rgflSrc[1];
    rgflDst[2] = rgflSrc[2];
}

static inline void HullAdd(const float rgflA[3], const float rgflB[3], float rgflOut[3])
{
    rgflOut[0] = rgflA[0] + rgflB[0];
    rgflOut[1] = rgflA[1] + rgflB[1];
    rgflOut[2] = rgflA[2] + rgflB[2];
}

static inline void HullSub(const float rgflA[3], const float rgflB[3], float rgflOut[3])
{
    rgflOut[0] = rgflA[0] - rgflB[0];
    rgflOut[1] = rgflA[1] - rgflB[1];
    rgflOut[2] = rgflA[2] - rgflB[2];
}

static inline void HullLerp(const float rgflA[3], const float rgflB[3], float flFrac, float rgflOut[3])
{
    rgflOut[0] = rgflA[0] + flFrac * (rgflB[0] - rgflA[0]);
    rgflOut[1] = rgflA[1] + flFrac * (rgflB[1] - rgflA[1]);
    rgflOut[2] = rgflA[2] + flFrac * (rgflB[2] - rgflA[2]);
}

static inline float HullNormalize(float rgflVec[3])
{
    float flLen = sqrtf((rgflVec[0] * rgflVec[0]) + (rgflVec[1] * rgflVec[1]) + (rgflVec[2] * rgflVec[2]));
    if (flLen > 1e-6f)
    {
        float flInv = 1.0f / flLen;
        rgflVec[0] *= flInv;
        rgflVec[1] *= flInv;
        rgflVec[2] *= flInv;
    }

    return flLen;
}

static void HullBuildBrushBasis(const float rgflAngles[3], float rgflForward[3], float rgflRight[3], float rgflUp[3])
{
    constexpr float flDeg2Rad = ZEUS_HULL_PI / 180.0f;

    // GoldSrc brush entities invert pitch in R_RotateForEntity
    float flPitch = -rgflAngles[0] * flDeg2Rad;
    float flYaw = rgflAngles[1] * flDeg2Rad;
    float flRoll = rgflAngles[2] * flDeg2Rad;

    float flSP = sinf(flPitch);
    float flCP = cosf(flPitch);
    float flSY = sinf(flYaw);
    float flCY = cosf(flYaw);
    float flSR = sinf(flRoll);
    float flCR = cosf(flRoll);

    rgflForward[0] = flCP * flCY;
    rgflForward[1] = flCP * flSY;
    rgflForward[2] = -flSP;

    rgflRight[0] = (-1.0f * flSR * flSP * flCY) + (-1.0f * flCR * -flSY);
    rgflRight[1] = (-1.0f * flSR * flSP * flSY) + (-1.0f * flCR * flCY);
    rgflRight[2] = -1.0f * flSR * flCP;

    rgflUp[0] = (flCR * flSP * flCY) + (-flSR * -flSY);
    rgflUp[1] = (flCR * flSP * flSY) + (-flSR * flCY);
    rgflUp[2] = flCR * flCP;
}

static void HullTransformAABBInverse(
    const float rgflForward[3],
    const float rgflRight[3],
    const float rgflUp[3],
    const float rgflMins[3],
    const float rgflMaxs[3],
    float rgflOutMins[3],
    float rgflOutMaxs[3]
)
{
    // Inverse basis rows correspond to Forward, -Right, Up
    float rgflRows[3][3] =
    {
        { rgflForward[0],  rgflForward[1],  rgflForward[2] },
        { -rgflRight[0],   -rgflRight[1],   -rgflRight[2] },
        { rgflUp[0],       rgflUp[1],       rgflUp[2] }
    };

    for (int i = 0; i < 3; i++)
    {
        rgflOutMins[i] = 0.0f;
        rgflOutMaxs[i] = 0.0f;

        for (int j = 0; j < 3; j++)
        {
            float flA = rgflRows[i][j] * rgflMins[j];
            float flB = rgflRows[i][j] * rgflMaxs[j];

            if (flA < flB)
            {
                rgflOutMins[i] += flA;
                rgflOutMaxs[i] += flB;
            }
            else
            {
                rgflOutMins[i] += flB;
                rgflOutMaxs[i] += flA;
            }
        }
    }
}

void ZeusTraceHull::ResetHullBoundsCache()
{
    s_stHullBounds.bInitialized = false;
    s_stHullBounds.bValid = false;
}

bool ZeusTraceHull::EnsureModHullBounds()
{
    if (s_stHullBounds.bInitialized)
    {
        return s_stHullBounds.bValid;
    }

    s_stHullBounds.bInitialized = true;
    s_stHullBounds.bValid = false;

    ZeusFunction* pFunc = (g_pFunctionManager != nullptr)
        ? g_pFunctionManager->GetFunctionHandle("pfnGetHullBounds", "")
        : nullptr;

    if (pFunc == nullptr || pFunc->pOriginalAddress == nullptr)
    {
        Zeus::AmxxLogEx("[TraceHull] Fatal: 'pfnGetHullBounds' JSON missing or unresolved. TraceHull disabled.");
        return false;
    }

    ZeusHookInfo* pActiveHook = nullptr;
    if (pFunc->bIsHooked && g_pFunctionManager != nullptr)
    {
        for (auto& stPair : g_pFunctionManager->m_mapHooks)
        {
            if (stPair.second != nullptr && stPair.second->pFunc == pFunc && stPair.second->bIsActive)
            {
                pActiveHook = stPair.second;
                g_pFunctionManager->ToggleHook(pActiveHook, false);
                break;
            }
        }
    }

    PFN_GETHULLBOUNDS pfnGetHullBounds = reinterpret_cast<PFN_GETHULLBOUNDS>(pFunc->pOriginalAddress);
    static const int rgiApiToBspHull[4] = { 1, 3, 0, 2 };

    for (int iApiIdx = 0; iApiIdx < 4; iApiIdx++)
    {
        int iBspHull = rgiApiToBspHull[iApiIdx];
        float rgflModMins[3] = { 0.0f, 0.0f, 0.0f };
        float rgflModMaxs[3] = { 0.0f, 0.0f, 0.0f };

        if (pfnGetHullBounds(iApiIdx, rgflModMins, rgflModMaxs) != 0)
        {
            HullCopy(rgflModMins, s_stHullBounds.rgflMins[iBspHull]);
            HullCopy(rgflModMaxs, s_stHullBounds.rgflMaxs[iBspHull]);
        }
    }

    if (pActiveHook != nullptr)
    {
        g_pFunctionManager->ToggleHook(pActiveHook, true);
    }

    s_stHullBounds.bValid = true;
    return true;
}

int ZeusTraceHull::SelectBspHull(
    const float rgflMins[3],
    const float rgflMaxs[3],
    float rgflOutOffset[3]
)
{
    EnsureModHullBounds();

    float rgflSize[3];
    HullSub(rgflMaxs, rgflMins, rgflSize);

    // Standard GoldSrc SV_HullForBsp hull selection logic
    if (rgflSize[0] <= 8.0f)
    {
        HullCopy(s_stHullBounds.rgflMins[0], rgflOutOffset);
        return 0;
    }

    int iHullIndex = 1;
    if (rgflSize[0] <= 36.0f)
    {
        if (rgflSize[2] <= 36.0f)
        {
            iHullIndex = 3; // Crouching hull
        }
        else
        {
            iHullIndex = 1; // Standing hull
        }
    }
    else
    {
        iHullIndex = 2; // Large monster hull
    }

    HullSub(s_stHullBounds.rgflMins[iHullIndex], rgflMins, rgflOutOffset);
    return iHullIndex;
}

bool ZeusTraceHull::TraceHullSubModel(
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
)
{
    if (pTraceManager == nullptr || !pTraceManager->m_bBspLoaded ||
        iModelIndex < 0 || iModelIndex >= static_cast<int>(pTraceManager->m_vecModels.size()))
    {
        return false;
    }

    float rgflLocalStart[3];
    float rgflLocalEnd[3];
    float rgflForward[3];
    float rgflRight[3];
    float rgflUp[3];
    float rgflHullOffset[3];
    int iHullIndex = 0;

    bool bHasRotation = (rgflAngles[0] != 0.0f || rgflAngles[1] != 0.0f || rgflAngles[2] != 0.0f);

    if (bHasRotation)
    {
        HullBuildBrushBasis(rgflAngles, rgflForward, rgflRight, rgflUp);

        float rgflDeltaStart[3];
        float rgflDeltaEnd[3];
        HullSub(rgflStart, rgflOrigin, rgflDeltaStart);
        HullSub(rgflEnd, rgflOrigin, rgflDeltaEnd);

        rgflLocalStart[0] = HullDot(rgflDeltaStart, rgflForward);
        rgflLocalStart[1] = -HullDot(rgflDeltaStart, rgflRight);
        rgflLocalStart[2] = HullDot(rgflDeltaStart, rgflUp);

        rgflLocalEnd[0] = HullDot(rgflDeltaEnd, rgflForward);
        rgflLocalEnd[1] = -HullDot(rgflDeltaEnd, rgflRight);
        rgflLocalEnd[2] = HullDot(rgflDeltaEnd, rgflUp);

        float rgflLocalMins[3];
        float rgflLocalMaxs[3];
        HullTransformAABBInverse(rgflForward, rgflRight, rgflUp, rgflMins, rgflMaxs, rgflLocalMins, rgflLocalMaxs);

        iHullIndex = SelectBspHull(rgflLocalMins, rgflLocalMaxs, rgflHullOffset);
        HullSub(rgflLocalStart, rgflHullOffset, rgflLocalStart);
        HullSub(rgflLocalEnd, rgflHullOffset, rgflLocalEnd);
    }
    else
    {
        iHullIndex = SelectBspHull(rgflMins, rgflMaxs, rgflHullOffset);

        float rgflTotalOffset[3];
        HullAdd(rgflOrigin, rgflHullOffset, rgflTotalOffset);
        HullSub(rgflStart, rgflTotalOffset, rgflLocalStart);
        HullSub(rgflEnd, rgflTotalOffset, rgflLocalEnd);
    }

    bool bUseClipNodes = (iHullIndex != 0);
    int iHeadNode = pTraceManager->m_vecModels[iModelIndex].rgiHeadNode[iHullIndex];

    stTrace = ZeusTraceResult();
    stTrace.bAllSolid = true;
    stTrace.flFraction = 1.0f;
    HullCopy(rgflLocalEnd, stTrace.rgflEndPos);

    int iStartContents = pTraceManager->HullPointContents(iHeadNode, bUseClipNodes, rgflLocalStart);

    // Handle volumetric brush entities (such as func_water where pev->skin == CONTENTS_WATER)
    if (iVolumetricContents != ZEUS_CONTENTS_EMPTY)
    {
        bool bPointInsideVol = (iStartContents != ZEUS_CONTENTS_EMPTY);

        if (bPointInsideVol)
        {
            if ((iVolumetricContents & ZEUS_HULL_LIQUID_MASK) != 0)
            {
                stTrace.bInWater = true;
            }

            if ((iMask & iVolumetricContents) == 0)
            {
                stTrace.bAllSolid = false;
                return false;
            }

            stTrace.iStartLiquidContents = iVolumetricContents;
            int iVolTraceMask = (ZEUS_CONTENTS_SOLID | iVolumetricContents);
            pTraceManager->RecursiveHullCheck(iHeadNode, iHeadNode, bUseClipNodes, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iVolTraceMask, true, stTrace);

            if (!stTrace.bExitedLiquid)
            {
                stTrace.bAllSolid = false;
                stTrace.bStartSolid = false;
                stTrace.flFraction = 1.0f;
                return false;
            }

            stTrace.iContents = iVolumetricContents;
        }
        else
        {
            int iVolTraceMask = (ZEUS_CONTENTS_SOLID | iVolumetricContents);
            pTraceManager->RecursiveHullCheck(iHeadNode, iHeadNode, bUseClipNodes, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iVolTraceMask, false, stTrace);

            if (stTrace.bAllSolid)
            {
                stTrace.bAllSolid = false;
                return false;
            }

            if (stTrace.flFraction < 1.0f && (iVolumetricContents & ZEUS_HULL_LIQUID_MASK) != 0)
            {
                stTrace.bInWater = true;
            }

            if ((iMask & iVolumetricContents) == 0)
            {
                return false;
            }

            if (stTrace.flFraction < 1.0f)
            {
                stTrace.iContents = iVolumetricContents;
            }
        }
    }
    else
    {
        bool bStartedInLiquid = ((iStartContents & (iMask & ZEUS_HULL_LIQUID_MASK)) != 0);
        if (bStartedInLiquid)
        {
            stTrace.bInWater = true;
            stTrace.iStartLiquidContents = (iStartContents & ZEUS_HULL_LIQUID_MASK);
        }

        pTraceManager->RecursiveHullCheck(iHeadNode, iHeadNode, bUseClipNodes, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iMask, bStartedInLiquid, stTrace);

        if (stTrace.bAllSolid)
        {
            stTrace.bStartSolid = true;
            stTrace.flFraction = 0.0f;
            HullCopy(rgflLocalStart, stTrace.rgflEndPos);
        }
    }

    if (stTrace.bStartSolid || stTrace.flFraction < 1.0f)
    {
        stTrace.iHitModelIndex = iModelIndex;
        HullCopy(rgflAngles, stTrace.rgflHitEntityAngles);

        // Project local hit point onto the face plane for accurate face/texture lookup on expanded hulls
        float rgflFaceLookupPos[3];
        HullCopy(stTrace.rgflEndPos, rgflFaceLookupPos);
        if (bUseClipNodes)
        {
            HullAdd(rgflFaceLookupPos, rgflHullOffset, rgflFaceLookupPos);
        }

        stTrace.iHitFaceNum = pTraceManager->ResolveHitFace(
            iModelIndex,
            stTrace.iHitNodeNum,
            stTrace.iHitPlaneNum,
            rgflFaceLookupPos,
            stTrace.strHitTexture
        );

        if (stTrace.flFraction != 1.0f)
        {
            HullLerp(rgflStart, rgflEnd, stTrace.flFraction, stTrace.rgflEndPos);

            if (bHasRotation)
            {
                float rgflLocalNorm[3];
                HullCopy(stTrace.rgflPlaneNormal, rgflLocalNorm);

                stTrace.rgflPlaneNormal[0] = (rgflForward[0] * rgflLocalNorm[0]) - (rgflRight[0] * rgflLocalNorm[1]) + (rgflUp[0] * rgflLocalNorm[2]);
                stTrace.rgflPlaneNormal[1] = (rgflForward[1] * rgflLocalNorm[0]) - (rgflRight[1] * rgflLocalNorm[1]) + (rgflUp[1] * rgflLocalNorm[2]);
                stTrace.rgflPlaneNormal[2] = (rgflForward[2] * rgflLocalNorm[0]) - (rgflRight[2] * rgflLocalNorm[1]) + (rgflUp[2] * rgflLocalNorm[2]);
            }

            stTrace.flPlaneDist = HullDot(stTrace.rgflEndPos, stTrace.rgflPlaneNormal);
        }
        else
        {
            HullCopy(rgflEnd, stTrace.rgflEndPos);
        }

        return true;
    }

    return false;
}

bool ZeusTraceHull::TraceHullStudioModel(
    ZeusTraceManager* pTraceManager,
    edict_t* pEdict,
    const ZeusStudioHeader* pStudioHdr,
    const float rgflStart[3],
    const float rgflEnd[3],
    const float rgflMins[3],
    const float rgflMaxs[3],
    ZeusTraceResult& stTrace
)
{
    if (pTraceManager == nullptr || pEdict == nullptr || pStudioHdr == nullptr)
    {
        return false;
    }

    float rgflHalfSize[3] =
    {
        (rgflMaxs[0] - rgflMins[0]) * 0.5f,
        (rgflMaxs[1] - rgflMins[1]) * 0.5f,
        (rgflMaxs[2] - rgflMins[2]) * 0.5f
    };

    bool bZeroSize = (rgflHalfSize[0] == 0.0f && rgflHalfSize[1] == 0.0f && rgflHalfSize[2] == 0.0f);
    int iEntFlags = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntFlags);

    if (bZeroSize && (iEntFlags & (FL_CLIENT | FL_FAKECLIENT)) != 0)
    {
        if (pTraceManager->m_pCvarClientTrace == nullptr && g_engfuncs.pfnCVarGetPointer != nullptr)
        {
            pTraceManager->m_pCvarClientTrace = g_engfuncs.pfnCVarGetPointer("sv_clienttrace");
        }

        float flClientTrace = (pTraceManager->m_pCvarClientTrace != nullptr) ? pTraceManager->m_pCvarClientTrace->value : 1.0f;
        if (flClientTrace == 0.0f)
        {
            return false;
        }

        float flScale = flClientTrace * 0.5f;
        rgflHalfSize[0] = flScale;
        rgflHalfSize[1] = flScale;
        rgflHalfSize[2] = flScale;
    }

    // Center the swept hull if mins/maxs are asymmetric around origin
    float rgflHullCenter[3] =
    {
        (rgflMins[0] + rgflMaxs[0]) * 0.5f,
        (rgflMins[1] + rgflMaxs[1]) * 0.5f,
        (rgflMins[2] + rgflMaxs[2]) * 0.5f
    };

    float rgflAdjStart[3];
    float rgflAdjEnd[3];
    HullAdd(rgflStart, rgflHullCenter, rgflAdjStart);
    HullAdd(rgflEnd, rgflHullCenter, rgflAdjEnd);

    int iSeq = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntSequence);
    if (iSeq < 0 || iSeq >= pStudioHdr->iNumSeq)
    {
        iSeq = 0;
    }

    float rgflEntMins[3];
    float rgflEntMaxs[3];
    float rgflEntOrigin[3];
    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntMins, rgflEntMins);
    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntMaxs, rgflEntMaxs);
    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntOrigin, rgflEntOrigin);

    float flBroadRadius = 64.0f;
    if (pStudioHdr->iSeqIndex > 0 && pStudioHdr->iNumSeq > 0)
    {
        const ZeusStudioSeqDesc* pSeqDescs = reinterpret_cast<const ZeusStudioSeqDesc*>(
            reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iSeqIndex
            );
        const ZeusStudioSeqDesc& stSeq = pSeqDescs[iSeq];

        for (int iAxis = 0; iAxis < 3; iAxis++)
        {
            flBroadRadius = HullMax(flBroadRadius, fabsf(stSeq.rgflBbMin[iAxis]));
            flBroadRadius = HullMax(flBroadRadius, fabsf(stSeq.rgflBbMax[iAxis]));
            flBroadRadius = HullMax(flBroadRadius, fabsf(pStudioHdr->rgflBbMin[iAxis]));
            flBroadRadius = HullMax(flBroadRadius, fabsf(pStudioHdr->rgflBbMax[iAxis]));
            flBroadRadius = HullMax(flBroadRadius, fabsf(rgflEntMins[iAxis]));
            flBroadRadius = HullMax(flBroadRadius, fabsf(rgflEntMaxs[iAxis]));
        }
    }

    float flMaxHullPad = HullMax(rgflHalfSize[0], HullMax(rgflHalfSize[1], rgflHalfSize[2]));
    flBroadRadius += flMaxHullPad + 16.0f;

    float rgflBroadMins[3] =
    {
        rgflEntOrigin[0] - flBroadRadius,
        rgflEntOrigin[1] - flBroadRadius,
        rgflEntOrigin[2] - flBroadRadius
    };
    float rgflBroadMaxs[3] =
    {
        rgflEntOrigin[0] + flBroadRadius,
        rgflEntOrigin[1] + flBroadRadius,
        rgflEntOrigin[2] + flBroadRadius
    };

    ZeusTraceResult stBroadTrace;
    if (!pTraceManager->TraceAABB(rgflBroadMins, rgflBroadMaxs, rgflAdjStart, rgflAdjEnd, stBroadTrace))
    {
        return false;
    }

    const std::vector<ZeusStudioHitboxHull>* pHitboxes = pTraceManager->BuildStudioHitboxes(pEdict, pStudioHdr, rgflHalfSize);
    if (pHitboxes == nullptr || pHitboxes->empty())
    {
        return false;
    }

    bool bAnyHit = false;
    stTrace = ZeusTraceResult();
    stTrace.flFraction = 1.0f;
    HullCopy(rgflEnd, stTrace.rgflEndPos);

    for (size_t uIdx = 0; uIdx < pHitboxes->size(); uIdx++)
    {
        ZeusTraceResult stBoxTrace;
        if (!pTraceManager->TraceSingleStudioHitbox((*pHitboxes)[uIdx], rgflAdjStart, rgflAdjEnd, stBoxTrace))
        {
            continue;
        }

        if (!bAnyHit ||
            stBoxTrace.bAllSolid ||
            stBoxTrace.bStartSolid ||
            stBoxTrace.flFraction < stTrace.flFraction)
        {
            bool bPrevStartSolid = stTrace.bStartSolid;
            stTrace = stBoxTrace;
            if (bPrevStartSolid)
            {
                stTrace.bStartSolid = true;
            }

            bAnyHit = true;
        }
    }

    if (bAnyHit)
    {
        stTrace.iContents = ZEUS_CONTENTS_HITBOX;
        if (stTrace.bStartSolid)
        {
            HullCopy(rgflStart, stTrace.rgflEndPos);
        }
        else
        {
            HullLerp(rgflStart, rgflEnd, stTrace.flFraction, stTrace.rgflEndPos);
        }
    }

    return bAnyHit;
}

cell ZeusTraceHull::ExecuteTraceHull(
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
)
{
    if (pTraceManager == nullptr || !EnsureModHullBounds())
    {
        return 0;
    }

    if (!pTraceManager->m_bBspLoaded)
    {
        pTraceManager->LoadBspData();
    }

    ZeusTraceResult* pBestResult = new ZeusTraceResult();
    pBestResult->flFraction = 1.0f;
    HullCopy(rgflEnd, pBestResult->rgflEndPos);
    bool bBestIsNonSolid = false;
    bool bPassedAnyLiquid = false;

    // 1. Trace Worldspawn (Model 0) unless TRACE_ENTITIES_ONLY
    if (eTraceType != TRACE_ENTITIES_ONLY && pTraceManager->m_bBspLoaded)
    {
        float rgflZero[3] = { 0.0f, 0.0f, 0.0f };
        ZeusTraceResult stWorldTrace;

        bool bWorldHit = TraceHullSubModel(
            pTraceManager,
            0,
            rgflZero,
            rgflZero,
            rgflStart,
            rgflEnd,
            rgflMins,
            rgflMaxs,
            iFlags,
            ZEUS_CONTENTS_EMPTY,
            stWorldTrace
        );

        if (stWorldTrace.bInWater)
        {
            bPassedAnyLiquid = true;
            pBestResult->bInWater = true;
        }
        if (stWorldTrace.bInOpen)
        {
            pBestResult->bInOpen = true;
        }

        if (bWorldHit)
        {
            *pBestResult = stWorldTrace;
            pBestResult->iEntityHit = 0;
        }
    }

    // 2. Trace Entities (1..maxEntities) unless TRACE_WORLD_ONLY
    if (eTraceType != TRACE_WORLD_ONLY && gpGlobals != nullptr)
    {
        int iFilterForward = -1;
        if (!strFilterCallback.empty() && hPlugin != nullptr)
        {
            iFilterForward = MF_RegisterSPForwardByName(hPlugin, strFilterCallback.c_str(), FP_CELL, FP_CELL, FP_CELL, FP_DONE);
        }

        int iMaxEntities = pTraceManager->ReadGlobalVar<int>(pTraceManager->m_stOffsets.iGlobalMaxEntities);

        for (int iEnt = 1; iEnt <= iMaxEntities; iEnt++)
        {
            edict_t* pEdict = INDEXENT2(iEnt);
            if (pEdict == nullptr || pEdict->free != 0)
            {
                continue;
            }

            int iSolid = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntSolid);
            int iEntFlags = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntFlags);

            bool bIsNonSolidOrTrigger = (iSolid == SOLID_NOT || iSolid == SOLID_TRIGGER);
            if (eTraceType == TRACE_SOLIDS_ONLY && bIsNonSolidOrTrigger)
            {
                continue;
            }

            // Monster / Client mask filtering
            if ((iEntFlags & (FL_MONSTER | FL_CLIENT | FL_FAKECLIENT)) != 0)
            {
                if ((iFlags & (ZEUS_CONTENTS_MONSTER | ZEUS_CONTENTS_HITBOX)) == 0)
                {
                    continue;
                }
            }

            ZeusTraceResult stEntTrace;
            bool bCandidateHit = false;

            string_t iModelStr = pTraceManager->ReadEntVar<string_t>(pEdict, pTraceManager->m_stOffsets.iEntModel);
            const char* pszModel = (iModelStr != 0) ? STRING(iModelStr) : nullptr;

            float rgflEntOrigin[3];
            pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntOrigin, rgflEntOrigin);

            // Case A: Brush submodel ("*1", "*2", etc.)
            if (pszModel != nullptr && pszModel[0] == '*')
            {
                int iRenderMode = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntRenderMode);

                if (iRenderMode != kRenderNormal && (iEntFlags & FL_WORLDBRUSH) == 0)
                {
                    if (iRenderMode == kRenderTransAlpha)
                    {
                        if ((iFlags & ZEUS_CONTENTS_GRATE) == 0)
                        {
                            continue;
                        }
                    }
                    else
                    {
                        if ((iFlags & ZEUS_CONTENTS_WINDOW) == 0)
                        {
                            continue;
                        }
                    }
                }

                int iSubModelIdx = atoi(pszModel + 1);
                if (iSubModelIdx > 0 && iSubModelIdx < static_cast<int>(pTraceManager->m_vecModels.size()))
                {
                    const ZeusBspModel& stSubModel = pTraceManager->m_vecModels[iSubModelIdx];

                    float rgflEntAngles[3];
                    float rgflEntAbsMin[3];
                    float rgflEntAbsMax[3];
                    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntAngles, rgflEntAngles);
                    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntAbsMin, rgflEntAbsMin);
                    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntAbsMax, rgflEntAbsMax);

                    // Build Minkowski-expanded broadphase AABB around entity
                    float rgflBroadMins[3];
                    float rgflBroadMaxs[3];

                    bool bRotated = (rgflEntAngles[0] != 0.0f || rgflEntAngles[1] != 0.0f || rgflEntAngles[2] != 0.0f);
                    if (bRotated)
                    {
                        float flMaxExtent = 0.0f;
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            flMaxExtent = HullMax(flMaxExtent, fabsf(stSubModel.rgflMins[iAxis]));
                            flMaxExtent = HullMax(flMaxExtent, fabsf(stSubModel.rgflMaxs[iAxis]));
                        }

                        float flRadius = flMaxExtent * 1.75f;
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = rgflEntOrigin[iAxis] - flRadius - rgflMaxs[iAxis];
                            rgflBroadMaxs[iAxis] = rgflEntOrigin[iAxis] + flRadius - rgflMins[iAxis];
                        }
                    }
                    else
                    {
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = rgflEntOrigin[iAxis] + stSubModel.rgflMins[iAxis] - rgflMaxs[iAxis] - 1.0f;
                            rgflBroadMaxs[iAxis] = rgflEntOrigin[iAxis] + stSubModel.rgflMaxs[iAxis] - rgflMins[iAxis] + 1.0f;
                        }
                    }

                    if (rgflEntAbsMin[0] != 0.0f || rgflEntAbsMin[1] != 0.0f || rgflEntAbsMin[2] != 0.0f ||
                        rgflEntAbsMax[0] != 0.0f || rgflEntAbsMax[1] != 0.0f || rgflEntAbsMax[2] != 0.0f)
                    {
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = HullMin(rgflBroadMins[iAxis], rgflEntAbsMin[iAxis] - rgflMaxs[iAxis] - 1.0f);
                            rgflBroadMaxs[iAxis] = HullMax(rgflBroadMaxs[iAxis], rgflEntAbsMax[iAxis] - rgflMins[iAxis] + 1.0f);
                        }
                    }

                    ZeusTraceResult stBroadTrace;
                    if (!pTraceManager->TraceAABB(rgflBroadMins, rgflBroadMaxs, rgflStart, rgflEnd, stBroadTrace))
                    {
                        continue;
                    }

                    if (stBroadTrace.flFraction > pBestResult->flFraction && !stBroadTrace.bStartSolid && !pBestResult->bStartSolid)
                    {
                        continue;
                    }

                    int iSkin = pTraceManager->ReadEntVar<int>(pEdict, pTraceManager->m_stOffsets.iEntSkin);

                    if (iSolid == SOLID_NOT && iSkin < ZEUS_HULL_GOLDSRC_EMPTY)
                    {
                        int iVolMask = pTraceManager->MapGoldSrcContentsToMask(iSkin);
                        bCandidateHit = TraceHullSubModel(
                            pTraceManager,
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
                            rgflMins,
                            rgflMaxs,
                            iFlags,
                            iVolMask,
                            stEntTrace
                        );

                        if (stEntTrace.bInWater)
                        {
                            bPassedAnyLiquid = true;
                            pBestResult->bInWater = true;
                        }
                    }
                    else if (bIsNonSolidOrTrigger)
                    {
                        bCandidateHit = TraceHullSubModel(
                            pTraceManager,
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
                            rgflMins,
                            rgflMaxs,
                            (iFlags | ZEUS_CONTENTS_SOLID),
                            ZEUS_CONTENTS_EMPTY,
                            stEntTrace
                        );

                        if (bCandidateHit)
                        {
                            stEntTrace.iContents = ZEUS_CONTENTS_SOLID;
                        }
                    }
                    else
                    {
                        bCandidateHit = TraceHullSubModel(
                            pTraceManager,
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
                            rgflMins,
                            rgflMaxs,
                            iFlags,
                            ZEUS_CONTENTS_EMPTY,
                            stEntTrace
                        );
                    }
                }
            }
            // Case B: Studio model entity (".mdl") or Minkowski-expanded AABB / Point entity
            else
            {
                bool bTracedHitboxes = false;

                if ((iFlags & ZEUS_CONTENTS_HITBOX) != 0)
                {
                    const ZeusStudioHeader* pStudioHdr = pTraceManager->GetStudioHeader(pEdict);
                    if (pStudioHdr != nullptr && pStudioHdr->iNumHitboxes > 0)
                    {
                        bool bClientTraceDisabled = false;
                        if ((iEntFlags & (FL_CLIENT | FL_FAKECLIENT)) != 0)
                        {
                            if (pTraceManager->m_pCvarClientTrace == nullptr && g_engfuncs.pfnCVarGetPointer != nullptr)
                            {
                                pTraceManager->m_pCvarClientTrace = g_engfuncs.pfnCVarGetPointer("sv_clienttrace");
                            }

                            if (pTraceManager->m_pCvarClientTrace != nullptr && pTraceManager->m_pCvarClientTrace->value == 0.0f)
                            {
                                bClientTraceDisabled = true;
                            }
                        }

                        if (!bClientTraceDisabled)
                        {
                            bTracedHitboxes = true;
                            bCandidateHit = TraceHullStudioModel(
                                pTraceManager,
                                pEdict,
                                pStudioHdr,
                                rgflStart,
                                rgflEnd,
                                rgflMins,
                                rgflMaxs,
                                stEntTrace
                            );
                        }
                    }
                }

                if (!bTracedHitboxes)
                {
                    float rgflEntMins[3];
                    float rgflEntMaxs[3];
                    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntMins, rgflEntMins);
                    pTraceManager->ReadEntVector(pEdict, pTraceManager->m_stOffsets.iEntMaxs, rgflEntMaxs);

                    if (rgflEntMins[0] == 0.0f && rgflEntMins[1] == 0.0f && rgflEntMins[2] == 0.0f &&
                        rgflEntMaxs[0] == 0.0f && rgflEntMaxs[1] == 0.0f && rgflEntMaxs[2] == 0.0f)
                    {
                        string_t iClassNameStr = pTraceManager->ReadEntVar<string_t>(pEdict, pTraceManager->m_stOffsets.iEntClassName);
                        const char* pszClassName = (iClassNameStr != 0) ? STRING(iClassNameStr) : nullptr;
                        if (pszClassName != nullptr)
                        {
                            auto itBounds = pTraceManager->m_mapEntityBounds.find(pszClassName);
                            if (itBounds != pTraceManager->m_mapEntityBounds.end())
                            {
                                HullCopy(itBounds->second.rgflMins, rgflEntMins);
                                HullCopy(itBounds->second.rgflMaxs, rgflEntMaxs);
                            }
                            else
                            {
                                continue;
                            }
                        }
                        else
                        {
                            continue;
                        }
                    }

                    // Minkowski sum: expand entity box by [-maxs, -mins] (SV_HullForEntity)
                    float rgflExpandedMin[3] =
                    {
                        rgflEntOrigin[0] + rgflEntMins[0] - rgflMaxs[0],
                        rgflEntOrigin[1] + rgflEntMins[1] - rgflMaxs[1],
                        rgflEntOrigin[2] + rgflEntMins[2] - rgflMaxs[2]
                    };

                    float rgflExpandedMax[3] =
                    {
                        rgflEntOrigin[0] + rgflEntMaxs[0] - rgflMins[0],
                        rgflEntOrigin[1] + rgflEntMaxs[1] - rgflMins[1],
                        rgflEntOrigin[2] + rgflEntMaxs[2] - rgflMins[2]
                    };

                    bCandidateHit = pTraceManager->TraceAABB(rgflExpandedMin, rgflExpandedMax, rgflStart, rgflEnd, stEntTrace);
                    if (bCandidateHit)
                    {
                        stEntTrace.iContents = (iSolid == SOLID_BBOX || iSolid == SOLID_SLIDEBOX)
                            ? ZEUS_CONTENTS_MONSTER
                            : ZEUS_CONTENTS_SOLID;
                    }
                }
            }

            if (!bCandidateHit)
            {
                continue;
            }

            bool bIsCloser = false;
            if (stEntTrace.bStartSolid)
            {
                if (bIsNonSolidOrTrigger && !pBestResult->bStartSolid && pBestResult->flFraction < 1.0f)
                {
                    bIsCloser = false;
                }
                else if (!pBestResult->bStartSolid)
                {
                    bIsCloser = true;
                }
                else if (stEntTrace.flFraction < pBestResult->flFraction)
                {
                    bIsCloser = true;
                }
                else if (bBestIsNonSolid && !bIsNonSolidOrTrigger)
                {
                    bIsCloser = true;
                }
            }
            else if (pBestResult->bStartSolid && bBestIsNonSolid)
            {
                bIsCloser = true;
            }
            else if (!pBestResult->bStartSolid && stEntTrace.flFraction < pBestResult->flFraction)
            {
                bIsCloser = true;
            }

            if (!bIsCloser)
            {
                continue;
            }

            if (iFilterForward > 0)
            {
                cell cKeepHit = MF_ExecuteForward(
                    iFilterForward,
                    static_cast<cell>(iEnt),
                    static_cast<cell>(iFlags),
                    cData
                );

                if (cKeepHit == 0)
                {
                    continue;
                }
            }

            stEntTrace.iEntityHit = iEnt;
            *pBestResult = stEntTrace;
            bBestIsNonSolid = bIsNonSolidOrTrigger;
        }

        if (iFilterForward > 0)
        {
            MF_UnregisterSPForward(iFilterForward);
        }
    }

    if (bPassedAnyLiquid)
    {
        pBestResult->bInWater = true;
    }

    float rgflRayDir[3];
    HullSub(rgflEnd, rgflStart, rgflRayDir);
    if (HullNormalize(rgflRayDir) <= 1e-6f)
    {
        rgflRayDir[0] = 1.0f;
        rgflRayDir[1] = 0.0f;
        rgflRayDir[2] = 0.0f;
    }

    HullCopy(rgflRayDir, pBestResult->rgflRayDir);
    return pTraceManager->RegisterTraceResult(pBestResult);
}