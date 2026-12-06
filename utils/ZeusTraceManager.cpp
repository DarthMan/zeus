// Keep all C++ STL headers above amxxmodule.h to avoid legacy osdep.h macro collisions
#include <filesystem>
#include <format>
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <utility>

#include "ZeusJson.h"
#include "ZeusTraceManager.h"
#include "ZeusStructManager.h"
#include "ZeusLogger.h"
#include "ZeusUtils.h"

namespace fs = std::filesystem;

extern std::string g_strZeusModName;

ZeusTraceManager* g_pTraceManager = nullptr;

// GoldSrc BSP v30 & Studio v10 Constants
static constexpr int32_t ZEUS_BSP_VERSION = 30;
static constexpr int32_t ZEUS_STUDIO_HEADER_ID = 0x54534449; // "IDST"
static constexpr int32_t ZEUS_STUDIO_VERSION = 10;
static constexpr int32_t ZEUS_MAX_STUDIO_BONES = 128;
static constexpr int32_t ZEUS_MAX_STUDIO_CONTROLLERS = 8;
static constexpr int32_t ZEUS_STUDIO_MOUTH_CONTROLLER = 4;

// Studio Bone Controller & Motion Flags
static constexpr int ZEUS_STUDIO_X = 0x0001;
static constexpr int ZEUS_STUDIO_Y = 0x0002;
static constexpr int ZEUS_STUDIO_Z = 0x0004;
static constexpr int ZEUS_STUDIO_XR = 0x0008;
static constexpr int ZEUS_STUDIO_YR = 0x0010;
static constexpr int ZEUS_STUDIO_ZR = 0x0020;
static constexpr int ZEUS_STUDIO_TYPES = 0x7FFF;
static constexpr int ZEUS_STUDIO_RLOOP = 0x8000;

static constexpr int ZEUS_LIQUID_MASK = (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_SLIME | ZEUS_CONTENTS_LAVA);
static constexpr float ZEUS_DIST_EPSILON = 0.03125f;
static constexpr float ZEUS_MAX_TRACE_DIST = 16384.0f;
static constexpr float ZEUS_PI = 3.14159265358979323846f;

enum ZeusBspLump
{
    LUMP_ENTITIES = 0,
    LUMP_PLANES = 1,
    LUMP_TEXTURES = 2,
    LUMP_VERTEXES = 3,
    LUMP_VISIBILITY = 4,
    LUMP_NODES = 5,
    LUMP_TEXINFO = 6,
    LUMP_FACES = 7,
    LUMP_LIGHTING = 8,
    LUMP_CLIPNODES = 9,
    LUMP_LEAFS = 10,
    LUMP_MARKSURFACES = 11,
    LUMP_EDGES = 12,
    LUMP_SURFEDGES = 13,
    LUMP_MODELS = 14,
    HEADER_LUMPS = 15
};

#pragma pack(push, 1)
struct ZeusDspLump
{
    int32_t iFileOfs;
    int32_t iFileLen;
};

struct ZeusDspHeader
{
    int32_t iVersion;
    ZeusDspLump rgstLumps[HEADER_LUMPS];
};

struct ZeusDspMipTexLump
{
    int32_t iNumMipTex;
    int32_t rgiDataOfs[1];
};

struct ZeusDspMipTex
{
    char szName[16];
    uint32_t uWidth;
    uint32_t uHeight;
    uint32_t rguOffsets[4];
};
#pragma pack(pop)

// GoldSrc Leaf Contents Constants
static constexpr int32_t GOLDSRC_CONTENTS_EMPTY = -1;
static constexpr int32_t GOLDSRC_CONTENTS_SOLID = -2;
static constexpr int32_t GOLDSRC_CONTENTS_WATER = -3;
static constexpr int32_t GOLDSRC_CONTENTS_SLIME = -4;
static constexpr int32_t GOLDSRC_CONTENTS_LAVA = -5;
static constexpr int32_t GOLDSRC_CONTENTS_SKY = -6;
static constexpr int32_t GOLDSRC_CONTENTS_ORIGIN = -7;
static constexpr int32_t GOLDSRC_CONTENTS_CLIP = -8;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_0 = -9;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_90 = -10;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_180 = -11;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_270 = -12;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_UP = -13;
static constexpr int32_t GOLDSRC_CONTENTS_CURRENT_DOWN = -14;
static constexpr int32_t GOLDSRC_CONTENTS_TRANSLUCENT = -15;
static constexpr int32_t GOLDSRC_CONTENTS_LADDER = -16;

// --- Macro-Safe Scalar Helpers ---
static inline float ZeusMax(float flA, float flB)
{
    return (flA > flB) ? flA : flB;
}

static inline float ZeusMin(float flA, float flB)
{
    return (flA < flB) ? flA : flB;
}

static inline float ZeusClamp(float flVal, float flMin, float flMax)
{
    if (flVal < flMin)
    {
        return flMin;
    }

    if (flVal > flMax)
    {
        return flMax;
    }

    return flVal;
}

// --- 3D Vector & Matrix Math Helpers ---
static inline float VecDot(const float rgflA[3], const float rgflB[3])
{
    return (rgflA[0] * rgflB[0]) + (rgflA[1] * rgflB[1]) + (rgflA[2] * rgflB[2]);
}

static inline void VecCopy(const float rgflSrc[3], float rgflDst[3])
{
    rgflDst[0] = rgflSrc[0];
    rgflDst[1] = rgflSrc[1];
    rgflDst[2] = rgflSrc[2];
}

static inline void VecSub(const float rgflA[3], const float rgflB[3], float rgflOut[3])
{
    rgflOut[0] = rgflA[0] - rgflB[0];
    rgflOut[1] = rgflA[1] - rgflB[1];
    rgflOut[2] = rgflA[2] - rgflB[2];
}

static inline void VecCross(const float rgflA[3], const float rgflB[3], float rgflOut[3])
{
    rgflOut[0] = (rgflA[1] * rgflB[2]) - (rgflA[2] * rgflB[1]);
    rgflOut[1] = (rgflA[2] * rgflB[0]) - (rgflA[0] * rgflB[2]);
    rgflOut[2] = (rgflA[0] * rgflB[1]) - (rgflA[1] * rgflB[0]);
}

static inline void VecLerp(const float rgflA[3], const float rgflB[3], float flFrac, float rgflOut[3])
{
    rgflOut[0] = rgflA[0] + flFrac * (rgflB[0] - rgflA[0]);
    rgflOut[1] = rgflA[1] + flFrac * (rgflB[1] - rgflA[1]);
    rgflOut[2] = rgflA[2] + flFrac * (rgflB[2] - rgflA[2]);
}

static inline float VecNormalize(float rgflVec[3])
{
    float flLen = std::sqrt((rgflVec[0] * rgflVec[0]) + (rgflVec[1] * rgflVec[1]) + (rgflVec[2] * rgflVec[2]));
    if (flLen > 1e-6f)
    {
        float flInv = 1.0f / flLen;
        rgflVec[0] *= flInv;
        rgflVec[1] *= flInv;
        rgflVec[2] *= flInv;
    }

    return flLen;
}

static bool ProjectVectorOntoPlane(const float rgflVec[3], const float rgflNormal[3], float rgflOut[3])
{
    float flDot = VecDot(rgflVec, rgflNormal);
    rgflOut[0] = rgflVec[0] - (flDot * rgflNormal[0]);
    rgflOut[1] = rgflVec[1] - (flDot * rgflNormal[1]);
    rgflOut[2] = rgflVec[2] - (flDot * rgflNormal[2]);

    return (VecNormalize(rgflOut) > 1e-4f);
}

static float NormalizeAngle360(float flAngle)
{
    flAngle = std::fmod(flAngle, 360.0f);
    if (flAngle < 0.0f)
    {
        flAngle += 360.0f;
    }

    return flAngle;
}

static void BuildAngleBasis(const float rgflAngles[3], bool bIsBrushEntity, float rgflForward[3], float rgflRight[3], float rgflUp[3])
{
    constexpr float flDeg2Rad = ZEUS_PI / 180.0f;

    // GoldSrc brush entities invert pitch in R_RotateForEntity
    float flPitchDeg = bIsBrushEntity ? -rgflAngles[0] : rgflAngles[0];
    float flPitch = flPitchDeg * flDeg2Rad;
    float flYaw = rgflAngles[1] * flDeg2Rad;
    float flRoll = rgflAngles[2] * flDeg2Rad;

    float flSP = std::sin(flPitch);
    float flCP = std::cos(flPitch);
    float flSY = std::sin(flYaw);
    float flCY = std::cos(flYaw);
    float flSR = std::sin(flRoll);
    float flCR = std::cos(flRoll);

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

// Converts an orthonormal right-handed basis [Forward (+X), Left (+Y), Up (+Z)]
// into exact GoldSrc world-entity pev->angles (Pitch, Yaw, Roll) in [0, 360).
static void BasisToStudioAngles(
    const float rgflForward[3],
    const float rgflLeft[3],
    const float rgflUp[3],
    float rgflOutAngles[3]
)
{
    constexpr float flRad2Deg = 180.0f / ZEUS_PI;
    float flXYDist = std::sqrt((rgflForward[0] * rgflForward[0]) + (rgflForward[1] * rgflForward[1]));

    float flPitch = 0.0f;
    float flYaw = 0.0f;
    float flRoll = 0.0f;

    if (flXYDist > 0.001f)
    {
        // StudioSetUpTransform negates pev->angles[0] on world entities before AngleMatrix,
        // so +Forward[2] maps directly to positive pev->angles[0].
        flPitch = std::atan2(rgflForward[2], flXYDist) * flRad2Deg;
        flYaw = std::atan2(rgflForward[1], rgflForward[0]) * flRad2Deg;
        flRoll = std::atan2(rgflLeft[2], rgflUp[2]) * flRad2Deg;
    }
    else
    {
        // Gimbal lock: Forward points straight up (+Z) or straight down (-Z) on a vertical wall
        flPitch = (rgflForward[2] > 0.0f) ? 90.0f : 270.0f;
        flYaw = std::atan2(-rgflLeft[0], rgflLeft[1]) * flRad2Deg;
        flRoll = 0.0f;
    }

    rgflOutAngles[0] = NormalizeAngle360(flPitch);
    rgflOutAngles[1] = NormalizeAngle360(flYaw);
    rgflOutAngles[2] = NormalizeAngle360(flRoll);
}

// --- GoldSrc Studio Bone & Quaternion Math ---
static void StudioAngleMatrix(const float rgflAngles[3], float rgflMatrix[3][4])
{
    constexpr float flDeg2Rad = ZEUS_PI / 180.0f;
    float flPitch = rgflAngles[0] * flDeg2Rad;
    float flYaw = rgflAngles[1] * flDeg2Rad;
    float flRoll = rgflAngles[2] * flDeg2Rad;

    float flSP = std::sin(flPitch);
    float flCP = std::cos(flPitch);
    float flSY = std::sin(flYaw);
    float flCY = std::cos(flYaw);
    float flSR = std::sin(flRoll);
    float flCR = std::cos(flRoll);

    rgflMatrix[0][0] = flCP * flCY;
    rgflMatrix[1][0] = flCP * flSY;
    rgflMatrix[2][0] = -flSP;

    rgflMatrix[0][1] = flSR * flSP * flCY + flCR * -flSY;
    rgflMatrix[1][1] = flSR * flSP * flSY + flCR * flCY;
    rgflMatrix[2][1] = flSR * flCP;

    rgflMatrix[0][2] = flCR * flSP * flCY + -flSR * -flSY;
    rgflMatrix[1][2] = flCR * flSP * flSY + -flSR * flCY;
    rgflMatrix[2][2] = flCR * flCP;

    rgflMatrix[0][3] = 0.0f;
    rgflMatrix[1][3] = 0.0f;
    rgflMatrix[2][3] = 0.0f;
}

static void StudioAngleQuaternion(const float rgflAngles[3], float rgflQuat[4])
{
    float flHalfRoll = rgflAngles[0] * 0.5f;
    float flHalfPitch = rgflAngles[1] * 0.5f;
    float flHalfYaw = rgflAngles[2] * 0.5f;

    float flSR = std::sin(flHalfRoll);
    float flCR = std::cos(flHalfRoll);
    float flSP = std::sin(flHalfPitch);
    float flCP = std::cos(flHalfPitch);
    float flSY = std::sin(flHalfYaw);
    float flCY = std::cos(flHalfYaw);

    rgflQuat[0] = flSR * flCP * flCY - flCR * flSP * flSY;
    rgflQuat[1] = flCR * flSP * flCY + flSR * flCP * flSY;
    rgflQuat[2] = flCR * flCP * flSY - flSR * flSP * flCY;
    rgflQuat[3] = flCR * flCP * flCY + flSR * flSP * flSY;
}

static void StudioQuaternionMatrix(const float rgflQuat[4], float rgflMatrix[3][4])
{
    rgflMatrix[0][0] = 1.0f - 2.0f * rgflQuat[1] * rgflQuat[1] - 2.0f * rgflQuat[2] * rgflQuat[2];
    rgflMatrix[1][0] = 2.0f * rgflQuat[0] * rgflQuat[1] + 2.0f * rgflQuat[3] * rgflQuat[2];
    rgflMatrix[2][0] = 2.0f * rgflQuat[0] * rgflQuat[2] - 2.0f * rgflQuat[3] * rgflQuat[1];

    rgflMatrix[0][1] = 2.0f * rgflQuat[0] * rgflQuat[1] - 2.0f * rgflQuat[3] * rgflQuat[2];
    rgflMatrix[1][1] = 1.0f - 2.0f * rgflQuat[0] * rgflQuat[0] - 2.0f * rgflQuat[2] * rgflQuat[2];
    rgflMatrix[2][1] = 2.0f * rgflQuat[1] * rgflQuat[2] + 2.0f * rgflQuat[3] * rgflQuat[0];

    rgflMatrix[0][2] = 2.0f * rgflQuat[0] * rgflQuat[2] + 2.0f * rgflQuat[3] * rgflQuat[1];
    rgflMatrix[1][2] = 2.0f * rgflQuat[1] * rgflQuat[2] - 2.0f * rgflQuat[3] * rgflQuat[0];
    rgflMatrix[2][2] = 1.0f - 2.0f * rgflQuat[0] * rgflQuat[0] - 2.0f * rgflQuat[1] * rgflQuat[1];
}

static void StudioQuaternionSlerp(const float rgflP[4], float rgflQ[4], float flT, float rgflOut[4])
{
    float flA = 0.0f;
    float flB = 0.0f;

    for (int i = 0; i < 4; i++)
    {
        flA += (rgflP[i] - rgflQ[i]) * (rgflP[i] - rgflQ[i]);
        flB += (rgflP[i] + rgflQ[i]) * (rgflP[i] + rgflQ[i]);
    }

    if (flA > flB)
    {
        for (int i = 0; i < 4; i++)
        {
            rgflQ[i] = -rgflQ[i];
        }
    }

    float flCosOm = (rgflP[0] * rgflQ[0]) + (rgflP[1] * rgflQ[1]) + (rgflP[2] * rgflQ[2]) + (rgflP[3] * rgflQ[3]);

    if ((1.0f + flCosOm) > 0.00000001f)
    {
        float flSclP = 0.0f;
        float flSclQ = 0.0f;

        if ((1.0f - flCosOm) > 0.000001f)
        {
            float flOmega = std::acos(flCosOm);
            float flSinOm = std::sin(flOmega);
            flSclP = std::sin((1.0f - flT) * flOmega) / flSinOm;
            flSclQ = std::sin(flT * flOmega) / flSinOm;
        }
        else
        {
            flSclP = 1.0f - flT;
            flSclQ = flT;
        }

        for (int i = 0; i < 4; i++)
        {
            rgflOut[i] = (flSclP * rgflP[i]) + (flSclQ * rgflQ[i]);
        }
    }
    else
    {
        rgflOut[0] = -rgflP[1];
        rgflOut[1] = rgflP[0];
        rgflOut[2] = -rgflP[3];
        rgflOut[3] = rgflP[2];

        float flSclP = std::sin((1.0f - flT) * (0.5f * ZEUS_PI));
        float flSclQ = std::sin(flT * (0.5f * ZEUS_PI));

        for (int i = 0; i < 3; i++)
        {
            rgflOut[i] = (flSclP * rgflP[i]) + (flSclQ * rgflOut[i]);
        }
    }
}

static void StudioConcatTransforms(const float rgflIn1[3][4], const float rgflIn2[3][4], float rgflOut[3][4])
{
    rgflOut[0][0] = rgflIn1[0][0] * rgflIn2[0][0] + rgflIn1[0][1] * rgflIn2[1][0] + rgflIn1[0][2] * rgflIn2[2][0];
    rgflOut[0][1] = rgflIn1[0][0] * rgflIn2[0][1] + rgflIn1[0][1] * rgflIn2[1][1] + rgflIn1[0][2] * rgflIn2[2][1];
    rgflOut[0][2] = rgflIn1[0][0] * rgflIn2[0][2] + rgflIn1[0][1] * rgflIn2[1][2] + rgflIn1[0][2] * rgflIn2[2][2];
    rgflOut[0][3] = rgflIn1[0][0] * rgflIn2[0][3] + rgflIn1[0][1] * rgflIn2[1][3] + rgflIn1[0][2] * rgflIn2[2][3] + rgflIn1[0][3];

    rgflOut[1][0] = rgflIn1[1][0] * rgflIn2[0][0] + rgflIn1[1][1] * rgflIn2[1][0] + rgflIn1[1][2] * rgflIn2[2][0];
    rgflOut[1][1] = rgflIn1[1][0] * rgflIn2[0][1] + rgflIn1[1][1] * rgflIn2[1][1] + rgflIn1[1][2] * rgflIn2[2][1];
    rgflOut[1][2] = rgflIn1[1][0] * rgflIn2[0][2] + rgflIn1[1][1] * rgflIn2[1][2] + rgflIn1[1][2] * rgflIn2[2][2];
    rgflOut[1][3] = rgflIn1[1][0] * rgflIn2[0][3] + rgflIn1[1][1] * rgflIn2[1][3] + rgflIn1[1][2] * rgflIn2[2][3] + rgflIn1[1][3];

    rgflOut[2][0] = rgflIn1[2][0] * rgflIn2[0][0] + rgflIn1[2][1] * rgflIn2[1][0] + rgflIn1[2][2] * rgflIn2[2][0];
    rgflOut[2][1] = rgflIn1[2][0] * rgflIn2[0][1] + rgflIn1[2][1] * rgflIn2[1][1] + rgflIn1[2][2] * rgflIn2[2][1];
    rgflOut[2][2] = rgflIn1[2][0] * rgflIn2[0][2] + rgflIn1[2][1] * rgflIn2[1][2] + rgflIn1[2][2] * rgflIn2[2][2];
    rgflOut[2][3] = rgflIn1[2][0] * rgflIn2[0][3] + rgflIn1[2][1] * rgflIn2[1][3] + rgflIn1[2][2] * rgflIn2[2][3] + rgflIn1[2][3];
}

static void StudioPlayerBlend(const ZeusStudioSeqDesc* pSeqDesc, int* piBlend, float* pflPitch)
{
    *piBlend = static_cast<int>(*pflPitch * 3.0f);

    if (*piBlend < pSeqDesc->rgflBlendStart[0])
    {
        *pflPitch -= pSeqDesc->rgflBlendStart[0] / 3.0f;
        *piBlend = 0;
    }
    else if (*piBlend > pSeqDesc->rgflBlendEnd[0])
    {
        *pflPitch -= pSeqDesc->rgflBlendEnd[0] / 3.0f;
        *piBlend = 255;
    }
    else
    {
        if ((pSeqDesc->rgflBlendEnd[0] - pSeqDesc->rgflBlendStart[0]) < 0.1f)
        {
            *piBlend = 127;
        }
        else
        {
            *piBlend = static_cast<int>(255.0f * (static_cast<float>(*piBlend) - pSeqDesc->rgflBlendStart[0]) / (pSeqDesc->rgflBlendEnd[0] - pSeqDesc->rgflBlendStart[0]));
        }

        *pflPitch = 0.0f;
    }
}

static void StudioCalcBoneAdj(
    const ZeusStudioHeader* pStudioHdr,
    float rgflAdj[ZEUS_MAX_STUDIO_CONTROLLERS],
    const uint8_t rguController[4]
)
{
    std::memset(rgflAdj, 0, sizeof(float) * ZEUS_MAX_STUDIO_CONTROLLERS);

    if (pStudioHdr->iNumBoneControllers <= 0 || pStudioHdr->iBoneControllerIndex <= 0)
    {
        return;
    }

    const ZeusStudioBoneController* pControllers = reinterpret_cast<const ZeusStudioBoneController*>(
        reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iBoneControllerIndex
        );

    for (int i = 0; i < pStudioHdr->iNumBoneControllers; i++)
    {
        int iIdx = pControllers[i].iIndex;
        if (iIdx == ZEUS_STUDIO_MOUTH_CONTROLLER || iIdx < 0 || iIdx >= 4)
        {
            continue;
        }

        float flValue = 0.0f;
        if ((pControllers[i].iType & ZEUS_STUDIO_RLOOP) != 0)
        {
            flValue = (static_cast<float>(rguController[iIdx]) * (360.0f / 256.0f)) + pControllers[i].flStart;
        }
        else
        {
            flValue = ZeusClamp(static_cast<float>(rguController[iIdx]) / 255.0f, 0.0f, 1.0f);
            flValue = ((1.0f - flValue) * pControllers[i].flStart) + (flValue * pControllers[i].flEnd);
        }

        switch (pControllers[i].iType & ZEUS_STUDIO_TYPES)
        {
        case ZEUS_STUDIO_XR:
        case ZEUS_STUDIO_YR:
        case ZEUS_STUDIO_ZR:
        {
            if (i < ZEUS_MAX_STUDIO_CONTROLLERS)
            {
                rgflAdj[i] = flValue * (ZEUS_PI / 180.0f);
            }
            break;
        }
        case ZEUS_STUDIO_X:
        case ZEUS_STUDIO_Y:
        case ZEUS_STUDIO_Z:
        {
            if (i < ZEUS_MAX_STUDIO_CONTROLLERS)
            {
                rgflAdj[i] = flValue;
            }
            break;
        }
        }
    }
}

static void StudioCalcBoneQuaternion(
    int iFrame,
    float flS,
    const ZeusStudioBone* pBone,
    const ZeusStudioAnim* pAnim,
    const float rgflAdj[ZEUS_MAX_STUDIO_CONTROLLERS],
    float rgflQuat[4]
)
{
    float rgflAngle1[3];
    float rgflAngle2[3];

    for (int iAxis = 0; iAxis < 3; iAxis++)
    {
        if (pAnim->rguOffset[iAxis + 3] == 0)
        {
            rgflAngle2[iAxis] = rgflAngle1[iAxis] = pBone->rgflValue[iAxis + 3];
        }
        else
        {
            const ZeusStudioAnimValue* pAnimVal = reinterpret_cast<const ZeusStudioAnimValue*>(
                reinterpret_cast<const uint8_t*>(pAnim) + pAnim->rguOffset[iAxis + 3]
                );

            int iK = iFrame;
            while (pAnimVal->stNum.uTotal <= iK)
            {
                iK -= pAnimVal->stNum.uTotal;
                pAnimVal += pAnimVal->stNum.uValid + 1;
            }

            if (pAnimVal->stNum.uValid > iK)
            {
                rgflAngle1[iAxis] = static_cast<float>(pAnimVal[iK + 1].sValue);

                if (pAnimVal->stNum.uValid > (iK + 1))
                {
                    rgflAngle2[iAxis] = static_cast<float>(pAnimVal[iK + 2].sValue);
                }
                else
                {
                    if (pAnimVal->stNum.uTotal > (iK + 1))
                    {
                        rgflAngle2[iAxis] = rgflAngle1[iAxis];
                    }
                    else
                    {
                        rgflAngle2[iAxis] = static_cast<float>(pAnimVal[pAnimVal->stNum.uValid + 2].sValue);
                    }
                }
            }
            else
            {
                rgflAngle1[iAxis] = static_cast<float>(pAnimVal[pAnimVal->stNum.uValid].sValue);
                if (pAnimVal->stNum.uTotal > (iK + 1))
                {
                    rgflAngle2[iAxis] = rgflAngle1[iAxis];
                }
                else
                {
                    rgflAngle2[iAxis] = static_cast<float>(pAnimVal[pAnimVal->stNum.uValid + 2].sValue);
                }
            }

            rgflAngle1[iAxis] = pBone->rgflValue[iAxis + 3] + (rgflAngle1[iAxis] * pBone->rgflScale[iAxis + 3]);
            rgflAngle2[iAxis] = pBone->rgflValue[iAxis + 3] + (rgflAngle2[iAxis] * pBone->rgflScale[iAxis + 3]);
        }

        int iCtrl = pBone->rgiBoneController[iAxis + 3];
        if (iCtrl >= 0 && iCtrl < ZEUS_MAX_STUDIO_CONTROLLERS)
        {
            rgflAngle1[iAxis] += rgflAdj[iCtrl];
            rgflAngle2[iAxis] += rgflAdj[iCtrl];
        }
    }

    if (rgflAngle1[0] != rgflAngle2[0] || rgflAngle1[1] != rgflAngle2[1] || rgflAngle1[2] != rgflAngle2[2])
    {
        float rgflQ1[4];
        float rgflQ2[4];
        StudioAngleQuaternion(rgflAngle1, rgflQ1);
        StudioAngleQuaternion(rgflAngle2, rgflQ2);
        StudioQuaternionSlerp(rgflQ1, rgflQ2, flS, rgflQuat);
    }
    else
    {
        StudioAngleQuaternion(rgflAngle1, rgflQuat);
    }
}

static void StudioCalcBonePosition(
    int iFrame,
    float flS,
    const ZeusStudioBone* pBone,
    const ZeusStudioAnim* pAnim,
    const float rgflAdj[ZEUS_MAX_STUDIO_CONTROLLERS],
    float rgflPos[3]
)
{
    for (int iAxis = 0; iAxis < 3; iAxis++)
    {
        rgflPos[iAxis] = pBone->rgflValue[iAxis];

        if (pAnim->rguOffset[iAxis] != 0)
        {
            const ZeusStudioAnimValue* pAnimVal = reinterpret_cast<const ZeusStudioAnimValue*>(
                reinterpret_cast<const uint8_t*>(pAnim) + pAnim->rguOffset[iAxis]
                );

            int iK = iFrame;
            while (pAnimVal->stNum.uTotal <= iK)
            {
                iK -= pAnimVal->stNum.uTotal;
                pAnimVal += pAnimVal->stNum.uValid + 1;
            }

            if (pAnimVal->stNum.uValid > iK)
            {
                if (pAnimVal->stNum.uValid > (iK + 1))
                {
                    rgflPos[iAxis] += (static_cast<float>(pAnimVal[iK + 1].sValue) * (1.0f - flS) + flS * static_cast<float>(pAnimVal[iK + 2].sValue)) * pBone->rgflScale[iAxis];
                }
                else
                {
                    rgflPos[iAxis] += static_cast<float>(pAnimVal[iK + 1].sValue) * pBone->rgflScale[iAxis];
                }
            }
            else
            {
                if (pAnimVal->stNum.uTotal <= (iK + 1))
                {
                    rgflPos[iAxis] += (static_cast<float>(pAnimVal[pAnimVal->stNum.uValid].sValue) * (1.0f - flS) + flS * static_cast<float>(pAnimVal[pAnimVal->stNum.uValid + 2].sValue)) * pBone->rgflScale[iAxis];
                }
                else
                {
                    rgflPos[iAxis] += static_cast<float>(pAnimVal[pAnimVal->stNum.uValid].sValue) * pBone->rgflScale[iAxis];
                }
            }
        }

        int iCtrl = pBone->rgiBoneController[iAxis];
        if (iCtrl >= 0 && iCtrl < ZEUS_MAX_STUDIO_CONTROLLERS)
        {
            rgflPos[iAxis] += rgflAdj[iCtrl];
        }
    }
}

static void StudioCalcRotations(
    const ZeusStudioHeader* pStudioHdr,
    float rgflPos[ZEUS_MAX_STUDIO_BONES][3],
    float rgflQuat[ZEUS_MAX_STUDIO_BONES][4],
    const ZeusStudioSeqDesc* pSeqDesc,
    const ZeusStudioAnim* pAnim,
    float flF,
    const uint8_t rguController[4]
)
{
    if (flF > static_cast<float>(pSeqDesc->iNumFrames - 1))
    {
        flF = 0.0f;
    }
    else if (flF < -0.01f)
    {
        flF = -0.01f;
    }

    int iFrame = static_cast<int>(flF);
    float flS = flF - static_cast<float>(iFrame);

    float rgflAdj[ZEUS_MAX_STUDIO_CONTROLLERS];
    StudioCalcBoneAdj(pStudioHdr, rgflAdj, rguController);

    const ZeusStudioBone* pBones = reinterpret_cast<const ZeusStudioBone*>(
        reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iBoneIndex
        );

    int iNumBones = pStudioHdr->iNumBones;
    if (iNumBones > ZEUS_MAX_STUDIO_BONES)
    {
        iNumBones = ZEUS_MAX_STUDIO_BONES;
    }

    for (int i = 0; i < iNumBones; i++)
    {
        StudioCalcBoneQuaternion(iFrame, flS, &pBones[i], &pAnim[i], rgflAdj, rgflQuat[i]);
        StudioCalcBonePosition(iFrame, flS, &pBones[i], &pAnim[i], rgflAdj, rgflPos[i]);
    }

    if (pSeqDesc->iMotionBone >= 0 && pSeqDesc->iMotionBone < iNumBones)
    {
        if ((pSeqDesc->iMotionType & ZEUS_STUDIO_X) != 0)
        {
            rgflPos[pSeqDesc->iMotionBone][0] = 0.0f;
        }
        if ((pSeqDesc->iMotionType & ZEUS_STUDIO_Y) != 0)
        {
            rgflPos[pSeqDesc->iMotionBone][1] = 0.0f;
        }
        if ((pSeqDesc->iMotionType & ZEUS_STUDIO_Z) != 0)
        {
            rgflPos[pSeqDesc->iMotionBone][2] = 0.0f;
        }
    }
}

static void StudioSlerpBones(
    int iNumBones,
    float rgflQ1[ZEUS_MAX_STUDIO_BONES][4],
    float rgflPos1[ZEUS_MAX_STUDIO_BONES][3],
    float rgflQ2[ZEUS_MAX_STUDIO_BONES][4],
    const float rgflPos2[ZEUS_MAX_STUDIO_BONES][3],
    float flS
)
{
    if (flS < 0.0f)
    {
        flS = 0.0f;
    }
    else if (flS > 1.0f)
    {
        flS = 1.0f;
    }

    float flS1 = 1.0f - flS;
    for (int i = 0; i < iNumBones; i++)
    {
        float rgflQ3[4];
        StudioQuaternionSlerp(rgflQ1[i], rgflQ2[i], flS, rgflQ3);
        rgflQ1[i][0] = rgflQ3[0];
        rgflQ1[i][1] = rgflQ3[1];
        rgflQ1[i][2] = rgflQ3[2];
        rgflQ1[i][3] = rgflQ3[3];

        rgflPos1[i][0] = (rgflPos1[i][0] * flS1) + (rgflPos2[i][0] * flS);
        rgflPos1[i][1] = (rgflPos1[i][1] * flS1) + (rgflPos2[i][1] * flS);
        rgflPos1[i][2] = (rgflPos1[i][2] * flS1) + (rgflPos2[i][2] * flS);
    }
}

// ============================================================================
// LIFECYCLE & POINTER MANAGEMENT
// ============================================================================

bool ZeusTraceManager::InitializeOffsets()
{
    if (g_pStructManager == nullptr)
    {
        Zeus::AmxxLogEx("[TraceRay] Fatal: ZeusStructManager is not initialized. TraceRay disabled.");
        return false;
    }

    struct ZeusRequiredField
    {
        const char* pszStruct;
        const char* pszMember;
        int* piOutOffset;
    };

    ZeusRequiredField rgstFields[] =
    {
        { "globalvars_t", "mapname",     &this->m_stOffsets.iGlobalMapName },
        { "globalvars_t", "maxEntities", &this->m_stOffsets.iGlobalMaxEntities },
        { "entvars_t",    "classname",   &this->m_stOffsets.iEntClassName },
        { "entvars_t",    "origin",      &this->m_stOffsets.iEntOrigin },
        { "entvars_t",    "angles",      &this->m_stOffsets.iEntAngles },
        { "entvars_t",    "absmin",      &this->m_stOffsets.iEntAbsMin },
        { "entvars_t",    "absmax",      &this->m_stOffsets.iEntAbsMax },
        { "entvars_t",    "mins",        &this->m_stOffsets.iEntMins },
        { "entvars_t",    "maxs",        &this->m_stOffsets.iEntMaxs },
        { "entvars_t",    "modelindex",  &this->m_stOffsets.iEntModelIndex },
        { "entvars_t",    "model",       &this->m_stOffsets.iEntModel },
        { "entvars_t",    "solid",       &this->m_stOffsets.iEntSolid },
        { "entvars_t",    "skin",        &this->m_stOffsets.iEntSkin },
        { "entvars_t",    "sequence",    &this->m_stOffsets.iEntSequence },
        { "entvars_t",    "frame",       &this->m_stOffsets.iEntFrame },
        { "entvars_t",    "controller",  &this->m_stOffsets.iEntController },
        { "entvars_t",    "blending",    &this->m_stOffsets.iEntBlending },
        { "entvars_t",    "rendermode",  &this->m_stOffsets.iEntRenderMode },
        { "entvars_t",    "flags",       &this->m_stOffsets.iEntFlags },
        { "entvars_t",    "gamestate",   &this->m_stOffsets.iEntGameState }
    };

    for (const ZeusRequiredField& stField : rgstFields)
    {
        ZeusStructMember* pMember = g_pStructManager->GetStructMember(stField.pszStruct, stField.pszMember);
        if (pMember == nullptr)
        {
            Zeus::AmxxLogEx(
                "[TraceRay] Fatal: Missing required member '{}::{}' in struct definitions. TraceRay disabled.",
                stField.pszStruct,
                stField.pszMember
            );
            return false;
        }

        *(stField.piOutOffset) = pMember->m_iOffset;
    }

    return true;
}

ZeusTraceManager* ZeusTraceManager::Create()
{
    ZeusTraceManager* pManager = new ZeusTraceManager();
    if (!pManager->InitializeOffsets())
    {
        delete pManager;
        return nullptr;
    }

    return pManager;
}

void ZeusTraceManager::Destroy(ZeusTraceManager*& pManager)
{
    if (pManager != nullptr)
    {
        delete pManager;
        pManager = nullptr;
    }
}

void ZeusTraceManager::DeleteTrace(ZeusTraceResult*& pTrace)
{
    if (pTrace != nullptr)
    {
        delete pTrace;
        pTrace = nullptr;
    }
}

ZeusTraceManager::~ZeusTraceManager()
{
    this->ClearMapData();
    this->m_mapEntityBounds.clear();
}

void ZeusTraceManager::ClearAllTraces()
{
    for (auto& stPair : this->m_mapTraces)
    {
        ZeusTraceManager::DeleteTrace(stPair.second);
    }

    this->m_mapTraces.clear();
    this->m_cNextHandle = 1;
}

void ZeusTraceManager::ClearStudioCache()
{
    for (int i = 0; i < ZEUS_STUDIO_CACHESIZE; i++)
    {
        this->m_rgstStudioCache[i] = ZeusStudioCacheEntry();
    }

    this->m_iStudioCacheCurrent = 0;
}

void ZeusTraceManager::ClearMapData()
{
    this->ClearAllTraces();
    this->ClearStudioCache();
    this->m_mapSeqGroupBuffers.clear();

    this->m_vecVertices.clear();
    this->m_vecEdges.clear();
    this->m_vecSurfEdges.clear();
    this->m_vecPlanes.clear();
    this->m_vecNodes.clear();
    this->m_vecClipNodes.clear();
    this->m_vecLeafs.clear();
    this->m_vecModels.clear();
    this->m_vecFaces.clear();
    this->m_vecTexInfos.clear();
    this->m_vecTextureNames.clear();

    this->m_bBspLoaded = false;
    this->m_strLoadedMap.clear();
}

// ============================================================================
// CUSTOM POINT-ENTITY BOUNDS PARSER
// ============================================================================

bool ZeusTraceManager::LoadEntityBounds(const std::string& strBaseDir)
{
    this->m_mapEntityBounds.clear();

    std::string rgStrDirs[] =
    {
        strBaseDir + "/entity_bounds/all",
        strBaseDir + "/entity_bounds/" + g_strZeusModName
    };

    for (const std::string& strDir : rgStrDirs)
    {
        fs::path pathDir(strDir);
        pathDir.make_preferred();

        if (!fs::exists(pathDir) || !fs::is_directory(pathDir))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(pathDir))
        {
            if (stEntry.path().extension() == ".json")
            {
                this->ParseBoundsFile(stEntry.path().string());
            }
        }
    }

    if (!this->m_mapEntityBounds.empty())
    {
        Zeus::AmxxLogEx("[TraceRay] Loaded custom bounds for {} point-entity classes.", this->m_mapEntityBounds.size());
    }

    return !this->m_mapEntityBounds.empty();
}

bool ZeusTraceManager::ParseBoundsFile(const std::string& strFilePath)
{
    ZeusJson jData;
    if (!jData.Open(strFilePath))
    {
        jData.Close();
        return false;
    }

    if (jData.IsDiscarded() || !jData.IsObject())
    {
        jData.Close();
        return false;
    }

    for (const auto& stItem : jData.Items())
    {
        const ZeusJson& jEntry = stItem.value();
        if (!jEntry.IsObject())
        {
            continue;
        }

        if (!jEntry.Contains("mins") || !jEntry["mins"].IsArray() || jEntry["mins"].Size() < 3)
        {
            continue;
        }

        if (!jEntry.Contains("maxs") || !jEntry["maxs"].IsArray() || jEntry["maxs"].Size() < 3)
        {
            continue;
        }

        ZeusEntityBounds stBounds;
        for (int i = 0; i < 3; i++)
        {
            stBounds.rgflMins[i] = static_cast<float>(jEntry["mins"][i].GetFloat(0.0));
            stBounds.rgflMaxs[i] = static_cast<float>(jEntry["maxs"][i].GetFloat(0.0));
        }

        this->m_mapEntityBounds[stItem.key()] = stBounds;
    }

    jData.Close();
    return true;
}

// ============================================================================
// GOLDSRC BSP V30 LOADER
// ============================================================================

template <typename T>
void ZeusTraceManager::CopyBspLump(const uint8_t* pBuffer, int iFileLength, int iFileOfs, int iFileLen, std::vector<T>& vecOut)
{
    if (iFileOfs > 0 && iFileLen > 0 && (iFileOfs + iFileLen) <= iFileLength)
    {
        size_t uCount = static_cast<size_t>(iFileLen) / sizeof(T);
        vecOut.resize(uCount);
        memcpy(vecOut.data(), pBuffer + iFileOfs, uCount * sizeof(T));
    }
}

bool ZeusTraceManager::LoadBspData()
{
    if (gpGlobals == nullptr)
    {
        return false;
    }

    string_t iMapName = this->ReadGlobalVar<string_t>(this->m_stOffsets.iGlobalMapName);
    if (iMapName == 0)
    {
        return false;
    }

    const char* pszMapName = STRING(iMapName);
    if (pszMapName == nullptr || pszMapName[0] == '\0')
    {
        return false;
    }

    if (this->m_bBspLoaded && this->m_strLoadedMap == pszMapName)
    {
        return true;
    }

    this->ClearMapData();

    std::string strBspPath = std::string("maps/") + pszMapName + ".bsp";
    int iFileLength = 0;
    byte* pBuffer = g_engfuncs.pfnLoadFileForMe(const_cast<char*>(strBspPath.c_str()), &iFileLength);

    if (pBuffer == nullptr || iFileLength < static_cast<int>(sizeof(ZeusDspHeader)))
    {
        if (pBuffer != nullptr)
        {
            g_engfuncs.pfnFreeFile(pBuffer);
            pBuffer = nullptr;
        }

        Zeus::AmxxLogEx("[TraceRay] Warning: Failed to load BSP file '{}'.", strBspPath);
        return false;
    }

    const ZeusDspHeader* pHeader = reinterpret_cast<const ZeusDspHeader*>(pBuffer);
    if (pHeader->iVersion != ZEUS_BSP_VERSION)
    {
        g_engfuncs.pfnFreeFile(pBuffer);
        pBuffer = nullptr;

        Zeus::AmxxLogEx("[TraceRay] Warning: Unsupported BSP version {} in '{}'.", pHeader->iVersion, strBspPath);
        return false;
    }

    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_VERTEXES].iFileOfs, pHeader->rgstLumps[LUMP_VERTEXES].iFileLen, this->m_vecVertices);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_EDGES].iFileOfs, pHeader->rgstLumps[LUMP_EDGES].iFileLen, this->m_vecEdges);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_SURFEDGES].iFileOfs, pHeader->rgstLumps[LUMP_SURFEDGES].iFileLen, this->m_vecSurfEdges);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_PLANES].iFileOfs, pHeader->rgstLumps[LUMP_PLANES].iFileLen, this->m_vecPlanes);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_NODES].iFileOfs, pHeader->rgstLumps[LUMP_NODES].iFileLen, this->m_vecNodes);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_CLIPNODES].iFileOfs, pHeader->rgstLumps[LUMP_CLIPNODES].iFileLen, this->m_vecClipNodes);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_LEAFS].iFileOfs, pHeader->rgstLumps[LUMP_LEAFS].iFileLen, this->m_vecLeafs);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_MODELS].iFileOfs, pHeader->rgstLumps[LUMP_MODELS].iFileLen, this->m_vecModels);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_FACES].iFileOfs, pHeader->rgstLumps[LUMP_FACES].iFileLen, this->m_vecFaces);
    this->CopyBspLump(pBuffer, iFileLength, pHeader->rgstLumps[LUMP_TEXINFO].iFileOfs, pHeader->rgstLumps[LUMP_TEXINFO].iFileLen, this->m_vecTexInfos);

    int32_t iTexOfs = pHeader->rgstLumps[LUMP_TEXTURES].iFileOfs;
    int32_t iTexLen = pHeader->rgstLumps[LUMP_TEXTURES].iFileLen;

    if (iTexOfs > 0 && iTexLen >= static_cast<int32_t>(sizeof(ZeusDspMipTexLump)) && (iTexOfs + iTexLen) <= iFileLength)
    {
        const ZeusDspMipTexLump* pTexLump = reinterpret_cast<const ZeusDspMipTexLump*>(pBuffer + iTexOfs);
        int32_t iMaxTableEntries = (iTexLen - static_cast<int32_t>(sizeof(int32_t))) / static_cast<int32_t>(sizeof(int32_t));

        if (pTexLump->iNumMipTex > 0 && pTexLump->iNumMipTex <= iMaxTableEntries)
        {
            this->m_vecTextureNames.resize(pTexLump->iNumMipTex);

            for (int32_t i = 0; i < pTexLump->iNumMipTex; i++)
            {
                int32_t iMipOfs = pTexLump->rgiDataOfs[i];
                if (iMipOfs >= 0 && (iTexOfs + iMipOfs + static_cast<int32_t>(sizeof(ZeusDspMipTex))) <= iFileLength)
                {
                    const ZeusDspMipTex* pMip = reinterpret_cast<const ZeusDspMipTex*>(pBuffer + iTexOfs + iMipOfs);
                    char szSafeName[17] = { 0 };
                    std::memcpy(szSafeName, pMip->szName, 16);
                    this->m_vecTextureNames[i] = szSafeName;
                }
            }
        }
    }

    g_engfuncs.pfnFreeFile(pBuffer);
    pBuffer = nullptr;

    this->m_bBspLoaded = true;
    this->m_strLoadedMap = pszMapName;

    Zeus::AmxxLogEx(
        "[TraceRay] Parsed '{}' natively ({} planes, {} nodes, {} submodels).",
        strBspPath,
        this->m_vecPlanes.size(),
        this->m_vecNodes.size(),
        this->m_vecModels.size()
    );

    return true;
}

// ============================================================================
// CONTENTS & RECURSIVE BSP HULL CHECK (With Full Underwater Traversal)
// ============================================================================

int ZeusTraceManager::MapGoldSrcContentsToMask(int iLeafContents) const
{
    switch (iLeafContents)
    {
        case GOLDSRC_CONTENTS_SOLID:
        {
            return ZEUS_CONTENTS_SOLID;
        }
        case GOLDSRC_CONTENTS_WATER:
        {
            return ZEUS_CONTENTS_WATER;
        }
        case GOLDSRC_CONTENTS_SLIME:
        {
            return ZEUS_CONTENTS_SLIME;
        }
        case GOLDSRC_CONTENTS_LAVA:
        {
            return ZEUS_CONTENTS_LAVA;
        }
        case GOLDSRC_CONTENTS_SKY:
        {
            return ZEUS_CONTENTS_SKY;
        }
        case GOLDSRC_CONTENTS_CLIP:
        {
            return ZEUS_CONTENTS_PLAYERCLIP;
        }
        case GOLDSRC_CONTENTS_CURRENT_0:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_0);
        }
        case GOLDSRC_CONTENTS_CURRENT_90:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_90);
        }
        case GOLDSRC_CONTENTS_CURRENT_180:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_180);
        }
        case GOLDSRC_CONTENTS_CURRENT_270:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_270);
        }
        case GOLDSRC_CONTENTS_CURRENT_UP:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_UP);
        }
        case GOLDSRC_CONTENTS_CURRENT_DOWN:
        {
            return (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_CURRENT_DOWN);
        }
        case GOLDSRC_CONTENTS_TRANSLUCENT:
        {
            return ZEUS_CONTENTS_WINDOW;
        }
        case GOLDSRC_CONTENTS_LADDER:
        {
            return ZEUS_CONTENTS_LADDER;
        }
        case GOLDSRC_CONTENTS_EMPTY:
        case GOLDSRC_CONTENTS_ORIGIN:
        default:
        {
            return ZEUS_CONTENTS_EMPTY;
        }
    }
}

int ZeusTraceManager::HullPointContents(int iNum, bool bUseClipNodes, const float rgflPoint[3]) const
{
    while (iNum >= 0)
    {
        int32_t iPlaneNum = -1;
        int16_t sChild0 = -1;
        int16_t sChild1 = -1;

        if (bUseClipNodes)
        {
            if (iNum >= static_cast<int>(this->m_vecClipNodes.size()))
            {
                return ZEUS_CONTENTS_EMPTY;
            }

            iPlaneNum = this->m_vecClipNodes[iNum].iPlaneNum;
            sChild0 = this->m_vecClipNodes[iNum].rgsChildren[0];
            sChild1 = this->m_vecClipNodes[iNum].rgsChildren[1];
        }
        else
        {
            if (iNum >= static_cast<int>(this->m_vecNodes.size()))
            {
                return ZEUS_CONTENTS_EMPTY;
            }

            iPlaneNum = this->m_vecNodes[iNum].iPlaneNum;
            sChild0 = this->m_vecNodes[iNum].rgsChildren[0];
            sChild1 = this->m_vecNodes[iNum].rgsChildren[1];
        }

        if (iPlaneNum < 0 || iPlaneNum >= static_cast<int32_t>(this->m_vecPlanes.size()))
        {
            return ZEUS_CONTENTS_EMPTY;
        }

        const ZeusBspPlane& stPlane = this->m_vecPlanes[iPlaneNum];
        float flDiff = (stPlane.iType < 3)
            ? (rgflPoint[stPlane.iType] - stPlane.flDist)
            : (VecDot(stPlane.rgflNormal, rgflPoint) - stPlane.flDist);

        iNum = (flDiff < 0.0f) ? sChild1 : sChild0;
    }

    int iRawContents = iNum;
    if (!bUseClipNodes)
    {
        int iLeafIndex = ~iNum;
        if (iLeafIndex >= 0 && iLeafIndex < static_cast<int>(this->m_vecLeafs.size()))
        {
            iRawContents = this->m_vecLeafs[iLeafIndex].iContents;
        }
        else
        {
            iRawContents = GOLDSRC_CONTENTS_EMPTY;
        }
    }

    return this->MapGoldSrcContentsToMask(iRawContents);
}

bool ZeusTraceManager::RecursiveHullCheck(
    int iRootNode,
    int iNum,
    bool bUseClipNodes,
    float flP1Frac,
    float flP2Frac,
    const float rgflP1[3],
    const float rgflP2[3],
    int iMask,
    bool bStartedInLiquid,
    ZeusTraceResult& stTrace
)
{
    int iLiquidMask = (iMask & ZEUS_LIQUID_MASK);
    int iSolidMask = (iMask & ~ZEUS_LIQUID_MASK);

    // Base Case: Leaf reached
    if (iNum < 0)
    {
        int iRawContents = iNum;

        if (!bUseClipNodes)
        {
            int iLeafIndex = ~iNum;
            if (iLeafIndex >= 0 && iLeafIndex < static_cast<int>(this->m_vecLeafs.size()))
            {
                iRawContents = this->m_vecLeafs[iLeafIndex].iContents;
            }
            else
            {
                iRawContents = GOLDSRC_CONTENTS_EMPTY;
            }
        }

        int iConvertedMask = this->MapGoldSrcContentsToMask(iRawContents);

        if ((iConvertedMask & ZEUS_LIQUID_MASK) != 0)
        {
            stTrace.bInWater = true;
        }

        // Case 1: Ray started underwater and has not exited the starting liquid yet
        if (bStartedInLiquid && !stTrace.bExitedLiquid)
        {
            // Still swimming inside water/slime/lava: passable!
            if ((iConvertedMask & iLiquidMask) != 0)
            {
                stTrace.bAllSolid = false;
                return true;
            }

            // Hit an actual solid (underwater wall, floor, glass, grate, sky) inside the water
            if ((iConvertedMask & iSolidMask) != 0)
            {
                stTrace.iContents = iConvertedMask;
                return false;
            }

            // Crossed the water surface out into air (empty/non-liquid leaf):
            // Stop at the water surface plane so aiming up at the water surface hits the water texture!
            stTrace.bExitedLiquid = true;
            stTrace.bInOpen = true;
            stTrace.iContents = (stTrace.iStartLiquidContents != ZEUS_CONTENTS_EMPTY)
                ? stTrace.iStartLiquidContents
                : ZEUS_CONTENTS_WATER;
            return false;
        }

        // Case 2: Standard traversal (started outside liquid, or already exited liquid)
        if ((iConvertedMask & iMask) == 0)
        {
            stTrace.bAllSolid = false;

            if (iRawContents == GOLDSRC_CONTENTS_EMPTY)
            {
                stTrace.bInOpen = true;
            }

            return true;
        }

        // Blocking leaf reached: if we haven't left solid yet, mark startsolid and keep going
        stTrace.iContents = iConvertedMask;

        if (stTrace.bAllSolid)
        {
            stTrace.bStartSolid = true;
            return true;
        }

        return false;
    }

    int32_t iPlaneNum = -1;
    int16_t sChild0 = -1;
    int16_t sChild1 = -1;

    if (bUseClipNodes)
    {
        if (iNum >= static_cast<int>(this->m_vecClipNodes.size()))
        {
            stTrace.bAllSolid = false;
            stTrace.bInOpen = true;
            return true;
        }

        iPlaneNum = this->m_vecClipNodes[iNum].iPlaneNum;
        sChild0 = this->m_vecClipNodes[iNum].rgsChildren[0];
        sChild1 = this->m_vecClipNodes[iNum].rgsChildren[1];
    }
    else
    {
        if (iNum >= static_cast<int>(this->m_vecNodes.size()))
        {
            stTrace.bAllSolid = false;
            stTrace.bInOpen = true;
            return true;
        }

        iPlaneNum = this->m_vecNodes[iNum].iPlaneNum;
        sChild0 = this->m_vecNodes[iNum].rgsChildren[0];
        sChild1 = this->m_vecNodes[iNum].rgsChildren[1];
    }

    if (iPlaneNum < 0 || iPlaneNum >= static_cast<int32_t>(this->m_vecPlanes.size()))
    {
        return true;
    }

    const ZeusBspPlane& stPlane = this->m_vecPlanes[iPlaneNum];

    float flT1 = 0.0f;
    float flT2 = 0.0f;

    if (stPlane.iType < 3)
    {
        flT1 = rgflP1[stPlane.iType] - stPlane.flDist;
        flT2 = rgflP2[stPlane.iType] - stPlane.flDist;
    }
    else
    {
        flT1 = VecDot(stPlane.rgflNormal, rgflP1) - stPlane.flDist;
        flT2 = VecDot(stPlane.rgflNormal, rgflP2) - stPlane.flDist;
    }

    if (flT1 >= 0.0f && flT2 >= 0.0f)
    {
        return this->RecursiveHullCheck(iRootNode, sChild0, bUseClipNodes, flP1Frac, flP2Frac, rgflP1, rgflP2, iMask, bStartedInLiquid, stTrace);
    }

    if (flT1 < 0.0f && flT2 < 0.0f)
    {
        return this->RecursiveHullCheck(iRootNode, sChild1, bUseClipNodes, flP1Frac, flP2Frac, rgflP1, rgflP2, iMask, bStartedInLiquid, stTrace);
    }

    // Ray crosses the splitting plane: put crosspoint ZEUS_DIST_EPSILON on the near side
    int iSide = (flT1 < 0.0f) ? 1 : 0;
    float flFrac = (iSide != 0)
        ? ((flT1 + ZEUS_DIST_EPSILON) / (flT1 - flT2))
        : ((flT1 - ZEUS_DIST_EPSILON) / (flT1 - flT2));

    if (std::isnan(flFrac) || flFrac < 0.0f)
    {
        flFrac = 0.0f;
    }
    else if (flFrac > 1.0f)
    {
        flFrac = 1.0f;
    }

    float flMidFrac = flP1Frac + (flP2Frac - flP1Frac) * flFrac;
    float rgflMid[3];
    VecLerp(rgflP1, rgflP2, flFrac, rgflMid);

    int16_t sNearChild = (iSide == 0) ? sChild0 : sChild1;
    int16_t sFarChild = (iSide == 0) ? sChild1 : sChild0;

    // 1. Traverse near side first
    if (!this->RecursiveHullCheck(iRootNode, sNearChild, bUseClipNodes, flP1Frac, flMidFrac, rgflP1, rgflMid, iMask, bStartedInLiquid, stTrace))
    {
        return false;
    }

    // 2. Traverse far side
    if (this->RecursiveHullCheck(iRootNode, sFarChild, bUseClipNodes, flMidFrac, flP2Frac, rgflMid, rgflP2, iMask, bStartedInLiquid, stTrace))
    {
        return true;
    }

    // 3. First transition node whose far side blocked records the exact impact plane
    if (!stTrace.bImpactRecorded)
    {
        stTrace.bImpactRecorded = true;
        stTrace.iHitNodeNum = bUseClipNodes ? -1 : iNum;
        stTrace.iHitPlaneNum = iPlaneNum;

        if (iSide == 0)
        {
            VecCopy(stPlane.rgflNormal, stTrace.rgflPlaneNormal);
            stTrace.flPlaneDist = stPlane.flDist;
        }
        else
        {
            stTrace.rgflPlaneNormal[0] = -stPlane.rgflNormal[0];
            stTrace.rgflPlaneNormal[1] = -stPlane.rgflNormal[1];
            stTrace.rgflPlaneNormal[2] = -stPlane.rgflNormal[2];
            stTrace.flPlaneDist = -stPlane.flDist;
        }

        // Back out if rgflMid ended up inside blocking solid (skip backup on liquid-to-air exit plane)
        if (!stTrace.bExitedLiquid)
        {
            int iBlockMask = bStartedInLiquid ? iSolidMask : iMask;
            while ((this->HullPointContents(iRootNode, bUseClipNodes, rgflMid) & iBlockMask) != 0)
            {
                flFrac -= 0.1f;

                if (std::isnan(flFrac) || flFrac < 0.0f)
                {
                    stTrace.flFraction = flMidFrac;
                    VecCopy(rgflMid, stTrace.rgflEndPos);
                    return false;
                }

                flMidFrac = flP1Frac + (flP2Frac - flP1Frac) * flFrac;
                VecLerp(rgflP1, rgflP2, flFrac, rgflMid);
            }
        }

        stTrace.flFraction = flMidFrac;
        VecCopy(rgflMid, stTrace.rgflEndPos);
    }

    return false;
}

bool ZeusTraceManager::IsPointInsideFace(const ZeusBspFace& stFace, const ZeusBspPlane& stPlane, const float rgflPoint[3]) const
{
    if (stFace.sNumEdges < 3)
    {
        return false;
    }

    int32_t iFirstEdge = stFace.iFirstEdge;
    if (iFirstEdge < 0 || (iFirstEdge + stFace.sNumEdges) > static_cast<int32_t>(this->m_vecSurfEdges.size()))
    {
        return false;
    }

    float rgflFaceNormal[3];
    if (stFace.sSide != 0)
    {
        rgflFaceNormal[0] = -stPlane.rgflNormal[0];
        rgflFaceNormal[1] = -stPlane.rgflNormal[1];
        rgflFaceNormal[2] = -stPlane.rgflNormal[2];
    }
    else
    {
        VecCopy(stPlane.rgflNormal, rgflFaceNormal);
    }

    for (int16_t sEdgeIdx = 0; sEdgeIdx < stFace.sNumEdges; sEdgeIdx++)
    {
        int32_t iSurfEdge = this->m_vecSurfEdges[iFirstEdge + sEdgeIdx];
        int32_t iAbsEdge = std::abs(iSurfEdge);

        if (iAbsEdge >= static_cast<int32_t>(this->m_vecEdges.size()))
        {
            return false;
        }

        const ZeusBspEdge& stEdge = this->m_vecEdges[iAbsEdge];
        uint16_t uV0 = (iSurfEdge >= 0) ? stEdge.rguV[0] : stEdge.rguV[1];
        uint16_t uV1 = (iSurfEdge >= 0) ? stEdge.rguV[1] : stEdge.rguV[0];

        if (uV0 >= this->m_vecVertices.size() || uV1 >= this->m_vecVertices.size())
        {
            return false;
        }

        const float* pflV0 = this->m_vecVertices[uV0].rgflPoint;
        const float* pflV1 = this->m_vecVertices[uV1].rgflPoint;

        float rgflEdgeVec[3];
        float rgflToPoint[3];
        float rgflCross[3];

        VecSub(pflV1, pflV0, rgflEdgeVec);
        VecSub(rgflPoint, pflV0, rgflToPoint);
        VecCross(rgflEdgeVec, rgflToPoint, rgflCross);

        float flSign = VecDot(rgflCross, rgflFaceNormal);

        // Clockwise winding in GoldSrc: interior points yield negative or near-zero cross product dot normal
        if (flSign > 0.5f)
        {
            return false;
        }
    }

    return true;
}

int ZeusTraceManager::ResolveHitFace(int iModelIndex, int iNodeNum, int iPlaneNum, const float rgflLocalHitPos[3], std::string& strOutTexture) const
{
    strOutTexture.clear();

    if (iModelIndex < 0 || iModelIndex >= static_cast<int>(this->m_vecModels.size()))
    {
        return -1;
    }

    auto fnGetFaceTex = [&](const ZeusBspFace& stFace) -> std::string
        {
            if (stFace.sTexInfo >= 0 && stFace.sTexInfo < static_cast<int16_t>(this->m_vecTexInfos.size()))
            {
                int32_t iMipIdx = this->m_vecTexInfos[stFace.sTexInfo].iMipTex;
                if (iMipIdx >= 0 && iMipIdx < static_cast<int32_t>(this->m_vecTextureNames.size()))
                {
                    return this->m_vecTextureNames[iMipIdx];
                }
            }

            return "";
        };

    int iFallbackFace = -1;

    // 1. Check faces attached directly to the hit BSP node
    if (iNodeNum >= 0 && iNodeNum < static_cast<int>(this->m_vecNodes.size()))
    {
        const ZeusBspNode& stNode = this->m_vecNodes[iNodeNum];
        uint32_t uEndFace = static_cast<uint32_t>(stNode.uFirstFace) + static_cast<uint32_t>(stNode.uNumFaces);

        for (uint32_t uFaceIdx = stNode.uFirstFace; uFaceIdx < uEndFace && uFaceIdx < this->m_vecFaces.size(); uFaceIdx++)
        {
            const ZeusBspFace& stFace = this->m_vecFaces[uFaceIdx];
            if (iFallbackFace == -1)
            {
                iFallbackFace = static_cast<int>(uFaceIdx);
            }

            if (stFace.sPlaneNum >= 0 && stFace.sPlaneNum < static_cast<int16_t>(this->m_vecPlanes.size()))
            {
                if (this->IsPointInsideFace(stFace, this->m_vecPlanes[stFace.sPlaneNum], rgflLocalHitPos))
                {
                    strOutTexture = fnGetFaceTex(stFace);
                    return static_cast<int>(uFaceIdx);
                }
            }
        }

        if (iFallbackFace >= 0)
        {
            strOutTexture = fnGetFaceTex(this->m_vecFaces[iFallbackFace]);
            return iFallbackFace;
        }
    }

    // 2. Fallback across the submodel's faces matching iPlaneNum (handles axial split nodes with 0 faces)
    if (iPlaneNum >= 0 && iPlaneNum < static_cast<int>(this->m_vecPlanes.size()))
    {
        const ZeusBspModel& stModel = this->m_vecModels[iModelIndex];
        int32_t iEndFace = stModel.iFirstFace + stModel.iNumFaces;

        for (int32_t i = stModel.iFirstFace; i < iEndFace && i < static_cast<int32_t>(this->m_vecFaces.size()); i++)
        {
            const ZeusBspFace& stFace = this->m_vecFaces[i];
            if (stFace.sPlaneNum == iPlaneNum)
            {
                if (iFallbackFace == -1)
                {
                    iFallbackFace = i;
                }

                if (this->IsPointInsideFace(stFace, this->m_vecPlanes[iPlaneNum], rgflLocalHitPos))
                {
                    strOutTexture = fnGetFaceTex(stFace);
                    return i;
                }
            }
        }

        if (iFallbackFace >= 0)
        {
            strOutTexture = fnGetFaceTex(this->m_vecFaces[iFallbackFace]);
            return iFallbackFace;
        }
    }

    return -1;
}

// ============================================================================
// SUBMODEL (ROTATED BRUSH & VOLUMETRIC WATER) INTERSECTION
// ============================================================================

bool ZeusTraceManager::TraceSubModel(
    int iModelIndex,
    const float rgflOrigin[3],
    const float rgflAngles[3],
    const float rgflStart[3],
    const float rgflEnd[3],
    int iMask,
    int iVolumetricContents,
    ZeusTraceResult& stTrace
)
{
    if (!this->m_bBspLoaded || iModelIndex < 0 || iModelIndex >= static_cast<int>(this->m_vecModels.size()))
    {
        return false;
    }

    float rgflLocalStart[3];
    float rgflLocalEnd[3];
    float rgflForward[3];
    float rgflRight[3];
    float rgflUp[3];

    bool bHasRotation = (rgflAngles[0] != 0.0f || rgflAngles[1] != 0.0f || rgflAngles[2] != 0.0f);

    if (bHasRotation)
    {
        BuildAngleBasis(rgflAngles, true, rgflForward, rgflRight, rgflUp);

        float rgflDeltaStart[3];
        float rgflDeltaEnd[3];
        VecSub(rgflStart, rgflOrigin, rgflDeltaStart);
        VecSub(rgflEnd, rgflOrigin, rgflDeltaEnd);

        rgflLocalStart[0] = VecDot(rgflDeltaStart, rgflForward);
        rgflLocalStart[1] = -VecDot(rgflDeltaStart, rgflRight);
        rgflLocalStart[2] = VecDot(rgflDeltaStart, rgflUp);

        rgflLocalEnd[0] = VecDot(rgflDeltaEnd, rgflForward);
        rgflLocalEnd[1] = -VecDot(rgflDeltaEnd, rgflRight);
        rgflLocalEnd[2] = VecDot(rgflDeltaEnd, rgflUp);
    }
    else
    {
        VecSub(rgflStart, rgflOrigin, rgflLocalStart);
        VecSub(rgflEnd, rgflOrigin, rgflLocalEnd);
    }

    stTrace = ZeusTraceResult();
    stTrace.bAllSolid = true;
    stTrace.flFraction = 1.0f;
    VecCopy(rgflLocalEnd, stTrace.rgflEndPos);

    int iHeadNode0 = this->m_vecModels[iModelIndex].rgiHeadNode[0];
    int iStartContents = this->HullPointContents(iHeadNode0, false, rgflLocalStart);

    // Handle volumetric brush entities (such as func_water where pev->skin == CONTENTS_WATER)
    if (iVolumetricContents != ZEUS_CONTENTS_EMPTY)
    {
        bool bPointInsideVol = (iStartContents != ZEUS_CONTENTS_EMPTY);

        if (bPointInsideVol)
        {
            if ((iVolumetricContents & ZEUS_LIQUID_MASK) != 0)
            {
                stTrace.bInWater = true;
            }

            // If caller did not request this volumetric content mask, skip it completely
            if ((iMask & iVolumetricContents) == 0)
            {
                stTrace.bAllSolid = false;
                return false;
            }

            // Starting inside a func_water brush: only register a hit when exiting the water surface
            stTrace.iStartLiquidContents = iVolumetricContents;
            int iVolTraceMask = (ZEUS_CONTENTS_SOLID | iVolumetricContents);
            this->RecursiveHullCheck(iHeadNode0, iHeadNode0, false, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iVolTraceMask, true, stTrace);

            if (!stTrace.bExitedLiquid)
            {
                // Remained inside the water volume for the entire segment; let underwater walls/entities win
                stTrace.bAllSolid = false;
                stTrace.bStartSolid = false;
                stTrace.flFraction = 1.0f;
                return false;
            }

            stTrace.iContents = iVolumetricContents;
        }
        else
        {
            // Starting outside the volumetric brush: hit its outer surface if requested in iMask
            int iVolTraceMask = (ZEUS_CONTENTS_SOLID | iVolumetricContents);
            this->RecursiveHullCheck(iHeadNode0, iHeadNode0, false, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iVolTraceMask, false, stTrace);

            if (stTrace.bAllSolid)
            {
                stTrace.bAllSolid = false;
                return false;
            }

            if (stTrace.flFraction < 1.0f && (iVolumetricContents & ZEUS_LIQUID_MASK) != 0)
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
        bool bStartedInLiquid = ((iStartContents & (iMask & ZEUS_LIQUID_MASK)) != 0);
        if (bStartedInLiquid)
        {
            stTrace.bInWater = true;
            stTrace.iStartLiquidContents = (iStartContents & ZEUS_LIQUID_MASK);
        }

        this->RecursiveHullCheck(iHeadNode0, iHeadNode0, false, 0.0f, 1.0f, rgflLocalStart, rgflLocalEnd, iMask, bStartedInLiquid, stTrace);

        if (stTrace.bAllSolid)
        {
            stTrace.bStartSolid = true;
            stTrace.flFraction = 0.0f;
            VecCopy(rgflLocalStart, stTrace.rgflEndPos);
        }
    }

    if (stTrace.bStartSolid || stTrace.flFraction < 1.0f)
    {
        // Resolve exact BSP face and texture while stTrace.rgflEndPos is still in local model coordinates
        stTrace.iHitModelIndex = iModelIndex;
        VecCopy(rgflAngles, stTrace.rgflHitEntityAngles);
        stTrace.iHitFaceNum = this->ResolveHitFace(
            iModelIndex,
            stTrace.iHitNodeNum,
            stTrace.iHitPlaneNum,
            stTrace.rgflEndPos,
            stTrace.strHitTexture
        );

        // Convert impact point back to world coordinates (matches SV_ClipMoveToEntity)
        if (stTrace.flFraction != 1.0f)
        {
            VecLerp(rgflStart, rgflEnd, stTrace.flFraction, stTrace.rgflEndPos);

            if (bHasRotation)
            {
                float rgflLocalNorm[3];
                VecCopy(stTrace.rgflPlaneNormal, rgflLocalNorm);

                stTrace.rgflPlaneNormal[0] = (rgflForward[0] * rgflLocalNorm[0]) - (rgflRight[0] * rgflLocalNorm[1]) + (rgflUp[0] * rgflLocalNorm[2]);
                stTrace.rgflPlaneNormal[1] = (rgflForward[1] * rgflLocalNorm[0]) - (rgflRight[1] * rgflLocalNorm[1]) + (rgflUp[1] * rgflLocalNorm[2]);
                stTrace.rgflPlaneNormal[2] = (rgflForward[2] * rgflLocalNorm[0]) - (rgflRight[2] * rgflLocalNorm[1]) + (rgflUp[2] * rgflLocalNorm[2]);
            }

            stTrace.flPlaneDist = VecDot(stTrace.rgflEndPos, stTrace.rgflPlaneNormal);
        }
        else
        {
            VecCopy(rgflEnd, stTrace.rgflEndPos);
        }

        return true;
    }

    return false;
}

bool ZeusTraceManager::TraceAABB(
    const float rgflMins[3],
    const float rgflMaxs[3],
    const float rgflStart[3],
    const float rgflEnd[3],
    ZeusTraceResult& stTrace
)
{
    stTrace = ZeusTraceResult();

    // Check if ray starts inside the AABB
    if (rgflStart[0] >= rgflMins[0] && rgflStart[0] <= rgflMaxs[0] &&
        rgflStart[1] >= rgflMins[1] && rgflStart[1] <= rgflMaxs[1] &&
        rgflStart[2] >= rgflMins[2] && rgflStart[2] <= rgflMaxs[2])
    {
        stTrace.bStartSolid = true;
        stTrace.bAllSolid = (rgflEnd[0] >= rgflMins[0] && rgflEnd[0] <= rgflMaxs[0] &&
            rgflEnd[1] >= rgflMins[1] && rgflEnd[1] <= rgflMaxs[1] &&
            rgflEnd[2] >= rgflMins[2] && rgflEnd[2] <= rgflMaxs[2]);
        stTrace.flFraction = 0.0f;
        VecCopy(rgflStart, stTrace.rgflEndPos);
        return true;
    }

    float flTMin = 0.0f;
    float flTMax = 1.0f;
    int iHitAxis = -1;
    float flHitSign = 0.0f;

    for (int iAxis = 0; iAxis < 3; iAxis++)
    {
        float flDir = rgflEnd[iAxis] - rgflStart[iAxis];

        if (std::abs(flDir) < 1e-6f)
        {
            if (rgflStart[iAxis] < rgflMins[iAxis] || rgflStart[iAxis] > rgflMaxs[iAxis])
            {
                return false;
            }
        }
        else
        {
            float flInvDir = 1.0f / flDir;
            float flT1 = (rgflMins[iAxis] - rgflStart[iAxis]) * flInvDir;
            float flT2 = (rgflMaxs[iAxis] - rgflStart[iAxis]) * flInvDir;
            float flSign = -1.0f;

            if (flT1 > flT2)
            {
                std::swap(flT1, flT2);
                flSign = 1.0f;
            }

            if (flT1 > flTMin)
            {
                flTMin = flT1;
                iHitAxis = iAxis;
                flHitSign = flSign;
            }

            if (flT2 < flTMax)
            {
                flTMax = flT2;
            }

            if (flTMin > flTMax)
            {
                return false;
            }
        }
    }

    if (iHitAxis >= 0 && flTMin >= 0.0f && flTMin <= 1.0f)
    {
        stTrace.flFraction = flTMin;
        VecLerp(rgflStart, rgflEnd, flTMin, stTrace.rgflEndPos);
        stTrace.rgflPlaneNormal[0] = 0.0f;
        stTrace.rgflPlaneNormal[1] = 0.0f;
        stTrace.rgflPlaneNormal[2] = 0.0f;
        stTrace.rgflPlaneNormal[iHitAxis] = flHitSign;
        stTrace.flPlaneDist = VecDot(stTrace.rgflEndPos, stTrace.rgflPlaneNormal);
        return true;
    }

    return false;
}

// ============================================================================
// STUDIO MODEL HITBOX TRACING (Mod_HullForStudio / SV_HullForStudioModel Parity)
// ============================================================================

const ZeusStudioHeader* ZeusTraceManager::GetStudioHeader(edict_t* pEdict) const
{
    if (pEdict == nullptr || g_engfuncs.pfnGetModelPtr == nullptr)
    {
        return nullptr;
    }

    int iModelIndex = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntModelIndex);
    if (iModelIndex <= 0)
    {
        return nullptr;
    }

    const void* pRawModel = g_engfuncs.pfnGetModelPtr(pEdict);
    if (pRawModel == nullptr)
    {
        return nullptr;
    }

    const ZeusStudioHeader* pHdr = reinterpret_cast<const ZeusStudioHeader*>(pRawModel);
    if (pHdr->iIdent != ZEUS_STUDIO_HEADER_ID || pHdr->iVersion != ZEUS_STUDIO_VERSION)
    {
        return nullptr;
    }

    if (pHdr->iLength < static_cast<int32_t>(sizeof(ZeusStudioHeader)) ||
        pHdr->iNumBones <= 0 || pHdr->iNumBones > ZEUS_MAX_STUDIO_BONES ||
        pHdr->iBoneIndex <= 0 || pHdr->iHitboxIndex <= 0)
    {
        return nullptr;
    }

    return pHdr;
}

const uint8_t* ZeusTraceManager::GetStudioAnimData(
    const ZeusStudioHeader* pStudioHdr,
    const char* pszModelName,
    const ZeusStudioSeqDesc* pSeqDesc
)
{
    if (pSeqDesc->iSeqGroup == 0)
    {
        return reinterpret_cast<const uint8_t*>(pStudioHdr) + pSeqDesc->iAnimIndex;
    }

    if (pszModelName == nullptr || pszModelName[0] == '\0')
    {
        return nullptr;
    }

    // Build external sub-animation filename: "models/player/gordon/gordon01.mdl"
    std::string strBasePath(pszModelName);
    size_t uDotPos = strBasePath.find_last_of('.');
    if (uDotPos != std::string::npos)
    {
        strBasePath = strBasePath.substr(0, uDotPos);
    }

    std::string strSubFile = std::format("{}{:02d}.mdl", strBasePath, pSeqDesc->iSeqGroup);
    auto it = this->m_mapSeqGroupBuffers.find(strSubFile);
    if (it == this->m_mapSeqGroupBuffers.end())
    {
        int iFileLen = 0;
        byte* pBuf = g_engfuncs.pfnLoadFileForMe(const_cast<char*>(strSubFile.c_str()), &iFileLen);
        if (pBuf == nullptr || iFileLen <= 0)
        {
            if (pBuf != nullptr)
            {
                g_engfuncs.pfnFreeFile(pBuf);
            }

            return nullptr;
        }

        std::vector<uint8_t> vecBytes(pBuf, pBuf + iFileLen);
        g_engfuncs.pfnFreeFile(pBuf);

        auto insPair = this->m_mapSeqGroupBuffers.emplace(strSubFile, std::move(vecBytes));
        it = insPair.first;
    }

    if (pSeqDesc->iAnimIndex < 0 || static_cast<size_t>(pSeqDesc->iAnimIndex) >= it->second.size())
    {
        return nullptr;
    }

    return it->second.data() + pSeqDesc->iAnimIndex;
}

const std::vector<ZeusStudioHitboxHull>* ZeusTraceManager::BuildStudioHitboxes(
    edict_t* pEdict,
    const ZeusStudioHeader* pStudioHdr,
    const float rgflSize[3]
)
{
    int iSequence = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntSequence);
    if (iSequence < 0 || iSequence >= pStudioHdr->iNumSeq)
    {
        iSequence = 0;
    }

    const ZeusStudioSeqDesc* pSeqDescs = reinterpret_cast<const ZeusStudioSeqDesc*>(
        reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iSeqIndex
        );
    const ZeusStudioSeqDesc* pSeqDesc = &pSeqDescs[iSequence];

    float flFrame = this->ReadEntVar<float>(pEdict, this->m_stOffsets.iEntFrame);
    float rgflAngles[3];
    float rgflOrigin[3];
    uint8_t rguController[4];
    uint8_t rguBlending[2];

    this->ReadEntVector(pEdict, this->m_stOffsets.iEntAngles, rgflAngles);
    this->ReadEntVector(pEdict, this->m_stOffsets.iEntOrigin, rgflOrigin);
    this->ReadEntBytes(pEdict, this->m_stOffsets.iEntController, rguController, 4);
    this->ReadEntBytes(pEdict, this->m_stOffsets.iEntBlending, rguBlending, 2);

    // Apply SV_StudioPlayerBlend for clients/bots (matches sv_world.c)
    int iEntFlags = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntFlags);
    if ((iEntFlags & (FL_CLIENT | FL_FAKECLIENT)) != 0)
    {
        int iBlend = 0;
        StudioPlayerBlend(pSeqDesc, &iBlend, &rgflAngles[0]);

        rguController[0] = rguController[1] = 0x7F;
        rguController[2] = rguController[3] = 0x7F;
        rguBlending[0] = static_cast<uint8_t>(iBlend);
        rguBlending[1] = 0;
    }

    bool bSkipShield = (this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntGameState) == 1);

    // Check 16-entry hitbox cache (matches Mod_CheckStudioCache in mod_studio.c)
    for (int i = 0; i < ZEUS_STUDIO_CACHESIZE; i++)
    {
        const ZeusStudioCacheEntry& stCached = this->m_rgstStudioCache[(this->m_iStudioCacheCurrent - i) & ZEUS_STUDIO_CACHEMASK];
        if (stCached.pStudioHdr != pStudioHdr ||
            stCached.flFrame != flFrame ||
            stCached.iSequence != iSequence ||
            stCached.bSkipShield != bSkipShield)
        {
            continue;
        }

        if (stCached.rgflAngles[0] != rgflAngles[0] || stCached.rgflAngles[1] != rgflAngles[1] || stCached.rgflAngles[2] != rgflAngles[2] ||
            stCached.rgflOrigin[0] != rgflOrigin[0] || stCached.rgflOrigin[1] != rgflOrigin[1] || stCached.rgflOrigin[2] != rgflOrigin[2] ||
            stCached.rgflSize[0] != rgflSize[0] || stCached.rgflSize[1] != rgflSize[1] || stCached.rgflSize[2] != rgflSize[2])
        {
            continue;
        }

        if (std::memcmp(stCached.rguController, rguController, 4) != 0 ||
            std::memcmp(stCached.rguBlending, rguBlending, 2) != 0)
        {
            continue;
        }

        return &stCached.vecHitboxes;
    }

    string_t iModelStr = this->ReadEntVar<string_t>(pEdict, this->m_stOffsets.iEntModel);
    const char* pszModelName = (iModelStr != 0) ? STRING(iModelStr) : nullptr;
    const ZeusStudioAnim* pAnim = reinterpret_cast<const ZeusStudioAnim*>(
        this->GetStudioAnimData(pStudioHdr, pszModelName, pSeqDesc)
        );

    if (pAnim == nullptr)
    {
        return nullptr;
    }

    int iNumBones = pStudioHdr->iNumBones;
    if (iNumBones > ZEUS_MAX_STUDIO_BONES)
    {
        iNumBones = ZEUS_MAX_STUDIO_BONES;
    }

    float flAnimFrame = 0.0f;
    if (pSeqDesc->iNumFrames > 1)
    {
        flAnimFrame = (flFrame * static_cast<float>(pSeqDesc->iNumFrames - 1)) / 256.0f;
    }

    static float s_rgflPos[ZEUS_MAX_STUDIO_BONES][3];
    static float s_rgflQuat[ZEUS_MAX_STUDIO_BONES][4];
    static float s_rgflPos2[ZEUS_MAX_STUDIO_BONES][3];
    static float s_rgflQuat2[ZEUS_MAX_STUDIO_BONES][4];
    static float s_rgflPos3[ZEUS_MAX_STUDIO_BONES][3];
    static float s_rgflQuat3[ZEUS_MAX_STUDIO_BONES][4];
    static float s_rgflPos4[ZEUS_MAX_STUDIO_BONES][3];
    static float s_rgflQuat4[ZEUS_MAX_STUDIO_BONES][4];
    static float s_rgflStudioBones[ZEUS_MAX_STUDIO_BONES][3][4];

    StudioCalcRotations(pStudioHdr, s_rgflPos, s_rgflQuat, pSeqDesc, pAnim, flAnimFrame, rguController);

    if (pSeqDesc->iNumBlends > 1)
    {
        pAnim += iNumBones;
        StudioCalcRotations(pStudioHdr, s_rgflPos2, s_rgflQuat2, pSeqDesc, pAnim, flAnimFrame, rguController);

        float flBlend0 = static_cast<float>(rguBlending[0]) / 255.0f;
        StudioSlerpBones(iNumBones, s_rgflQuat, s_rgflPos, s_rgflQuat2, s_rgflPos2, flBlend0);

        if (pSeqDesc->iNumBlends == 4)
        {
            pAnim += iNumBones;
            StudioCalcRotations(pStudioHdr, s_rgflPos3, s_rgflQuat3, pSeqDesc, pAnim, flAnimFrame, rguController);

            pAnim += iNumBones;
            StudioCalcRotations(pStudioHdr, s_rgflPos4, s_rgflQuat4, pSeqDesc, pAnim, flAnimFrame, rguController);

            StudioSlerpBones(iNumBones, s_rgflQuat3, s_rgflPos3, s_rgflQuat4, s_rgflPos4, flBlend0);

            float flBlend1 = static_cast<float>(rguBlending[1]) / 255.0f;
            StudioSlerpBones(iNumBones, s_rgflQuat, s_rgflPos, s_rgflQuat3, s_rgflPos3, flBlend1);
        }
    }

    // GoldSrc studio transform negates pitch before AngleMatrix
    float rgflTransformAngles[3] = { -rgflAngles[0], rgflAngles[1], rgflAngles[2] };
    float rgflStudioTransform[3][4];
    StudioAngleMatrix(rgflTransformAngles, rgflStudioTransform);
    rgflStudioTransform[0][3] = rgflOrigin[0];
    rgflStudioTransform[1][3] = rgflOrigin[1];
    rgflStudioTransform[2][3] = rgflOrigin[2];

    const ZeusStudioBone* pBones = reinterpret_cast<const ZeusStudioBone*>(
        reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iBoneIndex
        );

    for (int i = 0; i < iNumBones; i++)
    {
        float rgflBoneMatrix[3][4];
        StudioQuaternionMatrix(s_rgflQuat[i], rgflBoneMatrix);
        rgflBoneMatrix[0][3] = s_rgflPos[i][0];
        rgflBoneMatrix[1][3] = s_rgflPos[i][1];
        rgflBoneMatrix[2][3] = s_rgflPos[i][2];

        int iParent = pBones[i].iParent;
        if (iParent < 0 || iParent >= i)
        {
            StudioConcatTransforms(rgflStudioTransform, rgflBoneMatrix, s_rgflStudioBones[i]);
        }
        else
        {
            StudioConcatTransforms(s_rgflStudioBones[iParent], rgflBoneMatrix, s_rgflStudioBones[i]);
        }
    }

    // Build 6 oriented hull planes per hitbox (exact Mod_SetStudioHullPlane parity)
    this->m_iStudioCacheCurrent = (this->m_iStudioCacheCurrent + 1) & ZEUS_STUDIO_CACHEMASK;
    ZeusStudioCacheEntry& stNewEntry = this->m_rgstStudioCache[this->m_iStudioCacheCurrent];
    stNewEntry.pStudioHdr = pStudioHdr;
    stNewEntry.flFrame = flFrame;
    stNewEntry.iSequence = iSequence;
    VecCopy(rgflAngles, stNewEntry.rgflAngles);
    VecCopy(rgflOrigin, stNewEntry.rgflOrigin);
    VecCopy(rgflSize, stNewEntry.rgflSize);
    std::memcpy(stNewEntry.rguController, rguController, 4);
    std::memcpy(stNewEntry.rguBlending, rguBlending, 2);
    stNewEntry.bSkipShield = bSkipShield;
    stNewEntry.vecHitboxes.clear();
    stNewEntry.vecHitboxes.reserve(pStudioHdr->iNumHitboxes);

    const ZeusStudioBBox* pHitboxes = reinterpret_cast<const ZeusStudioBBox*>(
        reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iHitboxIndex
        );

    auto fnSetPlane = [&](ZeusStudioPlane& stPlane, int iPlaneNum, int iBone, int iAxis, float flOffset)
        {
            stPlane.rgflNormal[0] = s_rgflStudioBones[iBone][0][iAxis];
            stPlane.rgflNormal[1] = s_rgflStudioBones[iBone][1][iAxis];
            stPlane.rgflNormal[2] = s_rgflStudioBones[iBone][2][iAxis];

            stPlane.flDist = (stPlane.rgflNormal[0] * s_rgflStudioBones[iBone][0][3]) +
                (stPlane.rgflNormal[1] * s_rgflStudioBones[iBone][1][3]) +
                (stPlane.rgflNormal[2] * s_rgflStudioBones[iBone][2][3]) +
                flOffset;

            float flSizePad = (std::abs(stPlane.rgflNormal[0]) * rgflSize[0]) +
                (std::abs(stPlane.rgflNormal[1]) * rgflSize[1]) +
                (std::abs(stPlane.rgflNormal[2]) * rgflSize[2]);

            if ((iPlaneNum & 1) != 0)
            {
                stPlane.flDist -= flSizePad;
            }
            else
            {
                stPlane.flDist += flSizePad;
            }
        };

    for (int i = 0; i < pStudioHdr->iNumHitboxes; i++)
    {
        if (bSkipShield && i == 21)
        {
            continue;
        }

        int iBone = pHitboxes[i].iBone;
        if (iBone < 0 || iBone >= iNumBones)
        {
            continue;
        }

        ZeusStudioHitboxHull stHull;
        stHull.iGroup = pHitboxes[i].iGroup;
        stHull.iHitboxIndex = i;
        stHull.iBone = iBone;

        fnSetPlane(stHull.rgstPlanes[0], 0, iBone, 0, pHitboxes[i].rgflBbMax[0]);
        fnSetPlane(stHull.rgstPlanes[1], 1, iBone, 0, pHitboxes[i].rgflBbMin[0]);
        fnSetPlane(stHull.rgstPlanes[2], 2, iBone, 1, pHitboxes[i].rgflBbMax[1]);
        fnSetPlane(stHull.rgstPlanes[3], 3, iBone, 1, pHitboxes[i].rgflBbMin[1]);
        fnSetPlane(stHull.rgstPlanes[4], 4, iBone, 2, pHitboxes[i].rgflBbMax[2]);
        fnSetPlane(stHull.rgstPlanes[5], 5, iBone, 2, pHitboxes[i].rgflBbMin[2]);

        stNewEntry.vecHitboxes.push_back(stHull);
    }

    return &stNewEntry.vecHitboxes;
}

bool ZeusTraceManager::TraceSingleStudioHitbox(
    const ZeusStudioHitboxHull& stHitbox,
    const float rgflStart[3],
    const float rgflEnd[3],
    ZeusTraceResult& stTrace
) const
{
    stTrace = ZeusTraceResult();

    float flTNear = -1.0f;
    float flTFar = 1.0f;
    bool bStartOutside = false;
    bool bEndOutside = false;
    float rgflHitNormal[3] = { 0.0f, 0.0f, 1.0f };
    float flHitDist = 0.0f;

    // 6-plane convex OBB intersection matching PM_RecursiveHullCheck on box_clipnodes16
    for (int iAxis = 0; iAxis < 3; iAxis++)
    {
        const ZeusStudioPlane& stMaxPlane = stHitbox.rgstPlanes[iAxis * 2 + 0];
        const ZeusStudioPlane& stMinPlane = stHitbox.rgstPlanes[iAxis * 2 + 1];

        // Plane 2*axis+0: outside if > stMaxPlane.flDist
        float flD1Max = VecDot(stMaxPlane.rgflNormal, rgflStart) - stMaxPlane.flDist;
        float flD2Max = VecDot(stMaxPlane.rgflNormal, rgflEnd) - stMaxPlane.flDist;

        if (flD1Max > 0.0f)
        {
            bStartOutside = true;
        }
        if (flD2Max > 0.0f)
        {
            bEndOutside = true;
        }

        if (flD1Max > 0.0f && flD2Max > 0.0f)
        {
            return false;
        }

        if (flD1Max > 0.0f && flD2Max <= 0.0f)
        {
            float flFrac = (flD1Max - ZEUS_DIST_EPSILON) / (flD1Max - flD2Max);
            flFrac = ZeusClamp(flFrac, 0.0f, 1.0f);

            if (flFrac > flTNear)
            {
                flTNear = flFrac;
                VecCopy(stMaxPlane.rgflNormal, rgflHitNormal);
                flHitDist = stMaxPlane.flDist;
            }
        }
        else if (flD1Max <= 0.0f && flD2Max > 0.0f)
        {
            float flFrac = (flD1Max + ZEUS_DIST_EPSILON) / (flD1Max - flD2Max);
            flFrac = ZeusClamp(flFrac, 0.0f, 1.0f);

            if (flFrac < flTFar)
            {
                flTFar = flFrac;
            }
        }

        // Plane 2*axis+1: outside if < stMinPlane.flDist (inward normal is +bone_axis)
        float flD1Min = stMinPlane.flDist - VecDot(stMinPlane.rgflNormal, rgflStart);
        float flD2Min = stMinPlane.flDist - VecDot(stMinPlane.rgflNormal, rgflEnd);

        if (flD1Min > 0.0f)
        {
            bStartOutside = true;
        }
        if (flD2Min > 0.0f)
        {
            bEndOutside = true;
        }

        if (flD1Min > 0.0f && flD2Min > 0.0f)
        {
            return false;
        }

        if (flD1Min > 0.0f && flD2Min <= 0.0f)
        {
            float flFrac = (flD1Min - ZEUS_DIST_EPSILON) / (flD1Min - flD2Min);
            flFrac = ZeusClamp(flFrac, 0.0f, 1.0f);

            if (flFrac > flTNear)
            {
                flTNear = flFrac;
                rgflHitNormal[0] = -stMinPlane.rgflNormal[0];
                rgflHitNormal[1] = -stMinPlane.rgflNormal[1];
                rgflHitNormal[2] = -stMinPlane.rgflNormal[2];
                flHitDist = -stMinPlane.flDist;
            }
        }
        else if (flD1Min <= 0.0f && flD2Min > 0.0f)
        {
            float flFrac = (flD1Min + ZEUS_DIST_EPSILON) / (flD1Min - flD2Min);
            flFrac = ZeusClamp(flFrac, 0.0f, 1.0f);

            if (flFrac < flTFar)
            {
                flTFar = flFrac;
            }
        }

        if (flTNear > flTFar)
        {
            return false;
        }
    }

    if (!bStartOutside)
    {
        stTrace.bStartSolid = true;
        stTrace.bAllSolid = !bEndOutside;
        stTrace.flFraction = 0.0f;
        VecCopy(rgflStart, stTrace.rgflEndPos);
        stTrace.iHitGroup = stHitbox.iGroup;
        stTrace.iHitBox = stHitbox.iHitboxIndex;
        stTrace.iHitBone = stHitbox.iBone;
        return true;
    }

    if (flTNear >= 0.0f && flTNear <= 1.0f && flTNear <= flTFar)
    {
        stTrace.flFraction = flTNear;
        VecLerp(rgflStart, rgflEnd, flTNear, stTrace.rgflEndPos);
        VecCopy(rgflHitNormal, stTrace.rgflPlaneNormal);
        stTrace.flPlaneDist = flHitDist;
        stTrace.iHitGroup = stHitbox.iGroup;
        stTrace.iHitBox = stHitbox.iHitboxIndex;
        stTrace.iHitBone = stHitbox.iBone;
        return true;
    }

    return false;
}

bool ZeusTraceManager::TraceStudioModel(
    edict_t* pEdict,
    const ZeusStudioHeader* pStudioHdr,
    const float rgflStart[3],
    const float rgflEnd[3],
    ZeusTraceResult& stTrace
)
{
    float rgflSize[3] = { 0.0f, 0.0f, 0.0f };
    int iEntFlags = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntFlags);

    // Handle sv_clienttrace padding for players/bots (matches SV_HullForStudioModel)
    if ((iEntFlags & (FL_CLIENT | FL_FAKECLIENT)) != 0)
    {
        if (this->m_pCvarClientTrace == nullptr && g_engfuncs.pfnCVarGetPointer != nullptr)
        {
            this->m_pCvarClientTrace = g_engfuncs.pfnCVarGetPointer("sv_clienttrace");
        }

        float flClientTrace = (this->m_pCvarClientTrace != nullptr) ? this->m_pCvarClientTrace->value : 1.0f;
        if (flClientTrace == 0.0f)
        {
            return false;
        }

        float flScale = flClientTrace * 0.5f;
        rgflSize[0] = flScale;
        rgflSize[1] = flScale;
        rgflSize[2] = flScale;
    }

    // Broadphase bounding box check around entity origin using sequence + header bounds
    int iSeq = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntSequence);
    if (iSeq < 0 || iSeq >= pStudioHdr->iNumSeq)
    {
        iSeq = 0;
    }

    float rgflEntMins[3];
    float rgflEntMaxs[3];
    float rgflEntOrigin[3];
    this->ReadEntVector(pEdict, this->m_stOffsets.iEntMins, rgflEntMins);
    this->ReadEntVector(pEdict, this->m_stOffsets.iEntMaxs, rgflEntMaxs);
    this->ReadEntVector(pEdict, this->m_stOffsets.iEntOrigin, rgflEntOrigin);

    float flBroadRadius = 64.0f;
    if (pStudioHdr->iSeqIndex > 0 && pStudioHdr->iNumSeq > 0)
    {
        const ZeusStudioSeqDesc* pSeqDescs = reinterpret_cast<const ZeusStudioSeqDesc*>(
            reinterpret_cast<const uint8_t*>(pStudioHdr) + pStudioHdr->iSeqIndex
            );
        const ZeusStudioSeqDesc& stSeq = pSeqDescs[iSeq];

        for (int iAxis = 0; iAxis < 3; iAxis++)
        {
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(stSeq.rgflBbMin[iAxis]));
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(stSeq.rgflBbMax[iAxis]));
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(pStudioHdr->rgflBbMin[iAxis]));
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(pStudioHdr->rgflBbMax[iAxis]));
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(rgflEntMins[iAxis]));
            flBroadRadius = ZeusMax(flBroadRadius, std::abs(rgflEntMaxs[iAxis]));
        }
    }

    flBroadRadius += rgflSize[0] + 16.0f;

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
    if (!this->TraceAABB(rgflBroadMins, rgflBroadMaxs, rgflStart, rgflEnd, stBroadTrace))
    {
        return false;
    }

    const std::vector<ZeusStudioHitboxHull>* pHitboxes = this->BuildStudioHitboxes(pEdict, pStudioHdr, rgflSize);
    if (pHitboxes == nullptr || pHitboxes->empty())
    {
        return false;
    }

    bool bAnyHit = false;
    stTrace = ZeusTraceResult();
    stTrace.flFraction = 1.0f;
    VecCopy(rgflEnd, stTrace.rgflEndPos);

    for (size_t uIdx = 0; uIdx < pHitboxes->size(); uIdx++)
    {
        ZeusTraceResult stBoxTrace;
        if (!this->TraceSingleStudioHitbox((*pHitboxes)[uIdx], rgflStart, rgflEnd, stBoxTrace))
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
    }

    return bAnyHit;
}

// ============================================================================
// MASTER TRACE EXECUTION
// ============================================================================

cell ZeusTraceManager::ExecuteTraceRay(
    AMX* hPlugin,
    const float rgflStart[3],
    const float rgflVec[3],
    int iFlags,
    ZeusRayType eRayType,
    const std::string& strFilterCallback,
    cell cData,
    ZeusTraceType eTraceType
)
{
    if (!this->m_bBspLoaded)
    {
        this->LoadBspData();
    }

    float rgflEnd[3];

    if (eRayType == RayType_Infinite)
    {
        float flLen = std::sqrt((rgflVec[0] * rgflVec[0]) + (rgflVec[1] * rgflVec[1]) + (rgflVec[2] * rgflVec[2]));
        if (flLen > 1e-6f)
        {
            float flScale = ZEUS_MAX_TRACE_DIST / flLen;
            rgflEnd[0] = rgflStart[0] + (rgflVec[0] * flScale);
            rgflEnd[1] = rgflStart[1] + (rgflVec[1] * flScale);
            rgflEnd[2] = rgflStart[2] + (rgflVec[2] * flScale);
        }
        else
        {
            VecCopy(rgflStart, rgflEnd);
        }
    }
    else if (eRayType == RayType_Angles)
    {
        float rgflForward[3];
        float rgflRight[3];
        float rgflUp[3];
        BuildAngleBasis(rgflVec, false, rgflForward, rgflRight, rgflUp);

        rgflEnd[0] = rgflStart[0] + (rgflForward[0] * ZEUS_MAX_TRACE_DIST);
        rgflEnd[1] = rgflStart[1] + (rgflForward[1] * ZEUS_MAX_TRACE_DIST);
        rgflEnd[2] = rgflStart[2] + (rgflForward[2] * ZEUS_MAX_TRACE_DIST);
    }
    else
    {
        VecCopy(rgflVec, rgflEnd);
    }

    ZeusTraceResult* pBestResult = new ZeusTraceResult();
    pBestResult->flFraction = 1.0f;
    VecCopy(rgflEnd, pBestResult->rgflEndPos);
    bool bBestIsNonSolid = false;
    bool bPassedAnyLiquid = false;

    // 1. Trace Worldspawn (Model 0) unless TRACE_ENTITIES_ONLY
    if (eTraceType != TRACE_ENTITIES_ONLY && this->m_bBspLoaded)
    {
        float rgflZero[3] = { 0.0f, 0.0f, 0.0f };
        ZeusTraceResult stWorldTrace;

        bool bWorldHit = this->TraceSubModel(0, rgflZero, rgflZero, rgflStart, rgflEnd, iFlags, ZEUS_CONTENTS_EMPTY, stWorldTrace);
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

        int iMaxEntities = this->ReadGlobalVar<int>(this->m_stOffsets.iGlobalMaxEntities);

        for (int iEnt = 1; iEnt <= iMaxEntities; iEnt++)
        {
            edict_t* pEdict = INDEXENT2(iEnt);
            if (pEdict == nullptr || pEdict->free != 0)
            {
                continue;
            }

            int iSolid = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntSolid);
            int iEntFlags = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntFlags);

            bool bIsNonSolidOrTrigger = (iSolid == SOLID_NOT || iSolid == SOLID_TRIGGER);
            if (eTraceType == TRACE_SOLIDS_ONLY && bIsNonSolidOrTrigger)
            {
                continue;
            }

            // Monster / Client mask filtering (matches ignore_monsters / CONTENTS_MONSTER)
            if ((iEntFlags & (FL_MONSTER | FL_CLIENT | FL_FAKECLIENT)) != 0)
            {
                if ((iFlags & (ZEUS_CONTENTS_MONSTER | ZEUS_CONTENTS_HITBOX)) == 0)
                {
                    continue;
                }
            }

            ZeusTraceResult stEntTrace;
            bool bCandidateHit = false;

            string_t iModelStr = this->ReadEntVar<string_t>(pEdict, this->m_stOffsets.iEntModel);
            const char* pszModel = (iModelStr != 0) ? STRING(iModelStr) : nullptr;

            float rgflEntOrigin[3];
            this->ReadEntVector(pEdict, this->m_stOffsets.iEntOrigin, rgflEntOrigin);

            // Case A: Brush submodel ("*1", "*2", etc.)
            if (pszModel != nullptr && pszModel[0] == '*')
            {
                int iRenderMode = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntRenderMode);

                // Translucent / alpha-tested brush filtering (matches SV_ClipToEntity ignoretrans)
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

                int iSubModelIdx = std::atoi(pszModel + 1);
                if (iSubModelIdx > 0 && iSubModelIdx < static_cast<int>(this->m_vecModels.size()))
                {
                    const ZeusBspModel& stSubModel = this->m_vecModels[iSubModelIdx];

                    float rgflEntAngles[3];
                    float rgflEntAbsMin[3];
                    float rgflEntAbsMax[3];
                    this->ReadEntVector(pEdict, this->m_stOffsets.iEntAngles, rgflEntAngles);
                    this->ReadEntVector(pEdict, this->m_stOffsets.iEntAbsMin, rgflEntAbsMin);
                    this->ReadEntVector(pEdict, this->m_stOffsets.iEntAbsMax, rgflEntAbsMax);

                    // Build tight world-space broadphase AABB even if brush has no ORIGIN brush or is unlinked
                    float rgflBroadMins[3];
                    float rgflBroadMaxs[3];

                    bool bRotated = (rgflEntAngles[0] != 0.0f || rgflEntAngles[1] != 0.0f || rgflEntAngles[2] != 0.0f);
                    if (bRotated)
                    {
                        float flMaxExtent = 0.0f;
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            flMaxExtent = ZeusMax(flMaxExtent, std::abs(stSubModel.rgflMins[iAxis]));
                            flMaxExtent = ZeusMax(flMaxExtent, std::abs(stSubModel.rgflMaxs[iAxis]));
                        }

                        float flRadius = flMaxExtent * 1.75f;
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = rgflEntOrigin[iAxis] - flRadius;
                            rgflBroadMaxs[iAxis] = rgflEntOrigin[iAxis] + flRadius;
                        }
                    }
                    else
                    {
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = rgflEntOrigin[iAxis] + stSubModel.rgflMins[iAxis] - 1.0f;
                            rgflBroadMaxs[iAxis] = rgflEntOrigin[iAxis] + stSubModel.rgflMaxs[iAxis] + 1.0f;
                        }
                    }

                    if (rgflEntAbsMin[0] != 0.0f || rgflEntAbsMin[1] != 0.0f || rgflEntAbsMin[2] != 0.0f ||
                        rgflEntAbsMax[0] != 0.0f || rgflEntAbsMax[1] != 0.0f || rgflEntAbsMax[2] != 0.0f)
                    {
                        for (int iAxis = 0; iAxis < 3; iAxis++)
                        {
                            rgflBroadMins[iAxis] = ZeusMin(rgflBroadMins[iAxis], rgflEntAbsMin[iAxis] - 1.0f);
                            rgflBroadMaxs[iAxis] = ZeusMax(rgflBroadMaxs[iAxis], rgflEntAbsMax[iAxis] + 1.0f);
                        }
                    }

                    ZeusTraceResult stBroadTrace;
                    if (!this->TraceAABB(rgflBroadMins, rgflBroadMaxs, rgflStart, rgflEnd, stBroadTrace))
                    {
                        continue;
                    }

                    if (stBroadTrace.flFraction > pBestResult->flFraction && !stBroadTrace.bStartSolid && !pBestResult->bStartSolid)
                    {
                        continue;
                    }

                    int iSkin = this->ReadEntVar<int>(pEdict, this->m_stOffsets.iEntSkin);

                    // Volumetric brush entity (e.g., func_water with skin == CONTENTS_WATER, func_ladder with skin == CONTENTS_LADDER)
                    if (iSolid == SOLID_NOT && iSkin < GOLDSRC_CONTENTS_EMPTY)
                    {
                        int iVolMask = this->MapGoldSrcContentsToMask(iSkin);
                        bCandidateHit = this->TraceSubModel(
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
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
                        bCandidateHit = this->TraceSubModel(
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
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
                        bCandidateHit = this->TraceSubModel(
                            iSubModelIdx,
                            rgflEntOrigin,
                            rgflEntAngles,
                            rgflStart,
                            rgflEnd,
                            iFlags,
                            ZEUS_CONTENTS_EMPTY,
                            stEntTrace
                        );
                    }
                }
            }
            // Case B: Studio model entity (".mdl") or Bounding-box / Point entity
            else
            {
                bool bTracedHitboxes = false;

                if ((iFlags & ZEUS_CONTENTS_HITBOX) != 0)
                {
                    const ZeusStudioHeader* pStudioHdr = this->GetStudioHeader(pEdict);
                    if (pStudioHdr != nullptr && pStudioHdr->iNumHitboxes > 0)
                    {
                        // Check sv_clienttrace == 0.0 fallback for players
                        bool bClientTraceDisabled = false;
                        if ((iEntFlags & (FL_CLIENT | FL_FAKECLIENT)) != 0)
                        {
                            if (this->m_pCvarClientTrace == nullptr && g_engfuncs.pfnCVarGetPointer != nullptr)
                            {
                                this->m_pCvarClientTrace = g_engfuncs.pfnCVarGetPointer("sv_clienttrace");
                            }

                            if (this->m_pCvarClientTrace != nullptr && this->m_pCvarClientTrace->value == 0.0f)
                            {
                                bClientTraceDisabled = true;
                            }
                        }

                        if (!bClientTraceDisabled)
                        {
                            bTracedHitboxes = true;
                            bCandidateHit = this->TraceStudioModel(pEdict, pStudioHdr, rgflStart, rgflEnd, stEntTrace);
                        }
                    }
                }

                if (!bTracedHitboxes)
                {
                    float rgflMins[3];
                    float rgflMaxs[3];
                    this->ReadEntVector(pEdict, this->m_stOffsets.iEntMins, rgflMins);
                    this->ReadEntVector(pEdict, this->m_stOffsets.iEntMaxs, rgflMaxs);

                    if (rgflMins[0] == 0.0f && rgflMins[1] == 0.0f && rgflMins[2] == 0.0f &&
                        rgflMaxs[0] == 0.0f && rgflMaxs[1] == 0.0f && rgflMaxs[2] == 0.0f)
                    {
                        string_t iClassNameStr = this->ReadEntVar<string_t>(pEdict, this->m_stOffsets.iEntClassName);
                        const char* pszClassName = (iClassNameStr != 0) ? STRING(iClassNameStr) : nullptr;
                        if (pszClassName != nullptr)
                        {
                            auto itBounds = this->m_mapEntityBounds.find(pszClassName);
                            if (itBounds != this->m_mapEntityBounds.end())
                            {
                                VecCopy(itBounds->second.rgflMins, rgflMins);
                                VecCopy(itBounds->second.rgflMaxs, rgflMaxs);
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

                    float rgflAbsMin[3] =
                    {
                        rgflEntOrigin[0] + rgflMins[0],
                        rgflEntOrigin[1] + rgflMins[1],
                        rgflEntOrigin[2] + rgflMins[2]
                    };

                    float rgflAbsMax[3] =
                    {
                        rgflEntOrigin[0] + rgflMaxs[0],
                        rgflEntOrigin[1] + rgflMaxs[1],
                        rgflEntOrigin[2] + rgflMaxs[2]
                    };

                    bCandidateHit = this->TraceAABB(rgflAbsMin, rgflAbsMax, rgflStart, rgflEnd, stEntTrace);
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
                // Do not let a non-solid/trigger volume containing rgflStart swallow a solid impact downrange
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
                // A downrange impact takes priority over a trigger/non-solid volume surrounding rgflStart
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

            // Fire Pawn TraceEntityFilter(iEntity, iContentsMask, any:iData)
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
    VecSub(rgflEnd, rgflStart, rgflRayDir);
    if (VecNormalize(rgflRayDir) <= 1e-6f)
    {
        rgflRayDir[0] = 1.0f;
        rgflRayDir[1] = 0.0f;
        rgflRayDir[2] = 0.0f;
    }

    VecCopy(rgflRayDir, pBestResult->rgflRayDir);

    cell cHandle = this->m_cNextHandle++;
    this->m_mapTraces[cHandle] = pBestResult;
    return cHandle;
}

// ============================================================================
// 360-DEGREE BSP SURFACE ANGLES
// ============================================================================

bool ZeusTraceManager::GetTraceSurfaceAngles(cell cHandle, ZeusSurfaceAngleMode eMode, float rgflOutAngles[3])
{
    ZeusTraceResult* pRes = this->GetTraceResult(cHandle);
    if (pRes == nullptr || (!pRes->bStartSolid && pRes->flFraction >= 1.0f))
    {
        return false;
    }

    float rgflNormal[3];
    VecCopy(pRes->rgflPlaneNormal, rgflNormal);
    if (VecNormalize(rgflNormal) <= 1e-6f)
    {
        rgflNormal[0] = 0.0f;
        rgflNormal[1] = 0.0f;
        rgflNormal[2] = 1.0f;
    }

    auto fnLocalBrushVecToWorld = [&](const float rgflLocalVec[3], float rgflWorldOut[3])
        {
            const float* pflEntAngles = pRes->rgflHitEntityAngles;
            if (pflEntAngles[0] != 0.0f || pflEntAngles[1] != 0.0f || pflEntAngles[2] != 0.0f)
            {
                float rgflEntFwd[3];
                float rgflEntRight[3];
                float rgflEntUp[3];
                BuildAngleBasis(pflEntAngles, true, rgflEntFwd, rgflEntRight, rgflEntUp);

                rgflWorldOut[0] = (rgflEntFwd[0] * rgflLocalVec[0]) - (rgflEntRight[0] * rgflLocalVec[1]) + (rgflEntUp[0] * rgflLocalVec[2]);
                rgflWorldOut[1] = (rgflEntFwd[1] * rgflLocalVec[0]) - (rgflEntRight[1] * rgflLocalVec[1]) + (rgflEntUp[1] * rgflLocalVec[2]);
                rgflWorldOut[2] = (rgflEntFwd[2] * rgflLocalVec[0]) - (rgflEntRight[2] * rgflLocalVec[1]) + (rgflEntUp[2] * rgflLocalVec[2]);
            }
            else
            {
                VecCopy(rgflLocalVec, rgflWorldOut);
            }
        };

    float rgflForward[3] = { 1.0f, 0.0f, 0.0f };
    float rgflLeft[3] = { 0.0f, 1.0f, 0.0f };
    float rgflUp[3] = { 0.0f, 0.0f, 1.0f };

    // Mode 3: Model's +X Forward points straight out of the surface normal
    if (eMode == SurfaceAngle_NormalForward)
    {
        VecCopy(rgflNormal, rgflForward);

        float rgflRefUp[3] = { 0.0f, 0.0f, 1.0f };
        if (std::abs(rgflForward[2]) > 0.999f)
        {
            rgflRefUp[0] = 1.0f;
            rgflRefUp[1] = 0.0f;
            rgflRefUp[2] = 0.0f;
        }

        ProjectVectorOntoPlane(rgflRefUp, rgflForward, rgflUp);
        VecCross(rgflUp, rgflForward, rgflLeft);
        VecNormalize(rgflLeft);

        BasisToStudioAngles(rgflForward, rgflLeft, rgflUp, rgflOutAngles);
        return true;
    }

    // Modes 0, 1, 2: Model sits flush on the surface (Model +Z Up == Surface Normal)
    VecCopy(rgflNormal, rgflUp);
    bool bFoundTangent = false;

    if (eMode == SurfaceAngle_BrushEdge && pRes->iHitFaceNum >= 0 && pRes->iHitFaceNum < static_cast<int>(this->m_vecFaces.size()))
    {
        const ZeusBspFace& stFace = this->m_vecFaces[pRes->iHitFaceNum];
        float flBestLenSq = 0.0f;
        float rgflBestLocalEdge[3] = { 1.0f, 0.0f, 0.0f };

        for (int16_t sIdx = 0; sIdx < stFace.sNumEdges; sIdx++)
        {
            int32_t iSurfEdgeIdx = stFace.iFirstEdge + sIdx;
            if (iSurfEdgeIdx < 0 || iSurfEdgeIdx >= static_cast<int32_t>(this->m_vecSurfEdges.size()))
            {
                break;
            }

            int32_t iSurfEdge = this->m_vecSurfEdges[iSurfEdgeIdx];
            int32_t iAbsEdge = std::abs(iSurfEdge);
            if (iAbsEdge >= static_cast<int32_t>(this->m_vecEdges.size()))
            {
                continue;
            }

            const ZeusBspEdge& stEdge = this->m_vecEdges[iAbsEdge];
            uint16_t uV0 = (iSurfEdge >= 0) ? stEdge.rguV[0] : stEdge.rguV[1];
            uint16_t uV1 = (iSurfEdge >= 0) ? stEdge.rguV[1] : stEdge.rguV[0];

            if (uV0 >= this->m_vecVertices.size() || uV1 >= this->m_vecVertices.size())
            {
                continue;
            }

            float rgflEdge[3];
            VecSub(this->m_vecVertices[uV1].rgflPoint, this->m_vecVertices[uV0].rgflPoint, rgflEdge);
            float flLenSq = VecDot(rgflEdge, rgflEdge);

            if (flLenSq > flBestLenSq)
            {
                flBestLenSq = flLenSq;
                VecCopy(rgflEdge, rgflBestLocalEdge);
            }
        }

        if (flBestLenSq > 1e-4f)
        {
            float rgflWorldEdge[3];
            fnLocalBrushVecToWorld(rgflBestLocalEdge, rgflWorldEdge);
            bFoundTangent = ProjectVectorOntoPlane(rgflWorldEdge, rgflUp, rgflForward);
        }
    }
    else if (eMode == SurfaceAngle_TextureAxis && pRes->iHitFaceNum >= 0 && pRes->iHitFaceNum < static_cast<int>(this->m_vecFaces.size()))
    {
        const ZeusBspFace& stFace = this->m_vecFaces[pRes->iHitFaceNum];
        if (stFace.sTexInfo >= 0 && stFace.sTexInfo < static_cast<int16_t>(this->m_vecTexInfos.size()))
        {
            const float* pflTexS = this->m_vecTexInfos[stFace.sTexInfo].rgflVecs[0];
            float rgflWorldTexS[3];
            fnLocalBrushVecToWorld(pflTexS, rgflWorldTexS);
            bFoundTangent = ProjectVectorOntoPlane(rgflWorldTexS, rgflUp, rgflForward);
        }
    }

    // Mode 2 (SurfaceAngle_RayDir) or fallback for AABB/point-entity hits
    if (!bFoundTangent)
    {
        bFoundTangent = ProjectVectorOntoPlane(pRes->rgflRayDir, rgflUp, rgflForward);
    }

    // Perpendicular-impact safety fallback (when ray hit at an exact 90-degree angle)
    if (!bFoundTangent)
    {
        float rgflFallback[3] = { 1.0f, 0.0f, 0.0f };
        if (std::abs(rgflUp[0]) > 0.99f)
        {
            rgflFallback[0] = 0.0f;
            rgflFallback[1] = 1.0f;
            rgflFallback[2] = 0.0f;
        }

        ProjectVectorOntoPlane(rgflFallback, rgflUp, rgflForward);
    }

    VecCross(rgflUp, rgflForward, rgflLeft);
    VecNormalize(rgflLeft);

    BasisToStudioAngles(rgflForward, rgflLeft, rgflUp, rgflOutAngles);
    return true;
}

// ============================================================================
// HANDLE ACCESSORS
// ============================================================================

ZeusTraceResult* ZeusTraceManager::GetTraceResult(cell cHandle)
{
    auto it = this->m_mapTraces.find(cHandle);
    if (it != this->m_mapTraces.end())
    {
        return it->second;
    }

    return ZeusNullTrace;
}

bool ZeusTraceManager::CloseTrace(cell cHandle)
{
    auto it = this->m_mapTraces.find(cHandle);
    if (it == this->m_mapTraces.end())
    {
        return false;
    }

    ZeusTraceManager::DeleteTrace(it->second);
    this->m_mapTraces.erase(it);
    return true;
}