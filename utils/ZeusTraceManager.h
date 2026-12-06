#ifndef ZEUS_TRACE_MANAGER_H
#define ZEUS_TRACE_MANAGER_H

#include <string>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include "../amxxsdk/amxxmodule.h"

enum ZeusRayType
{
    RayType_EndPoint = 0, // vec is the end position
    RayType_Infinite = 1, // vec is a direction vector
    RayType_Angles = 2  // vec is Euler angles (pitch, yaw, roll)
};

enum ZeusTraceType
{
    TRACE_EVERYTHING = 0,
    TRACE_WORLD_ONLY = 1,
    TRACE_ENTITIES_ONLY = 2,
    TRACE_SOLIDS_ONLY = 3
};

enum ZeusSurfaceAngleMode
{
    SurfaceAngle_BrushEdge = 0, // Aligns Up (+Z) to surface normal & Forward (+X) to hit BSP face's longest edge
    SurfaceAngle_TextureAxis = 1, // Aligns Up (+Z) to surface normal & Forward (+X) to BSP face's texture S-axis
    SurfaceAngle_RayDir = 2, // Aligns Up (+Z) to surface normal & Forward (+X) along trace ray direction
    SurfaceAngle_NormalForward = 3  // Aligns Forward (+X) straight out of surface normal (wall-mounted models)
};

enum ZeusTraceContents
{
    ZEUS_CONTENTS_EMPTY = 0x0,
    ZEUS_CONTENTS_SOLID = 0x1,
    ZEUS_CONTENTS_WINDOW = 0x2,
    ZEUS_CONTENTS_GRATE = 0x8,
    ZEUS_CONTENTS_SLIME = 0x10,
    ZEUS_CONTENTS_WATER = 0x20,
    ZEUS_CONTENTS_LAVA = 0x40,
    ZEUS_CONTENTS_SKY = 0x400,
    ZEUS_CONTENTS_CURRENT_0 = 0x800,
    ZEUS_CONTENTS_CURRENT_90 = 0x1000,
    ZEUS_CONTENTS_CURRENT_180 = 0x2000,
    ZEUS_CONTENTS_CURRENT_270 = 0x4000,
    ZEUS_CONTENTS_CURRENT_UP = 0x8000,
    ZEUS_CONTENTS_PLAYERCLIP = 0x10000,
    ZEUS_CONTENTS_CURRENT_DOWN = 0x20000,
    ZEUS_CONTENTS_MONSTER = 0x2000000,
    ZEUS_CONTENTS_LADDER = 0x20000000,
    ZEUS_CONTENTS_HITBOX = 0x40000000
};

#pragma pack(push, 1)
struct ZeusBspVertex
{
    float rgflPoint[3];
};

struct ZeusBspEdge
{
    uint16_t rguV[2];
};

struct ZeusBspPlane
{
    float rgflNormal[3];
    float flDist;
    int32_t iType;
};

struct ZeusBspNode
{
    int32_t iPlaneNum;
    int16_t rgsChildren[2];
    int16_t rgsMins[3];
    int16_t rgsMaxs[3];
    uint16_t uFirstFace;
    uint16_t uNumFaces;
};

struct ZeusBspClipNode
{
    int32_t iPlaneNum;
    int16_t rgsChildren[2];
};

struct ZeusBspLeaf
{
    int32_t iContents;
    int32_t iVisOfs;
    int16_t rgsMins[3];
    int16_t rgsMaxs[3];
    uint16_t uFirstMarkSurface;
    uint16_t uNumMarkSurfaces;
    uint8_t rguAmbientLevel[4];
};

struct ZeusBspModel
{
    float rgflMins[3];
    float rgflMaxs[3];
    float rgflOrigin[3];
    int32_t rgiHeadNode[4];
    int32_t iVisLeafs;
    int32_t iFirstFace;
    int32_t iNumFaces;
};

struct ZeusBspFace
{
    int16_t sPlaneNum;
    int16_t sSide;
    int32_t iFirstEdge;
    int16_t sNumEdges;
    int16_t sTexInfo;
    uint8_t rguStyles[4];
    int32_t iLightOfs;
};

struct ZeusBspTexInfo
{
    float rgflVecs[2][4];
    int32_t iMipTex;
    int32_t iFlags;
};

// GoldSrc Studio Model (.mdl v10) Structures for Server Hitbox Tracing
struct ZeusStudioHeader
{
    int32_t iIdent;
    int32_t iVersion;
    char szName[64];
    int32_t iLength;
    float rgflEyePosition[3];
    float rgflMin[3];
    float rgflMax[3];
    float rgflBbMin[3];
    float rgflBbMax[3];
    int32_t iFlags;
    int32_t iNumBones;
    int32_t iBoneIndex;
    int32_t iNumBoneControllers;
    int32_t iBoneControllerIndex;
    int32_t iNumHitboxes;
    int32_t iHitboxIndex;
    int32_t iNumSeq;
    int32_t iSeqIndex;
    int32_t iNumSeqGroups;
    int32_t iSeqGroupIndex;
    int32_t iNumTextures;
    int32_t iTextureIndex;
    int32_t iTextureDataIndex;
    int32_t iNumSkinRef;
    int32_t iNumSkinFamilies;
    int32_t iSkinIndex;
    int32_t iNumBodyParts;
    int32_t iBodyPartIndex;
    int32_t iNumAttachments;
    int32_t iAttachmentIndex;
    int32_t iSoundTable;
    int32_t iSoundIndex;
    int32_t iSoundGroups;
    int32_t iSoundGroupIndex;
    int32_t iNumTransitions;
    int32_t iTransitionIndex;
};

struct ZeusStudioBone
{
    char szName[32];
    int32_t iParent;
    int32_t iFlags;
    int32_t rgiBoneController[6];
    float rgflValue[6];
    float rgflScale[6];
};

struct ZeusStudioBoneController
{
    int32_t iBone;
    int32_t iType;
    float flStart;
    float flEnd;
    int32_t iRest;
    int32_t iIndex;
};

struct ZeusStudioBBox
{
    int32_t iBone;
    int32_t iGroup;
    float rgflBbMin[3];
    float rgflBbMax[3];
};

struct ZeusStudioSeqDesc
{
    char szLabel[32];
    float flFps;
    int32_t iFlags;
    int32_t iActivity;
    int32_t iActWeight;
    int32_t iNumEvents;
    int32_t iEventIndex;
    int32_t iNumFrames;
    int32_t iNumPivots;
    int32_t iPivotIndex;
    int32_t iMotionType;
    int32_t iMotionBone;
    float rgflLinearMovement[3];
    int32_t iAutoMovePosIndex;
    int32_t iAutoMoveAngleIndex;
    float rgflBbMin[3];
    float rgflBbMax[3];
    int32_t iNumBlends;
    int32_t iAnimIndex;
    int32_t rgiBlendType[2];
    float rgflBlendStart[2];
    float rgflBlendEnd[2];
    int32_t iBlendParent;
    int32_t iSeqGroup;
    int32_t iEntryNode;
    int32_t iExitNode;
    int32_t iNodeFlags;
    int32_t iNextSeq;
};

struct ZeusStudioAnim
{
    uint16_t rguOffset[6];
};

union ZeusStudioAnimValue
{
    struct
    {
        uint8_t uValid;
        uint8_t uTotal;
    } stNum;
    int16_t sValue;
};
#pragma pack(pop)

struct ZeusEntityBounds
{
    float rgflMins[3];
    float rgflMaxs[3];
};

struct ZeusTraceStructOffsets
{
    // globalvars_t
    int iGlobalMapName = -1;
    int iGlobalMaxEntities = -1;

    // entvars_t
    int iEntClassName = -1;
    int iEntOrigin = -1;
    int iEntAngles = -1;
    int iEntAbsMin = -1;
    int iEntAbsMax = -1;
    int iEntMins = -1;
    int iEntMaxs = -1;
    int iEntModelIndex = -1;
    int iEntModel = -1;
    int iEntSolid = -1;
    int iEntSkin = -1;
    int iEntSequence = -1;
    int iEntFrame = -1;
    int iEntController = -1;
    int iEntBlending = -1;
    int iEntRenderMode = -1;
    int iEntFlags = -1;
    int iEntGameState = -1;
};

struct ZeusStudioPlane
{
    float rgflNormal[3];
    float flDist;
};

struct ZeusStudioHitboxHull
{
    int iGroup;
    int iHitboxIndex;
    int iBone;
    ZeusStudioPlane rgstPlanes[6];
};

struct ZeusStudioCacheEntry
{
    const ZeusStudioHeader* pStudioHdr;
    float flFrame;
    int iSequence;
    float rgflAngles[3];
    float rgflOrigin[3];
    float rgflSize[3];
    uint8_t rguController[4];
    uint8_t rguBlending[2];
    bool bSkipShield;
    std::vector<ZeusStudioHitboxHull> vecHitboxes;

    ZeusStudioCacheEntry() :
        pStudioHdr(nullptr),
        flFrame(0.0f),
        iSequence(0),
        rgflAngles{ 0.0f, 0.0f, 0.0f },
        rgflOrigin{ 0.0f, 0.0f, 0.0f },
        rgflSize{ 0.0f, 0.0f, 0.0f },
        rguController{ 0, 0, 0, 0 },
        rguBlending{ 0, 0 },
        bSkipShield(false)
    {}
};

struct ZeusTraceResult
{
    bool bAllSolid;
    bool bStartSolid;
    bool bInOpen;
    bool bInWater;
    bool bImpactRecorded;
    bool bExitedLiquid;
    int iStartLiquidContents;
    float flFraction;
    float rgflEndPos[3];
    float rgflPlaneNormal[3];
    float flPlaneDist;
    int iEntityHit;
    int iContents;
    int iHitNodeNum;
    int iHitPlaneNum;
    int iHitFaceNum;
    int iHitModelIndex;
    float rgflRayDir[3];
    float rgflHitEntityAngles[3];
    std::string strHitTexture;
    int iHitGroup;
    int iHitBox;
    int iHitBone;

    ZeusTraceResult() :
        bAllSolid(false),
        bStartSolid(false),
        bInOpen(false),
        bInWater(false),
        bImpactRecorded(false),
        bExitedLiquid(false),
        iStartLiquidContents(ZEUS_CONTENTS_EMPTY),
        flFraction(1.0f),
        rgflEndPos{ 0.0f, 0.0f, 0.0f },
        rgflPlaneNormal{ 0.0f, 0.0f, 0.0f },
        flPlaneDist(0.0f),
        iEntityHit(-1),
        iContents(ZEUS_CONTENTS_EMPTY),
        iHitNodeNum(-1),
        iHitPlaneNum(-1),
        iHitFaceNum(-1),
        iHitModelIndex(0),
        rgflRayDir{ 1.0f, 0.0f, 0.0f },
        rgflHitEntityAngles{ 0.0f, 0.0f, 0.0f },
        strHitTexture(""),
        iHitGroup(0),
        iHitBox(-1),
        iHitBone(-1)
    {}
};

class ZeusTraceManager
{
    friend class ZeusTraceHull;
public:
    static constexpr auto ZeusNullTrace = nullptr;
    static constexpr int ZEUS_STUDIO_CACHESIZE = 16;
    static constexpr int ZEUS_STUDIO_CACHEMASK = (ZEUS_STUDIO_CACHESIZE - 1);

    static ZeusTraceManager* Create();
    static void Destroy(ZeusTraceManager*& pManager);
    static void DeleteTrace(ZeusTraceResult*& pTrace);

    ZeusTraceManager() = default;
    ~ZeusTraceManager();

    // --- Initialization & Map Lifecycle ---
    bool LoadEntityBounds(const std::string& strBaseDir);
    bool LoadBspData();
    void ClearMapData();
    void ClearAllTraces();
    void ClearStudioCache();

    // --- Core Ray Tracing ---
    cell ExecuteTraceRay(
        AMX* hPlugin,
        const float rgflStart[3],
        const float rgflVec[3],
        int iFlags,
        ZeusRayType eRayType,
        const std::string& strFilterCallback,
        cell cData,
        ZeusTraceType eTraceType
    );

    // --- Handle Accessors & Surface Angles ---
    cell RegisterTraceResult(ZeusTraceResult* pResult)
    {
        cell cHandle = this->m_cNextHandle++;
        this->m_mapTraces[cHandle] = pResult;
        return cHandle;
    }
    ZeusTraceResult* GetTraceResult(cell cHandle);
    bool GetTraceSurfaceAngles(cell cHandle, ZeusSurfaceAngleMode eMode, float rgflOutAngles[3]);
    bool CloseTrace(cell cHandle);

private:
    bool InitializeOffsets();

    template <typename T>
    inline T ReadEntVar(const edict_t* pEdict, int iOffset) const
    {
        return *reinterpret_cast<const T*>(reinterpret_cast<const uint8_t*>(&pEdict->v) + iOffset);
    }

    inline void ReadEntVector(const edict_t* pEdict, int iOffset, float rgflOut[3]) const
    {
        const float* pflVec = reinterpret_cast<const float*>(reinterpret_cast<const uint8_t*>(&pEdict->v) + iOffset);
        rgflOut[0] = pflVec[0];
        rgflOut[1] = pflVec[1];
        rgflOut[2] = pflVec[2];
    }

    inline void ReadEntBytes(const edict_t* pEdict, int iOffset, uint8_t* pOut, size_t uCount) const
    {
        memcpy(pOut, reinterpret_cast<const uint8_t*>(&pEdict->v) + iOffset, uCount);
    }

    template <typename T>
    inline T ReadGlobalVar(int iOffset) const
    {
        return *reinterpret_cast<const T*>(reinterpret_cast<const uint8_t*>(gpGlobals) + iOffset);
    }

    template <typename T>
    void CopyBspLump(const uint8_t* pBuffer, int iFileLength, int iFileOfs, int iFileLen, std::vector<T>& vecOut);

    bool ParseBoundsFile(const std::string& strFilePath);
    int MapGoldSrcContentsToMask(int iLeafContents) const;
    int HullPointContents(int iNum, bool bUseClipNodes, const float rgflPoint[3]) const;

    bool RecursiveHullCheck(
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
    );

    bool TraceSubModel(
        int iModelIndex,
        const float rgflOrigin[3],
        const float rgflAngles[3],
        const float rgflStart[3],
        const float rgflEnd[3],
        int iMask,
        int iVolumetricContents,
        ZeusTraceResult& stTrace
    );

    bool TraceAABB(
        const float rgflMins[3],
        const float rgflMaxs[3],
        const float rgflStart[3],
        const float rgflEnd[3],
        ZeusTraceResult& stTrace
    );

    // --- Studio Hitbox Tracing Helpers ---
    const ZeusStudioHeader* GetStudioHeader(edict_t* pEdict) const;
    const uint8_t* GetStudioAnimData(const ZeusStudioHeader* pStudioHdr, const char* pszModelName, const ZeusStudioSeqDesc* pSeqDesc);
    const std::vector<ZeusStudioHitboxHull>* BuildStudioHitboxes(
        edict_t* pEdict,
        const ZeusStudioHeader* pStudioHdr,
        const float rgflSize[3]
    );
    bool TraceSingleStudioHitbox(
        const ZeusStudioHitboxHull& stHitbox,
        const float rgflStart[3],
        const float rgflEnd[3],
        ZeusTraceResult& stTrace
    ) const;
    bool TraceStudioModel(
        edict_t* pEdict,
        const ZeusStudioHeader* pStudioHdr,
        const float rgflStart[3],
        const float rgflEnd[3],
        ZeusTraceResult& stTrace
    );

    bool IsPointInsideFace(const ZeusBspFace& stFace, const ZeusBspPlane& stPlane, const float rgflPoint[3]) const;
    int ResolveHitFace(int iModelIndex, int iNodeNum, int iPlaneNum, const float rgflLocalHitPos[3], std::string& strOutTexture) const;

    // --- BSP Geometry Storage ---
    bool m_bBspLoaded = false;
    std::string m_strLoadedMap = "";
    std::vector<ZeusBspVertex> m_vecVertices;
    std::vector<ZeusBspEdge> m_vecEdges;
    std::vector<int32_t> m_vecSurfEdges;
    std::vector<ZeusBspPlane> m_vecPlanes;
    std::vector<ZeusBspNode> m_vecNodes;
    std::vector<ZeusBspClipNode> m_vecClipNodes;
    std::vector<ZeusBspLeaf> m_vecLeafs;
    std::vector<ZeusBspModel> m_vecModels;
    std::vector<ZeusBspFace> m_vecFaces;
    std::vector<ZeusBspTexInfo> m_vecTexInfos;
    std::vector<std::string> m_vecTextureNames;

    // --- Studio Hitbox Cache & Sub-Animation Storage ---
    ZeusStudioCacheEntry m_rgstStudioCache[ZEUS_STUDIO_CACHESIZE];
    int m_iStudioCacheCurrent = 0;
    std::unordered_map<std::string, std::vector<uint8_t>> m_mapSeqGroupBuffers;
    cvar_t* m_pCvarClientTrace = nullptr;

    // --- Cached Dynamic Struct Offsets ---
    ZeusTraceStructOffsets m_stOffsets;

    // --- Entity Bounds Dictionary ---
    std::unordered_map<std::string, ZeusEntityBounds> m_mapEntityBounds;

    // --- Active Trace Handles ---
    std::unordered_map<cell, ZeusTraceResult*> m_mapTraces;
    cell m_cNextHandle = 1;
};

extern ZeusTraceManager* g_pTraceManager;

#endif // ZEUS_TRACE_MANAGER_H