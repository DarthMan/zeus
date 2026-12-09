#ifndef ZEUS_FUNCTION_MANAGER_H
#define ZEUS_FUNCTION_MANAGER_H

#include <string>
#include <unordered_map>
#include <unordered_set>
#include "ZeusPlatform.h"
#ifndef ZEUS_IS_WINDOWS
#include <elf.h>
#include <stdio.h>
#endif
#include <vector>
#include <cstdint>
#include "ZeusTypeParser.h"
#include "ZeusTypeConversion.h"
#include "../amxxsdk/amxxmodule.h"

static constexpr cell ZeusInvalidEntity = -1;
static constexpr cell ZeusInvalidFunction = 0;
typedef void (*ZeusCxxPostCallback)(std::vector<std::uint32_t>& vecArgs, cell cEngineReturn);

enum ZeusCallConv
{
    ZeusCall_Cdecl = 0,
    ZeusCall_Stdcall,
    ZeusCall_Thiscall,
    ZeusCall_Fastcall
};

enum ZeusHookPhase
{
    ZeusHook_Pre = 0,
    ZeusHook_Post = 1
};

enum ZeusHookReturn
{
    Zeus_Ignored = 0,
    Zeus_Handled = 1,
    Zeus_Override = 2,
    Zeus_Supercede = 3
};

enum ZeusEntityCallbackKind
{
    ZeusEntCallback_Think = 0,
    ZeusEntCallback_Touch = 1,
    ZeusEntCallback_Use = 2,
    ZeusEntCallback_Count = 3
};

// Holds one registered AMXX single-plugin forward per callback slot.
struct ZeusEntityForwardSlot
{
    int iForward;
    AMX* pPlugin;
    std::string strCallback;

    ZeusEntityForwardSlot() :
        iForward(-1),
        pPlugin(nullptr)
    {}
};

// Tracks active Think/Touch/Use hooks on a single entity; pPrivateData and
// iSerialNumber detect freed or recycled edict slots before dispatching.
struct ZeusEntityCallbackRecord
{
    edict_t* pEdict;
    void* pPrivateData;
    int iSerialNumber;
    int iEntIndex;
    ZeusEntityForwardSlot rgSlots[ZeusEntCallback_Count];

    ZeusEntityCallbackRecord() :
        pEdict(nullptr),
        pPrivateData(nullptr),
        iSerialNumber(0),
        iEntIndex(-1)
    {}
};

struct ZeusFunction
{
    void* pOriginalAddress;
    std::string strName;
    std::string strClassName;
    std::string strLibrary;
    std::string strReturnType;
    ZeusArraySpec stReturnArray;
    std::vector<std::string> vecArgumentTypes;
    std::vector<ZeusArraySpec> vecArgumentArrays;
    std::vector<int> vecStackOffsets;
    std::string strSigil;
    intptr_t iSigilOffset;
    bool bHasSigilOffset;
    bool bExtractGlobal;
    bool bIsGlobalVar;
    int iVtableIndex;
    bool bIsVirtual;
    bool bIsHooked;
    ZeusCallConv eCallConv;

    ZeusFunction() :
        pOriginalAddress(nullptr),
        iSigilOffset(0),
        bHasSigilOffset(false),
        bExtractGlobal(false),
        bIsGlobalVar(false),
        iVtableIndex(-1),
        bIsVirtual(false),
        bIsHooked(false),
        eCallConv(ZeusCall_Cdecl)
    {}
};

struct ZeusVariable
{
    void* pAddress;
    std::string strName;
    std::string strLibrary;
    std::string strReturnType;
    ZeusArraySpec stArray;
    std::string strSigil;
    intptr_t iSigilOffset;
    bool bHasSigilOffset;

    ZeusVariable() :
        pAddress(nullptr),
        iSigilOffset(0),
        bHasSigilOffset(false)
    {}
};

struct ZeusCallArrayBinding
{
    AMX* pAmx;
    cell* pAmxBase;
    std::string strType;
    ZeusArraySpec stArray;
    std::vector<uint8_t> vecNativeBytes;

    ZeusCallArrayBinding() :
        pAmx(nullptr),
        pAmxBase(nullptr)
    {}
};

struct ZeusHookArraySlot
{
    size_t uPawnArgIndex;
    size_t uPhysicalStackIndex;
    void* pOriginalEnginePtr;
    std::string strType;
    ZeusArraySpec stArray;
    bool bPassedByValueOnStack;
    bool bOverriddenByNative;
    std::vector<cell> vecBaselineCells;
    std::vector<cell> vecPawnImage;
    std::vector<uint8_t> vecModifiedNativeBytes;

    ZeusHookArraySlot() :
        uPawnArgIndex(0),
        uPhysicalStackIndex(0),
        pOriginalEnginePtr(nullptr),
        bPassedByValueOnStack(false),
        bOverriddenByNative(false)
    {}
};

/**
 * Tracks a scalar Pass_Reference argument (e.g. int&, float&) across Pre and Post hooks.
 */
struct ZeusHookScalarRefSlot
{
    size_t uPawnArgIndex;
    size_t uPhysicalStackIndex;
    void* pOriginalEnginePtr;
    std::string strType;
    bool bOverriddenByNative;
    std::vector<uint8_t> vecOverrideNativeBytes;

    ZeusHookScalarRefSlot() :
        uPawnArgIndex(0),
        uPhysicalStackIndex(0),
        pOriginalEnginePtr(nullptr),
        bOverriddenByNative(false)
    {}
};

struct ZeusHookInfo
{
    int iHookId;
    ZeusFunction* pFunc;
    void* pOriginalAddress;
    void* pGatewayAddress;
    std::vector<unsigned char> vecOriginalBytes;
    std::vector<int> vecPreForwards;
    std::vector<int> vecPostForwards;
    bool bIsActive;
    bool bPendingRemoval;
    ZeusCxxPostCallback pfnCxxPostCallback;

    ZeusHookInfo() :
        iHookId(0),
        pFunc(nullptr),
        pOriginalAddress(nullptr),
        pGatewayAddress(nullptr),
        bIsActive(false),
        bPendingRemoval(false),
        pfnCxxPostCallback(nullptr)
    {}
};

// A struct to hold everything we need for a specific library's mirror
struct ZeusExecRange
{
    size_t uStart;
    size_t uEnd;
};

struct ZeusMirror
{
    void* pBaseAddress;
    size_t uSize;
    uintptr_t uLoadBias;
    uintptr_t uEngfuncsBase;
    uintptr_t uGotBase;
    bool bIsLinuxElf;
    std::string strFilePath;
    std::vector<uint8_t> vecMemory;
    std::vector<ZeusExecRange> vecExecRanges;
    std::vector<ZeusExecRange> vecCodeRanges;
    std::vector<ZeusExecRange> vecDataRanges;
    std::vector<size_t> vecSymbolFuncOffsets;
    std::unordered_set<size_t> setExportedOffsets;
    std::unordered_set<size_t> setRelocOffsets;
    std::unordered_map<size_t, std::string> mapImportSlots;
    std::unordered_map<size_t, std::string> mapImportRefs;
    std::unordered_map<uint32_t, std::string> mapExternNames;
    mutable std::unordered_map<size_t, uint8_t> mapCalleeFpCache;

    ZeusMirror() :
        pBaseAddress(nullptr),
        uSize(0),
        uLoadBias(0),
        uEngfuncsBase(0),
        uGotBase(0),
        #ifdef ZEUS_IS_WINDOWS
        bIsLinuxElf(false)
        #else
        bIsLinuxElf(true)
        #endif
    {}

    bool IsExecOffset(size_t uOff) const
    {
        for (const ZeusExecRange& stR : vecExecRanges)
        {
            if (uOff >= stR.uStart && uOff < stR.uEnd)
            {
                return true;
            }
        }
        return false;
    }

    bool IsCodeOffset(size_t uOff) const
    {
        const std::vector<ZeusExecRange>& vecRanges = vecCodeRanges.empty() ? vecExecRanges : vecCodeRanges;
        for (const ZeusExecRange& stR : vecRanges)
        {
            if (uOff >= stR.uStart && uOff < stR.uEnd)
            {
                return true;
            }
        }
        return false;
    }

    bool IsExecIndexableOffset(size_t uOff) const
    {
        const std::vector<ZeusExecRange>& vecRanges = vecCodeRanges.empty() ? vecExecRanges : vecCodeRanges;
        for (const ZeusExecRange& stR : vecRanges)
        {
            if (uOff >= stR.uStart && (uOff + 16) < stR.uEnd)
            {
                return true;
            }
        }
        return false;
    }

    bool ImmIsAddress(uint32_t uImm, size_t uImmOff) const
    {
        if (!setRelocOffsets.empty())
        {
            return setRelocOffsets.find(uImmOff) != setRelocOffsets.end();
        }
        uintptr_t uBase = reinterpret_cast<uintptr_t>(pBaseAddress);
        return (uImm != 0 && uImm >= uBase && (uImm - uBase) < uSize);
    }
};

struct ZeusGlobalSigilInfo
{
    void* pGlobalAddress;
    size_t uGlobalRva;
    size_t uInstOffsetInFunc;
    int iAccessKind;
    std::string strSigil;
    std::vector<int> vecDistances;

    ZeusGlobalSigilInfo() :
        pGlobalAddress(nullptr),
        uGlobalRva(0),
        uInstOffsetInFunc(0),
        iAccessKind(0)
    {}
};

struct ZeusSigilScanResult
{
    bool bSuccess;
    bool bIsDataTarget;
    bool bIsMidFunction;
    bool bPrimaryIsGlobal;
    void* pTargetAddress;
    void* pFunctionEntry;
    intptr_t iEntryOffset;
    void* pExtractedGlobal;
    std::string strPrimarySigil;
    std::vector<int> vecPrimaryDistances;
    std::string strFuncSigil;
    std::string strMidSigil;
    std::vector<ZeusGlobalSigilInfo> vecGlobals;

    ZeusSigilScanResult() :
        bSuccess(false),
        bIsDataTarget(false),
        bIsMidFunction(false),
        bPrimaryIsGlobal(false),
        pTargetAddress(nullptr),
        pFunctionEntry(nullptr),
        iEntryOffset(0),
        pExtractedGlobal(nullptr)
    {}
};

class ZeusFunctionManager
{
public:
    static constexpr auto ZeusNullFunction = nullptr;

    // --- Factory ---
    static ZeusFunctionManager* Create(ZeusTypeParser* pTypeParser);
    static void Remove(ZeusFunctionManager*& pManager);

    ZeusFunctionManager(ZeusTypeParser* pTypeParser);
    ~ZeusFunctionManager();

    // --- Setup ---
    bool LoadFunctions(const std::string& strBaseDir, bool bReloadUpdate = false);
    bool LoadExtraFunctions(const std::string& strBaseDir, bool bReloadUpdate = false);
    bool LoadVariables(const std::string& strBaseDir, bool bReloadUpdate = false);
    bool LoadExtraVariables(const std::string& strBaseDir, bool bReloadUpdate = false);
    bool LoadDerivatives(const std::string& strBaseDir);
    void ClearMapCaches();
    void ClearAllHooks();

    // --- Resolution ---
    ZeusFunction* GetFunctionHandle(const std::string& strName, const std::string& strClass = "");
    ZeusFunction* ResolveFunctionFromStruct(void* pStructAddress, const std::string& strStructName, const std::string& strMemberName, const std::string& strFuncName = "", std::string* pOutError = nullptr);
    ZeusVariable* GetVariableHandle(const std::string& strName);
    void* ResolveVirtualAddressByEntity(ZeusFunction* pFunc, const std::string& strClassName, edict_t* pEdict);
    void* ResolveVirtualAddressByObject(ZeusFunction* pFunc, const std::string& strClassName, void* pObject);
    void* ResolveVirtualAddress(ZeusFunction* pFunc, const std::string& strClassName, const std::string& strEntClass = "");
    void* GetTargetAddress(const std::string& strName, bool bIsSuper);
    void* ResolveFromTables(const std::string& strName, const std::string& strLibrary);
    void* FindSignature(const std::string& strLibrary, const std::string& strSignature);
    bool IsFunctionEntryPoint(const uint8_t* pMirrorBase, size_t uLibSize, size_t uOffset);
    bool VerifyInstructionStream(const uint8_t* pMirrorBase, size_t uStartOffset, size_t uTargetOffset);
    void* BacktrackToFunctionStart(const uint8_t* pMirrorBase, uint8_t* pLiveBase, size_t uLibSize, size_t uMatchOffset);
    void* ResolveSmartSignature(const std::string& strLibrary, void* pMatchedAddress, const std::vector<bool>& vecWildcards);
    #ifdef ZEUS_IS_LINUX
    void* FindSymbolInELF(const std::string& strLibraryPath, void* pLiveBase, const std::string& strSymbolName);
    #endif
    static std::string StripTypePointerSuffix(const std::string& strType);
    std::string ResolveInheritanceClass(const std::string& strClassName) const;
    bool IsEntityClass(const std::string& strType);
    std::string ResolveEntityBaseClass(const std::string& strType) const;
    cell ConvertEntityPointerToId(void* pPtr, const std::string& strType);
    void* ConvertEntityIdToPointer(int iEntityId, const std::string& strType);
    bool IsStructPointerType(const std::string& strType, std::string* pOutBaseStruct = nullptr) const;
    bool IsStructValueType(const std::string& strType, int* pOutStructSize = nullptr) const;
    bool UsesHiddenStructReturn(const ZeusFunction* pFunc, int* pOutStructSize = nullptr) const;
    bool UsesHiddenComplexTypeReturn(const ZeusFunction* pFunc) const;
    bool HasHiddenReturnPointer(const ZeusFunction* pFunc, int* pOutStructSize = nullptr) const;
    static bool HasInlineArraySyntax(const std::string& strType);
    inline static bool IsCStringType(const ZeusTypeConfig* pCfg) noexcept
    {
        return (pCfg != nullptr && pCfg->szBaseType == "string" && pCfg->szHandler != "StringTHandler" && pCfg->iSize != 1);
    }
    inline static bool IsScalarFloatType(const ZeusTypeConfig* pCfg) noexcept
    {
        return (pCfg != nullptr && pCfg->szBaseType == "float" && pCfg->ePassMechanism == Pass_Value && !pCfg->bIsComplexStruct && pCfg->szHandler != "VectorHandler");
    }
    inline static bool IsScalarReferenceType(const ZeusTypeConfig* pCfg) noexcept
    {
        return (pCfg != nullptr &&
            pCfg->ePassMechanism == Pass_Reference &&
            !pCfg->bIsComplexStruct &&
            !IsCStringType(pCfg) &&
            pCfg->szHandler == "none");
    }

    // --- Execution ---
    cell* ResolvePawnCellPointer(AMX* pAmx, cell iRawValue) const;
    cell UnwrapPawnCell(AMX* hPlugin, cell iVal);
    static ZeusArraySpec MakeScalarArraySpec();
    cell ReadScalarReferenceToCell(const void* pNativePtr, const std::string& strType);
    bool WriteScalarCellToNative(void* pNativePtr, const std::string& strType, cell cValue);
    bool PrepareStack(AMX* pAmx, ZeusFunction* pFunc, cell* pParams, std::vector<std::uint32_t>& vecStack, std::vector<ZeusCallArrayBinding>* pvecOutBindings = nullptr, int iFirstPawnArgIndex = 2);
    void SyncCallArrayOutputs(const std::vector<ZeusCallArrayBinding>& vecBindings);
    cell ExecuteFunction(ZeusFunction* pFn, void* pTarget, const std::vector<std::uint32_t>& vecStack, bool bReturnsFloat);
    cell PostProcessResult(cell iRawResult, const std::string& strReturnType);

    // --- Dynamic & Multi-Dimensional Array Marshalling ---
    int GetArrayElementByteSize(const std::string& strType);
    void NormalizeTypeArraySpec(const std::string& strType, ZeusArraySpec& stInOutSpec);
    bool ReadNativeArrayToCells(const void* pNativeBase, const std::string& strType, const ZeusArraySpec& stArray, std::vector<cell>& vecOutCells);
    bool WriteCellsToNativeArray(void* pNativeBase, const std::string& strType, const ZeusArraySpec& stArray, const std::vector<cell>& vecInCells);
    bool FlattenPawnArrayToCells(AMX* pAmx, cell* pAmxBase, const ZeusArraySpec& stArray, std::vector<cell>& vecOutCells);
    bool UnflattenCellsToPawnArray(AMX* pAmx, cell* pAmxBase, const ZeusArraySpec& stArray, const std::vector<cell>& vecInCells);
    void BuildPawnArrayImage(const ZeusArraySpec& stArray, const std::vector<cell>& vecFlatCells, std::vector<cell>& vecOutPawnImg);
    void ExtractPawnArrayImageCells(const ZeusArraySpec& stArray, const std::vector<cell>& vecPawnImg, std::vector<cell>& vecOutFlatCells);
    bool ReadNativeArrayToPawn(AMX* pAmx, cell cAmxParam, const void* pNativeBase, const std::string& strType, const ZeusArraySpec& stArray);
    bool WritePawnToNativeArray(AMX* pAmx, cell cAmxParam, void* pNativeBase, const std::string& strType, const ZeusArraySpec& stArray);

    cell Internal_ExecuteForward(int iForwardHandle, ZeusHookPhase ePhase, std::vector<std::uint32_t>& vecStack);

    void* ResolveThunk(void* pAddress);

    // --- Hooking ---
    void* CreateTrampoline(void* pOriginalAddress, std::vector<uint8_t>& vecOriginalBytes);
    void SetMemoryProtection(void* pAddress, int iSize, bool bIsPatchable);
    int CreateHook(AMX* hPlugin, ZeusFunction* pFunc, const std::string& strCallback, ZeusHookPhase ePhase, ZeusCxxPostCallback pfnCxxCallback = nullptr);
    bool RemoveHook(int iHookId);
    bool ToggleHook(ZeusHookInfo* pHook, const bool bEnable);
    cell DispatchHook(int iHookId, std::vector<std::uint32_t>& vecPawnArgs, std::vector<std::uint32_t>& vecRawEngineStack, bool bReturnsFloat);
    int RegisterDynamicForward(AMX* hPlugin, const std::string& strCallback, ZeusFunction* pFunc, ZeusHookPhase ePhase);

    // --- Memory Ops ---
    void* AllocateExecutableMemory(size_t uSize);
    void FreeExecutableMemory(void* pAddress, size_t uSize);
    bool UnprotectMemory(void* pAddress, size_t uSize, uint32_t& uOldProtect);
    bool ProtectMemory(void* pAddress, size_t uSize, uint32_t uOldProtect);
    bool IsAddressMapped(void* pAddress, size_t uSize);
    bool GetLibraryInfo(const std::string& strLibrary, void*& pBase, size_t& iSize);
    int GetInstructionLength(unsigned char* pCode);

    // --- Scanners ---
    std::vector<int> GetSigilDistances(void* pAddress);
    std::string EncodeDistances(const std::vector<int>& vecDistances);
    std::string DescribeAddress(void* pAddress);
    std::string GetSigilIdentifier(void* pAddress);
    std::string GenerateUniqueSignature(void* pAddress, void* pLibraryBase, size_t uLibrarySize, std::string& strOutJson);
    std::vector<void*> FindAllSignatures(const std::string& strLibrary, const std::string& strSignature);
    std::vector<void*> FindAllSigils(const std::string& strLibrary, const std::string& strSigil, bool bAllowFuzzy = true);
    void* FindSigil(const std::string& strLibrary, const std::string& strSigil);
    void* ResolveSigilTarget(const std::string& strLibrary, const std::string& strSigil, bool bHasOffset = false, intptr_t iOffset = 0, bool bExtractGlobal = false, bool* pbOutIsGlobal = nullptr);
    void* ExtractGlobalOperandAt(const std::string& strLibrary, void* pCodeAddress, size_t uScanSpan = 16);
    ZeusSigilScanResult AnalyzeSigilTarget(const std::string& strLibrary, void* pTargetAddress, const std::string& strFilter = "");
    bool IsGlobalVarSigil(const std::string& strSigil) const;
    void CopyToClipboard(const std::string& strContent);

    // --- State Access ---
    const std::string& GetStringResult() const { return m_strLastResult; }
    float GetVectorResult(int iIndex) const { return (iIndex >= 0 && iIndex < 3) ? m_vecLastResult[iIndex] : 0.0f; }
    const std::vector<cell>& GetLastArrayResult() const { return m_vecLastArrayResult; }
    const ZeusArraySpec& GetLastArraySpec() const { return m_stLastArraySpec; }
    bool IsLatestPointerNull() const { return (m_pLatestPointer == nullptr); }
    size_t GetEntityClassCount() const { return m_setEntityPointers.size(); }
    size_t GetFunctionCount() const { return m_mapFunctions.size(); }
    size_t GetVariableCount() const { return m_mapVariables.size(); }
    void InitTypeConversion() { m_TypeConversion.Init(); }
    void ReleaseTypeConversion() { m_TypeConversion.ReleaseTypeConversion(); }

    // --- Internal Parsing Logic (Now Public) ---
    void ParseFunctionFile(const std::string& strPath, const std::string& strClass, bool bVirt, const std::string& strLib);
    void ParseVariableFile(const std::string& strPath, const std::string& strLib);
    void ParseDerivativeFile(const std::string& strFilePath);
    void* GetTemporaryPoolPointer(cell* pAmxData, int iElements);
    void RunVacuumTest(AMX* hPlugin);
    void InitializeNativeEntityCleanup(bool bSilent = false);
    void RefreshEntityCallbackOffsets(bool bSilent = false);
    bool CanUseEntityCallback(ZeusEntityCallbackKind eKind) const;
    bool SetEntityCallback(AMX* hPlugin, int iEnt, ZeusEntityCallbackKind eKind, const char* pszCallback, bool bDisable, float fNextThink = 0.0f);
    void ClearEntityCallbacks(edict_t* pEdict, bool bResetMemberPointers = false);
    void ClearAllEntityCallbacks(bool bResetMemberPointers = false);

    // Entry points invoked by the per-ABI static entity callback thunks
    void DispatchEntityThink(void* pThis) noexcept;
    void DispatchEntityTouch(void* pThis, void* pOther) noexcept;
    void DispatchEntityUse(void* pThis, void* pActivator, void* pCaller, int iUseType, float flValue) noexcept;
    int SafePrivateToEntIndex(void* pPrivateData) noexcept;
    bool IsValidEngineEdictPointer(const edict_t* pCandidate, int* piOutIndex = nullptr) noexcept;

    // --- Data Storage ---
    ZeusTypeParser* m_pTypeParser;
    ZeusTypeConversion m_TypeConversion;
    void* m_pLatestPointer;
    float m_vecLastResult[3];
    std::vector<cell> m_vecLastArrayResult;
    ZeusArraySpec m_stLastArraySpec;
    std::string m_strLastResult;

    std::unordered_map<std::string, std::string> m_mapClassInheritance;
    std::unordered_map<std::string, ZeusFunction*> m_mapFunctions;
    std::unordered_map<std::string, ZeusFunction*> m_mapStructFunctions;
    std::unordered_map<std::string, ZeusVariable*> m_mapVariables;
    std::unordered_map<std::string, void**> m_mapVTableCache;
    std::unordered_set<std::string> m_setEntityPointers;
    std::unordered_set<std::string> m_setEdictPointers;
    std::unordered_set<std::string> m_setEntvarsPointers;
    std::unordered_map<std::string, int> m_mapBaseOffsets;
    std::unordered_map<std::string, int> m_mapPevOffsets;
    std::unordered_map<int, ZeusHookInfo*> m_mapHooks;

    static constexpr int MAX_TEMP_STRUCTS = 8;
    static constexpr int MAX_STRUCT_ELEMENTS = 4;
    static constexpr int MAX_TEMP_STRUCT_RETURNS = 32;

    float m_flTempPool[MAX_TEMP_STRUCTS][MAX_STRUCT_ELEMENTS];
    std::vector<uint8_t> m_rgTempStructReturnPool[MAX_TEMP_STRUCT_RETURNS];
    int m_iTempStructReturnIndex = 0;
    int m_iPoolIndex;
    int m_iNextHookId = 1;

    void* AllocateTempStructReturnBuffer(size_t uByteSize);
    void FlushRetiredGateways();

    // --- Active Hook Context ---
    ZeusHookInfo* m_pActiveHookContext = nullptr;
    std::uint32_t* m_pActiveEngineStack = nullptr;
    cell m_cActiveEngineReturn = 0;
    void* m_pActiveHookSretBuffer = nullptr;
    int m_iActiveHookSretSize = 0;
    void* m_pActiveHookComplexRetPtr = nullptr;
    bool m_bActiveHookComplexRetOverridden = false;
    std::vector<ZeusHookArraySlot>* m_pActiveHookArraySlots = nullptr;
    std::vector<ZeusHookScalarRefSlot>* m_pActiveHookScalarRefSlots = nullptr;
    std::vector<std::uint32_t>* m_pActiveHookPawnArgs = nullptr;
    std::vector<std::vector<uint8_t>>* m_pActiveHookScratchBuffers = nullptr;

    private:
        void ParseFunctionFileImpl(
            const std::string& strPath,
            const std::string& strClass,
            bool bVirt,
            const std::string& strLib,
            bool bReloadUpdate,
            std::unordered_set<std::string>* psetVisitedKeys);
        void ParseVariableFileImpl(
            const std::string& strPath,
            const std::string& strLib,
            bool bReloadUpdate,
            std::unordered_set<std::string>* psetVisitedKeys);
        // Unregisters an SP forward immediately, or defers it while executing inside MF_ExecuteForward.
        void UnregisterEntityForwardSafely(int iForward) noexcept;
        void FlushDeferredEntityForwards() noexcept;
        bool WriteEntityMemberCallback(void* pPrivateData, int iByteOffset, void* pCallbackFn) noexcept;

        std::unordered_map<edict_t*, ZeusEntityCallbackRecord> m_mapEntityCallbacks;
        std::unordered_map<void*, edict_t*> m_mapPrivateToEdict;
        std::vector<int> m_vecActiveEntityForwards;
        std::vector<int> m_vecDeferredFreeForwards;
        std::vector<int> m_vecActiveDispatchHookIds;
        std::vector<void*> m_vecRetiredGateways;
        int m_iEntityCleanupHookId = 0;
        bool m_bEntityCleanupReady = false;
        bool m_bCanSetThink = false;
        bool m_bCanSetTouch = false;
        bool m_bCanSetUse = false;
        int m_iOffsetThink = -1;
        int m_iOffsetTouch = -1;
        int m_iOffsetUse = -1;

        std::unordered_map<std::string, ZeusMirror> m_mapPristineMirrors;

    public:
        void CaptureLibraryMirror(const std::string& strLibrary);
};

#endif