#include "../amxxsdk/amxxmodule.h"
#include <cstring>
#include "ZeusNatives.h"
#include "ZeusFunctionManager.h"
#include "ZeusStructManager.h"
#include "ZeusEnvironment.h"
#include "ZeusLogger.h"
#include "ZeusPrivateData.h"
#include "ZeusTraceManager.h"
#include "ZeusTraceHull.h"

// Reference the globals
extern ZeusFunctionManager* g_pFunctionManager;
extern ZeusTypeParser* g_pTypeParser;
extern ZeusStructManager* g_pStructManager;
extern ZeusPrivateData* g_pPrivateData;
extern ZeusTraceManager* g_pTraceManager;
extern ZeusEngineFlavor g_eEngineFlavor;
extern std::string g_strEngineName;
extern std::vector<std::string> g_vecEntityClassNames;

inline constexpr auto ERR_FUNC_NOT_FOUND = "Zeus function '%s' not found in database.";
inline constexpr auto ERR_INVALID_HANDLE = "Invalid Zeus function handle provided.";
inline constexpr auto ERR_INVALID_TRACE = "Invalid Zeus trace handle provided.";
inline constexpr auto ERR_PARAM_CHECK = "The number of parameters must be %d instead of %d";
inline constexpr auto ERR_PARAM_MIN = "At least %d parameters required.";
inline constexpr auto ERR_NOT_VIRTUAL = "Function '%s' is not marked as virtual.";

// Custom macros
#define PARAM_CHECK(pParams, iNumber) \
{ \
    if (pParams[0] / sizeof(cell) != iNumber) \
    { \
        MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_PARAM_CHECK, iNumber, pParams[0] / sizeof(cell)); \
        return 0; \
    } \
}

#define PARAM_MIN_CHECK(pParams, iNumber) \
{ \
    if ((pParams[0] / sizeof(cell)) < iNumber) \
    { \
        MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_PARAM_MIN, iNumber); \
        return 0; \
    } \
}

#define AMXX_NATIVE(iNative) static cell AMX_NATIVE_CALL iNative (AMX *hPlugin, cell *pParams)
#define ZEUS_NATIVES(iNative) AMX_NATIVE_INFO iNative

inline namespace ZeusNatives
{
    // Native: Zeus_GetFunction(const name[], const class[] = "")
    AMXX_NATIVE(Zeus_GetFunction)
    {
        PARAM_MIN_CHECK(pParams, 1);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        int iLen;
        char* szName = MF_GetAmxString(hPlugin, pParams[1], 0, &iLen);
        char* szClass = (pParams[0] / sizeof(cell) >= 2) ? MF_GetAmxString(hPlugin, pParams[2], 1, &iLen) : (char*)"";

        ZeusFunction* pFunc = g_pFunctionManager->GetFunctionHandle(szName, szClass);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Database Error: Function '%s' is not in the JSON database.", szName);
            return 0;
        }

        if (pFunc->pOriginalAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Scan Error: Function '%s' exists, but Sigil/Signature scan failed.", szName);
            return 0;
        }

        return reinterpret_cast<cell>(pFunc);
    }

    // Native: Zeus_GetFunctionFromClass(const ent_classname[], const func_name[], const class_name[])
    AMXX_NATIVE(Zeus_GetFunctionFromClass)
    {
        PARAM_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        int len;

        char* szEntClass = MF_GetAmxString(hPlugin, pParams[1], 0, &len);
        char* szFuncName = MF_GetAmxString(hPlugin, pParams[2], 1, &len);
        char* szClassName = MF_GetAmxString(hPlugin, pParams[3], 2, &len);

        ZeusFunction* pFunc = g_pFunctionManager->GetFunctionHandle(szFuncName, szClassName);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_FUNC_NOT_FOUND, szFuncName);
            return 0;
        }

        if (!pFunc->bIsVirtual)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_NOT_VIRTUAL, szFuncName);
            return 0;
        }

        if (!pFunc->pOriginalAddress)
        {
            void* pAddr = g_pFunctionManager->ResolveVirtualAddress(pFunc, szClassName, szEntClass);
            pFunc->pOriginalAddress = pAddr;
        }

        return reinterpret_cast<cell>(pFunc);
    }

    AMXX_NATIVE(Zeus_GetFunctionFromEntity)
    {
        PARAM_MIN_CHECK(pParams, 2);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        int len;

        int iEntId = static_cast<int>(pParams[1]);
        char* szFuncName = MF_GetAmxString(hPlugin, pParams[2], 0, &len);
        char* szClassName = (pParams[0] / sizeof(cell) >= 3) ? MF_GetAmxString(hPlugin, pParams[3], 1, &len) : (char*)"";

        ZeusFunction* pFunc = g_pFunctionManager->GetFunctionHandle(szFuncName, szClassName);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_FUNC_NOT_FOUND, szFuncName);
            return 0;
        }

        if (!pFunc->bIsVirtual)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_NOT_VIRTUAL, szFuncName);
            return 0;
        }

        if (!pFunc->pOriginalAddress)
        {
            edict_t* pEdict = g_pFunctionManager->m_TypeConversion.IdToEdict(iEntId);

            if (pEdict == nullptr || pEdict->pvPrivateData == nullptr)
            {
                MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid entity ID %d or entity has no private data.", iEntId);
                return 0;
            }

            void* pAddr = g_pFunctionManager->ResolveVirtualAddressByEntity(pFunc, szClassName, pEdict);
            pFunc->pOriginalAddress = pAddr;
        }

        return reinterpret_cast<cell>(pFunc);
    }

    AMXX_NATIVE(Zeus_GetFunctionFromObject)
    {
        PARAM_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        int iLen = 0;

        void* pObject = reinterpret_cast<void*>(pParams[1]);
        char* szFuncName = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        char* szClassName = MF_GetAmxString(hPlugin, pParams[3], 1, &iLen);

        if (pObject == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid object pointer provided.");
            return 0;
        }

        ZeusFunction* pFunc = g_pFunctionManager->GetFunctionHandle(szFuncName, szClassName);
        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_FUNC_NOT_FOUND, szFuncName);
            return 0;
        }

        if (!pFunc->bIsVirtual)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_NOT_VIRTUAL, szFuncName);
            return 0;
        }

        if (pFunc->pOriginalAddress == nullptr)
        {
            pFunc->pOriginalAddress = g_pFunctionManager->ResolveVirtualAddressByObject(pFunc, szClassName, pObject);
        }

        return reinterpret_cast<cell>(pFunc);
    }

    AMXX_NATIVE(Zeus_GetFunctionAddress)
    {
        PARAM_CHECK(pParams, 1);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        ZeusFunction* pFunc = reinterpret_cast<ZeusFunction*>(pParams[1]);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_HANDLE);
            return 0;
        }

        void* pTrueAddress = pFunc->pOriginalAddress;

        if (pFunc->bIsHooked)
        {
            for (auto& stPair : g_pFunctionManager->m_mapHooks)
            {
                if (stPair.second->pFunc == pFunc || stPair.second->pOriginalAddress == pFunc->pOriginalAddress)
                {
                    pTrueAddress = stPair.second->pOriginalAddress;
                    break;
                }
            }
        }

        if (pTrueAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Failed to get address for function '%s'. It may not be resolved yet.", pFunc->strName.c_str());
            return 0;
        }

        return reinterpret_cast<cell>(pTrueAddress);
    }

    AMXX_NATIVE(Zeus_CreateFunctionFromStruct)
    {
        PARAM_MIN_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        void* pStructAddress = reinterpret_cast<void*>(pParams[1]);
        int iLen = 0;
        std::string strStructName = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        std::string strMemberName = MF_GetAmxString(hPlugin, pParams[3], 1, &iLen);

        int iNumArgs = static_cast<int>(pParams[0] / sizeof(cell));
        std::string strFuncName = (iNumArgs >= 4) ? MF_GetAmxString(hPlugin, pParams[4], 2, &iLen) : "";

        std::string strError;
        ZeusFunction* pFunc = g_pFunctionManager->ResolveFunctionFromStruct(
            pStructAddress,
            strStructName,
            strMemberName,
            strFuncName,
            &strError);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: %s", strError.c_str());
            return 0;
        }

        return reinterpret_cast<cell>(pFunc);
    }

    cell Internal_DispatchResolvedCall(AMX* hPlugin, ZeusFunction* pFunc, cell* pParams, int iFirstPawnArgIndex, bool bIsSuper)
    {
        if (g_pFunctionManager == nullptr || g_pTypeParser == nullptr)
        {
            return 0;
        }

        if (pFunc == nullptr || pFunc->pOriginalAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_HANDLE);
            return 0;
        }

        std::vector<std::uint32_t> vecStack;
        std::vector<ZeusCallArrayBinding> vecArrayBindings;
        if (!g_pFunctionManager->PrepareStack(hPlugin, pFunc, pParams, vecStack, &vecArrayBindings, iFirstPawnArgIndex))
        {
            return 0;
        }

        ZeusTypeConfig* pCfg = g_pTypeParser->GetType(pFunc->strReturnType);
        bool bReturnsFloat = (!pFunc->stReturnArray.IsArray() && ZeusFunctionManager::IsScalarFloatType(pCfg));

        cell iReturnValue = 0;
        ZeusHookInfo* pHook = nullptr;

        for (auto& stPair : g_pFunctionManager->m_mapHooks)
        {
            if (stPair.second->pFunc == pFunc || stPair.second->pOriginalAddress == pFunc->pOriginalAddress)
            {
                pHook = stPair.second;
                break;
            }
        }

        if (pHook != nullptr && pHook->bIsActive && !bIsSuper)
        {
            g_pFunctionManager->ToggleHook(pHook, false);
            iReturnValue = g_pFunctionManager->ExecuteFunction(pFunc, pFunc->pOriginalAddress, vecStack, bReturnsFloat);
            g_pFunctionManager->ToggleHook(pHook, true);
        }
        else
        {
            iReturnValue = g_pFunctionManager->ExecuteFunction(pFunc, pFunc->pOriginalAddress, vecStack, bReturnsFloat);
        }

        g_pFunctionManager->SyncCallArrayOutputs(vecArrayBindings);

        if (!pFunc->stReturnArray.IsArray() && pCfg != nullptr && !bReturnsFloat && !pCfg->bIsComplexStruct && pCfg->szHandler == "none")
        {
            if (pCfg->iSize == 1)
            {
                iReturnValue = pCfg->bIsUnsigned ? static_cast<cell>(static_cast<uint8_t>(iReturnValue)) : static_cast<cell>(static_cast<int8_t>(iReturnValue));
            }
            else if (pCfg->iSize == 2)
            {
                iReturnValue = pCfg->bIsUnsigned ? static_cast<cell>(static_cast<uint16_t>(iReturnValue)) : static_cast<cell>(static_cast<int16_t>(iReturnValue));
            }
        }

        return iReturnValue;
    }

    cell Internal_DispatchCall(AMX* hPlugin, cell* pParams, bool bIsSuper)
    {
        PARAM_MIN_CHECK(pParams, 1);
        ZeusFunction* pFunc = reinterpret_cast<ZeusFunction*>(pParams[1]);
        return Internal_DispatchResolvedCall(hPlugin, pFunc, pParams, 2, bIsSuper);
    }

    cell Internal_DispatchStructCall(AMX* hPlugin, cell* pParams, bool bIsSuper)
    {
        PARAM_MIN_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        void* pStructAddress = reinterpret_cast<void*>(pParams[1]);
        int iLen = 0;
        std::string strStructName = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        std::string strMemberName = MF_GetAmxString(hPlugin, pParams[3], 1, &iLen);

        std::string strError;
        ZeusFunction* pFunc = g_pFunctionManager->ResolveFunctionFromStruct(
            pStructAddress,
            strStructName,
            strMemberName,
            "",
            &strError);

        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: %s", strError.c_str());
            return 0;
        }

        return Internal_DispatchResolvedCall(hPlugin, pFunc, pParams, 4, bIsSuper);
    }

    AMXX_NATIVE(Zeus_CallFunction)
    {
        return Internal_DispatchCall(hPlugin, pParams, false);
    }

    AMXX_NATIVE(Zeus_CallFunctionEx)
    {
        return Internal_DispatchCall(hPlugin, pParams, true);
    }

    AMXX_NATIVE(Zeus_CallFunctionFromStruct)
    {
        return Internal_DispatchStructCall(hPlugin, pParams, false);
    }

    AMXX_NATIVE(Zeus_CallFunctionExFromStruct)
    {
        return Internal_DispatchStructCall(hPlugin, pParams, true);
    }

    AMXX_NATIVE(Zeus_GetVectorResult)
    {
        PARAM_CHECK(pParams, 1);
        cell* pOut = MF_GetAmxAddr(hPlugin, pParams[1]);
        if (pOut == nullptr || g_pFunctionManager == nullptr)
        {
            return 0;
        }

        if (g_pFunctionManager->GetLastArraySpec().IsArray() && !g_pFunctionManager->GetLastArrayResult().empty())
        {
            return g_pFunctionManager->UnflattenCellsToPawnArray(
                hPlugin,
                pOut,
                g_pFunctionManager->GetLastArraySpec(),
                g_pFunctionManager->GetLastArrayResult()) ? 1 : 0;
        }

        pOut[0] = amx_ftoc(g_pFunctionManager->GetVectorResult(0));
        pOut[1] = amx_ftoc(g_pFunctionManager->GetVectorResult(1));
        pOut[2] = amx_ftoc(g_pFunctionManager->GetVectorResult(2));

        return 1;
    }

    AMXX_NATIVE(Zeus_GetArrayResult)
    {
        PARAM_CHECK(pParams, 1);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        cell* pOut = MF_GetAmxAddr(hPlugin, pParams[1]);
        if (pOut == nullptr)
        {
            return 0;
        }

        const ZeusArraySpec& stSpec = g_pFunctionManager->GetLastArraySpec();
        const std::vector<cell>& vecRes = g_pFunctionManager->GetLastArrayResult();

        if (!stSpec.IsArray() || vecRes.empty())
        {
            return 0;
        }

        return g_pFunctionManager->UnflattenCellsToPawnArray(hPlugin, pOut, stSpec, vecRes) ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_GetStringResult)
    {
        PARAM_CHECK(pParams, 2);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        const std::string& strRes = g_pFunctionManager->GetStringResult();

        return MF_SetAmxString(hPlugin, pParams[1], strRes.c_str(), pParams[2]);
    }

    AMXX_NATIVE(Zeus_GetEngineType)
    {
        PARAM_CHECK(pParams, 0);
        return static_cast<cell>(g_eEngineFlavor);
    }

    AMXX_NATIVE(Zeus_GetEngineName)
    {
        PARAM_CHECK(pParams, 2);

        cell iLen = pParams[2];
        return MF_SetAmxString(hPlugin, pParams[1], g_strEngineName.c_str(), iLen);
    }

    AMXX_NATIVE(Zeus_IsNullPointer)
    {
        PARAM_CHECK(pParams, 0);

        if (!g_pFunctionManager)
        {
            return 1;
        }
        return static_cast<cell>(g_pFunctionManager->IsLatestPointerNull());
    }

    AMXX_NATIVE(Zeus_CreateHook)
    {
        PARAM_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        ZeusFunction* pFunc = reinterpret_cast<ZeusFunction*>(pParams[1]);

        if (!pFunc)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_HANDLE);
            return 0;
        }

        int iLen;
        char* szCallback = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);

        bool bPost = static_cast<bool>(pParams[3]);
        ZeusHookPhase ePhase = bPost ? ZeusHook_Post : ZeusHook_Pre;

        int iHookId = g_pFunctionManager->CreateHook(hPlugin, pFunc, szCallback, ePhase);

        if (iHookId == 0)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Failed to create hook for function '%s'. Address may be invalid or instructions could not be decoded.", pFunc->strName.c_str());
        }

        return iHookId;
    }

    AMXX_NATIVE(Zeus_CreateHookFromObject)
    {
        PARAM_MIN_CHECK(pParams, 4);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }
        int iLen = 0;

        void* pObject = reinterpret_cast<void*>(pParams[1]);
        char* szFuncName = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        char* szClassName = MF_GetAmxString(hPlugin, pParams[3], 1, &iLen);
        char* szCallback = MF_GetAmxString(hPlugin, pParams[4], 2, &iLen);
        bool bPost = (pParams[0] / sizeof(cell) >= 5) ? static_cast<bool>(pParams[5]) : false;

        if (pObject == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid object pointer provided.");
            return 0;
        }

        ZeusFunction* pFunc = g_pFunctionManager->GetFunctionHandle(szFuncName, szClassName);
        if (pFunc == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_FUNC_NOT_FOUND, szFuncName);
            return 0;
        }

        if (!pFunc->bIsVirtual)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_NOT_VIRTUAL, szFuncName);
            return 0;
        }

        if (pFunc->pOriginalAddress == nullptr)
        {
            pFunc->pOriginalAddress = g_pFunctionManager->ResolveVirtualAddressByObject(pFunc, szClassName, pObject);
        }

        if (pFunc->pOriginalAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Failed to resolve virtual address for '%s::%s'.", szClassName, szFuncName);
            return 0;
        }

        ZeusHookPhase ePhase = bPost ? ZeusHook_Post : ZeusHook_Pre;
        return g_pFunctionManager->CreateHook(hPlugin, pFunc, szCallback, ePhase);
    }

    AMXX_NATIVE(Zeus_RemoveHook)
    {
        PARAM_CHECK(pParams, 1);
        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iHookId = static_cast<int>(pParams[1]);

        if (!g_pFunctionManager->RemoveHook(iHookId))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Failed to remove hook. Hook ID %d is invalid or inactive.", iHookId);
            return 0;
        }

        return 1;
    }

    AMXX_NATIVE(Zeus_GetHookReturn)
    {
        PARAM_MIN_CHECK(pParams, 0);

        if (g_pFunctionManager == nullptr || g_pFunctionManager->m_pTypeParser == nullptr)
        {
            return 0;
        }

        if (g_pFunctionManager->m_pActiveHookContext == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_GetHookReturn called outside of an active hook.");
            return 0;
        }

        ZeusFunction* pFunc = g_pFunctionManager->m_pActiveHookContext->pFunc;
        ZeusTypeConfig* pCfg = g_pFunctionManager->m_pTypeParser->GetType(pFunc->strReturnType);

        cell cReturnVal = g_pFunctionManager->m_cActiveEngineReturn;

        if (g_pFunctionManager->m_pActiveHookSretBuffer != nullptr)
        {
            return reinterpret_cast<cell>(g_pFunctionManager->m_pActiveHookSretBuffer);
        }

        if (pFunc->stReturnArray.IsArray())
        {
            PARAM_MIN_CHECK(pParams, 1);
            const void* pEngineArr = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cReturnVal)));
            if (pEngineArr == nullptr)
            {
                return 0;
            }
            return g_pFunctionManager->ReadNativeArrayToPawn(
                hPlugin,
                pParams[1],
                pEngineArr,
                pFunc->strReturnType,
                pFunc->stReturnArray) ? 1 : 0;
        }

        if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            const char* szEngineString = "";
            if (cReturnVal != 0)
            {
                szEngineString = STRING(cReturnVal);
            }

            int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]));
            MF_SetAmxString(hPlugin, pParams[1], szEngineString, iMaxLen);
            return 1;
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szEngineString = reinterpret_cast<const char*>(cReturnVal);

            if (!szEngineString)
            {
                szEngineString = "";
            }

            int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]));
            MF_SetAmxString(hPlugin, pParams[1], szEngineString, iMaxLen);
            return 1;
        }
        else if (pCfg && pCfg->bIsComplexStruct)
        {
            cell* pPawnArray = MF_GetAmxAddr(hPlugin, pParams[1]);

            if (pCfg->szHandler == "VectorHandler")
            {
                pPawnArray[0] = amx_ftoc(g_pFunctionManager->GetVectorResult(0));
                pPawnArray[1] = amx_ftoc(g_pFunctionManager->GetVectorResult(1));
                pPawnArray[2] = amx_ftoc(g_pFunctionManager->GetVectorResult(2));
            }

            return 1;
        }
        else if (ZeusFunctionManager::IsScalarReferenceType(pCfg))
        {
            return g_pFunctionManager->ReadScalarReferenceToCell(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cReturnVal))),
                pFunc->strReturnType);
        }
        else if (ZeusFunctionManager::IsScalarFloatType(pCfg))
        {
            return amx_ftoc(amx_ctof(cReturnVal));
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            EHANDLE* pEhandle = reinterpret_cast<EHANDLE*>(cReturnVal);
            return pEhandle ? g_pFunctionManager->m_TypeConversion.EdictToId(pEhandle->Get()) : static_cast<cell>(ZeusInvalidEntity);
        }
        else if (g_pFunctionManager->IsEntityClass(pFunc->strReturnType))
        {
            void* pEntPtr = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cReturnVal)));
            return g_pFunctionManager->ConvertEntityPointerToId(pEntPtr, pFunc->strReturnType);
        }
        else
        {
            if (pCfg != nullptr)
            {
                if (pCfg->iSize == 1)
                {
                    return pCfg->bIsUnsigned ? static_cast<cell>(static_cast<uint8_t>(cReturnVal)) : static_cast<cell>(static_cast<int8_t>(cReturnVal));
                }
                else if (pCfg->iSize == 2)
                {
                    return pCfg->bIsUnsigned ? static_cast<cell>(static_cast<uint16_t>(cReturnVal)) : static_cast<cell>(static_cast<int16_t>(cReturnVal));
                }
            }

            return cReturnVal;
        }
    }

    AMXX_NATIVE(Zeus_SetHookReturn)
    {
        PARAM_MIN_CHECK(pParams, 1);

        if (g_pFunctionManager == nullptr || g_pTypeParser == nullptr)
        {
            return 0;
        }

        if (g_pFunctionManager->m_pActiveHookContext == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_SetHookReturn called outside of an active hook.");
            return 0;
        }

        ZeusFunction* pFunc = g_pFunctionManager->m_pActiveHookContext->pFunc;
        ZeusTypeConfig* pCfg = g_pTypeParser->GetType(pFunc->strReturnType);
        cell cRawPawnVal = pParams[1];

        if (g_pFunctionManager->m_pActiveHookSretBuffer != nullptr)
        {
            cell cSrcVal = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);
            void* pSrcStruct = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cSrcVal)));
            int iStructBytes = g_pFunctionManager->m_iActiveHookSretSize;

            if (pSrcStruct == nullptr || iStructBytes <= 0 ||
                !g_pFunctionManager->IsAddressMapped(pSrcStruct, static_cast<size_t>(iStructBytes)))
            {
                MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid struct pointer passed to Zeus_SetHookReturn for '%s'.", pFunc->strReturnType.c_str());
                return 0;
            }

            if (pSrcStruct != g_pFunctionManager->m_pActiveHookSretBuffer)
            {
                std::memcpy(g_pFunctionManager->m_pActiveHookSretBuffer, pSrcStruct, static_cast<size_t>(iStructBytes));
            }

            g_pFunctionManager->m_cActiveEngineReturn = cSrcVal;
            return 1;
        }

        if (pFunc->stReturnArray.IsArray())
        {
            static std::unordered_map<ZeusFunction*, std::vector<uint8_t>> s_mapHookReturnBuffers;
            int iElemBytes = g_pFunctionManager->GetArrayElementByteSize(pFunc->strReturnType);
            std::vector<uint8_t>& vecRetBuf = s_mapHookReturnBuffers[pFunc];
            vecRetBuf.assign(static_cast<size_t>(pFunc->stReturnArray.iTotalElements) * static_cast<size_t>(iElemBytes), 0);

            if (!g_pFunctionManager->WritePawnToNativeArray(hPlugin, cRawPawnVal, vecRetBuf.data(), pFunc->strReturnType, pFunc->stReturnArray))
            {
                return 0;
            }

            g_pFunctionManager->m_cActiveEngineReturn = reinterpret_cast<cell>(vecRetBuf.data());
            return 1;
        }

        if (pCfg && pCfg->bIsComplexStruct)
        {
            cell* pPawnArray = MF_GetAmxAddr(hPlugin, cRawPawnVal);
            float* pEngineBuffer = (g_pFunctionManager->m_pActiveHookComplexRetPtr != nullptr)
                ? reinterpret_cast<float*>(g_pFunctionManager->m_pActiveHookComplexRetPtr)
                : reinterpret_cast<float*>(g_pFunctionManager->m_cActiveEngineReturn);

            for (int i = 0; i < pCfg->iElementCount && i < 3; i++)
            {
                float flVal = amx_ctof(pPawnArray[i]);
                g_pFunctionManager->m_vecLastResult[i] = flVal;
                if (pEngineBuffer && reinterpret_cast<uintptr_t>(pEngineBuffer) >= 0x10000u)
                {
                    pEngineBuffer[i] = flVal;
                }
            }
            g_pFunctionManager->m_bActiveHookComplexRetOverridden = true;
            return 1;
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            const char* szNewString = MF_GetAmxString(hPlugin, cRawPawnVal, 0, nullptr);
            g_pFunctionManager->m_cActiveEngineReturn = static_cast<cell>(ALLOC_STRING(szNewString));
            return 1;
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szNewString = MF_GetAmxString(hPlugin, cRawPawnVal, 0, nullptr);
            g_pFunctionManager->m_cActiveEngineReturn = reinterpret_cast<cell>(szNewString);
            return 1;
        }
        else if (g_pFunctionManager->IsEntityClass(pFunc->strReturnType))
        {
            int iEntityId = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal));
            g_pFunctionManager->m_cActiveEngineReturn = reinterpret_cast<cell>(
                g_pFunctionManager->ConvertEntityIdToPointer(iEntityId, pFunc->strReturnType));
            return 1;
        }
        else if (ZeusFunctionManager::IsScalarReferenceType(pCfg))
        {
            static std::unordered_map<ZeusFunction*, std::vector<uint8_t>> s_mapScalarRefReturnBuffers;
            const int iElemBytes = std::max(1, g_pFunctionManager->GetArrayElementByteSize(pFunc->strReturnType));
            std::vector<uint8_t>& vecRetBuf = s_mapScalarRefReturnBuffers[pFunc];
            vecRetBuf.assign(static_cast<size_t>(iElemBytes), 0);

            const cell cVal = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);
            g_pFunctionManager->WriteScalarCellToNative(vecRetBuf.data(), pFunc->strReturnType, cVal);
            g_pFunctionManager->m_cActiveEngineReturn = reinterpret_cast<cell>(vecRetBuf.data());
            return 1;
        }
        else
        {
            g_pFunctionManager->m_cActiveEngineReturn = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);
            return 1;
        }
    }

    AMXX_NATIVE(Zeus_SetHookParam)
    {
        PARAM_CHECK(pParams, 2);

        if (g_pFunctionManager == nullptr || g_pFunctionManager->m_pTypeParser == nullptr)
        {
            return 0;
        }

        if (g_pFunctionManager->m_pActiveHookContext == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_SetHookParam called outside of an active hook.");
            return 0;
        }

        int iPawnIndex = static_cast<int>(pParams[1]);
        ZeusFunction* pFunc = g_pFunctionManager->m_pActiveHookContext->pFunc;

        int iMaxParams = pFunc->vecArgumentTypes.size();

        if (!pFunc->strClassName.empty())
        {
            iMaxParams += 1;
        }

        if (iPawnIndex < 1 || iPawnIndex > iMaxParams)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_SetHookParam index %d is out of bounds.", iPawnIndex);
            return 0;
        }

        int iStackIndex = iPawnIndex - 1;
        std::string strType = "";
        ZeusArraySpec stTargetArray;
        int iArgArrayIdx = -1;

        if (!pFunc->strClassName.empty())
        {
            if (iStackIndex == 0)
            {
                strType = pFunc->strClassName;
            }
            else
            {
                iArgArrayIdx = iStackIndex - 1;
                strType = pFunc->vecArgumentTypes[iArgArrayIdx];
            }
        }
        else
        {
            iArgArrayIdx = iStackIndex;
            strType = pFunc->vecArgumentTypes[iArgArrayIdx];
        }

        if (iArgArrayIdx >= 0 && static_cast<size_t>(iArgArrayIdx) < pFunc->vecArgumentArrays.size())
        {
            stTargetArray = pFunc->vecArgumentArrays[static_cast<size_t>(iArgArrayIdx)];
        }

        ZeusTypeConfig* pCfg = g_pFunctionManager->m_pTypeParser->GetType(strType);
        cell cRawPawnVal = pParams[2];
        int iPhysicalStackOffset = 0;

        if (g_pFunctionManager->HasHiddenReturnPointer(pFunc))
        {
            #ifdef ZEUS_IS_WINDOWS
            if (pFunc->strClassName.empty() || iStackIndex > 0)
            {
                iPhysicalStackOffset += 1;
            }
            #else
            iPhysicalStackOffset += 1;
            #endif
        }

        for (int i = 0; i < iStackIndex; i++)
        {
            std::string strIterType = "";
            ZeusArraySpec stIterArray;
            int iIterArgIdx = -1;

            if (!pFunc->strClassName.empty())
            {
                if (i == 0)
                {
                    strIterType = pFunc->strClassName;
                }
                else
                {
                    iIterArgIdx = i - 1;
                    strIterType = pFunc->vecArgumentTypes[iIterArgIdx];
                }
            }
            else
            {
                iIterArgIdx = i;
                strIterType = pFunc->vecArgumentTypes[iIterArgIdx];
            }

            if (iIterArgIdx >= 0 && static_cast<size_t>(iIterArgIdx) < pFunc->vecArgumentArrays.size())
            {
                stIterArray = pFunc->vecArgumentArrays[static_cast<size_t>(iIterArgIdx)];
            }

            ZeusTypeConfig* pIterCfg = g_pFunctionManager->m_pTypeParser->GetType(strIterType);

            if (!stIterArray.IsArray() && pIterCfg && pIterCfg->bIsComplexStruct && pIterCfg->ePassMechanism == Pass_Value)
            {
                iPhysicalStackOffset += pIterCfg->iElementCount;
            }
            else if (!stIterArray.IsArray() && pIterCfg && pIterCfg->szHandler == "EhandleHandler")
            {
                iPhysicalStackOffset += 2;
            }
            else if (!stIterArray.IsArray() && pIterCfg && pIterCfg->szBaseType == "float" && pIterCfg->iSize == 8 && pIterCfg->ePassMechanism == Pass_Value)
            {
                iPhysicalStackOffset += 2;
            }
            else
            {
                iPhysicalStackOffset += 1;
            }
        }

        // --- APPLY MODIFICATION ---
        if (stTargetArray.IsArray())
        {
            if (g_pFunctionManager->m_pActiveHookScratchBuffers == nullptr)
            {
                return 0;
            }

            int iElemBytes = g_pFunctionManager->GetArrayElementByteSize(strType);
            g_pFunctionManager->m_pActiveHookScratchBuffers->emplace_back(
                static_cast<size_t>(stTargetArray.iTotalElements) * static_cast<size_t>(iElemBytes),
                0);
            std::vector<uint8_t>& vecScratch = g_pFunctionManager->m_pActiveHookScratchBuffers->back();

            if (!g_pFunctionManager->WritePawnToNativeArray(hPlugin, cRawPawnVal, vecScratch.data(), strType, stTargetArray))
            {
                return 0;
            }

            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(vecScratch.data());

            if (g_pFunctionManager->m_pActiveHookArraySlots != nullptr)
            {
                for (ZeusHookArraySlot& stSlot : *g_pFunctionManager->m_pActiveHookArraySlots)
                {
                    if (stSlot.uPhysicalStackIndex == static_cast<size_t>(iPhysicalStackOffset))
                    {
                        g_pFunctionManager->ReadNativeArrayToCells(vecScratch.data(), strType, stTargetArray, stSlot.vecBaselineCells);
                        g_pFunctionManager->BuildPawnArrayImage(stTargetArray, stSlot.vecBaselineCells, stSlot.vecPawnImage);
                        stSlot.bOverriddenByNative = true;
                        break;
                    }
                }
            }

            return 1;
        }
        else if (g_pFunctionManager->IsEntityClass(strType))
        {
            int iEntityId = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal));
            void* pInstance = g_pFunctionManager->ConvertEntityIdToPointer(iEntityId, strType);

            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(pInstance);
        }
        else if (pCfg && pCfg->bIsComplexStruct)
        {
            cell* pPawnArray = MF_GetAmxAddr(hPlugin, cRawPawnVal);

            if (pCfg->ePassMechanism == Pass_Value)
            {
                for (int i = 0; i < pCfg->iElementCount; i++)
                {
                    g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset + i] = static_cast<std::uint32_t>(pPawnArray[i]);
                }
            }
            else
            {
                if (g_pFunctionManager->m_pActiveHookScratchBuffers != nullptr)
                {
                    g_pFunctionManager->m_pActiveHookScratchBuffers->emplace_back(
                        static_cast<size_t>(pCfg->iElementCount) * sizeof(float),
                        0);
                    float* pTempFloats = reinterpret_cast<float*>(g_pFunctionManager->m_pActiveHookScratchBuffers->back().data());
                    for (int i = 0; i < pCfg->iElementCount; i++)
                    {
                        pTempFloats[i] = amx_ctof(pPawnArray[i]);
                    }
                    g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(pTempFloats);
                }
                else
                {
                    void* pTempMem = g_pFunctionManager->GetTemporaryPoolPointer(pPawnArray, pCfg->iElementCount);
                    g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(pTempMem);
                }
            }

            if (g_pFunctionManager->m_pActiveHookArraySlots != nullptr)
            {
                for (ZeusHookArraySlot& stSlot : *g_pFunctionManager->m_pActiveHookArraySlots)
                {
                    if (stSlot.uPhysicalStackIndex == static_cast<size_t>(iPhysicalStackOffset))
                    {
                        stSlot.vecBaselineCells.assign(pPawnArray, pPawnArray + pCfg->iElementCount);
                        g_pFunctionManager->BuildPawnArrayImage(stSlot.stArray, stSlot.vecBaselineCells, stSlot.vecPawnImage);
                        stSlot.bOverriddenByNative = true;
                        break;
                    }
                }
            }
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            const char* szNewString = MF_GetAmxString(hPlugin, cRawPawnVal, 0, nullptr);
            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = static_cast<std::uint32_t>(ALLOC_STRING(szNewString));
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szNewString = MF_GetAmxString(hPlugin, cRawPawnVal, 0, nullptr);
            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(szNewString);
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            int iEntityId = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal));
            edict_t* pEdict = g_pFunctionManager->m_TypeConversion.IdToEdict(iEntityId);

            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(pEdict);
            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset + 1] = pEdict ? pEdict->serialnumber : 0;
        }
        else if (pCfg && pCfg->szBaseType == "float" && pCfg->iSize == 8 && pCfg->ePassMechanism == Pass_Value)
        {
            cell cValue = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);
            double dVal = static_cast<double>(amx_ctof(cValue));
            std::uint32_t uWords[2] = { 0, 0 };
            std::memcpy(uWords, &dVal, sizeof(double));
            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = uWords[0];
            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset + 1] = uWords[1];
        }
        else if (ZeusFunctionManager::IsScalarReferenceType(pCfg))
        {
            cell cValue = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);

            if (pCfg->bIsUnsigned && cValue < 0)
            {
                Zeus::AmxxLogEx("[Zeus] ERROR: Plugin passed negative value ({}) to an unsigned hook parameter. Clamped to 0.", cValue);
                cValue = 0;
            }

            const int iElemBytes = std::max(1, g_pFunctionManager->GetArrayElementByteSize(strType));
            bool bHandledViaSlot = false;

            if (g_pFunctionManager->m_pActiveHookScalarRefSlots != nullptr)
            {
                for (ZeusHookScalarRefSlot& stRef : *g_pFunctionManager->m_pActiveHookScalarRefSlots)
                {
                    if (stRef.uPhysicalStackIndex == static_cast<size_t>(iPhysicalStackOffset))
                    {
                        stRef.vecOverrideNativeBytes.assign(static_cast<size_t>(iElemBytes), 0);
                        g_pFunctionManager->WriteScalarCellToNative(stRef.vecOverrideNativeBytes.data(), strType, cValue);
                        stRef.bOverriddenByNative = true;
                        g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] =
                            reinterpret_cast<std::uint32_t>(stRef.vecOverrideNativeBytes.data());
                        if (g_pFunctionManager->m_pActiveHookPawnArgs != nullptr &&
                            stRef.uPawnArgIndex < g_pFunctionManager->m_pActiveHookPawnArgs->size())
                        {
                            (*g_pFunctionManager->m_pActiveHookPawnArgs)[stRef.uPawnArgIndex] = static_cast<std::uint32_t>(cValue);
                        }
                        bHandledViaSlot = true;
                        break;
                    }
                }
            }

            if (!bHandledViaSlot && g_pFunctionManager->m_pActiveHookScratchBuffers != nullptr)
            {
                g_pFunctionManager->m_pActiveHookScratchBuffers->emplace_back(static_cast<size_t>(iElemBytes), 0);
                uint8_t* pBuf = g_pFunctionManager->m_pActiveHookScratchBuffers->back().data();
                g_pFunctionManager->WriteScalarCellToNative(pBuf, strType, cValue);
                g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = reinterpret_cast<std::uint32_t>(pBuf);
            }
        }
        else
        {
            cell cValue = g_pFunctionManager->UnwrapPawnCell(hPlugin, cRawPawnVal);

            if (pCfg && pCfg->bIsUnsigned && cValue < 0)
            {
                Zeus::AmxxLogEx("[Zeus] ERROR: Plugin passed negative value ({}) to an unsigned hook parameter. Clamped to 0.", cValue);
                cValue = 0;
            }

            g_pFunctionManager->m_pActiveEngineStack[iPhysicalStackOffset] = static_cast<std::uint32_t>(cValue);
        }

        return 1;
    }

    static cell ReadStructExtendedMember(
        AMX* hPlugin,
        void* pStructBase,
        const ZeusStructMember* pMember,
        cell* pParams,
        int iFirstExtraArgIdx)
    {
        if (pStructBase == nullptr || pMember == nullptr || g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        uint8_t* pMemberSlot = reinterpret_cast<uint8_t*>(pStructBase) + pMember->m_iOffset;

        if (pMember->m_eType == ZeusStructType::TYPE_CHAR_ARRAY)
        {
            if (iNumArgs < iFirstExtraArgIdx + 1)
            {
                return 0;
            }
            int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[iFirstExtraArgIdx + 1]));
            MF_SetAmxString(hPlugin, pParams[iFirstExtraArgIdx], reinterpret_cast<const char*>(pMemberSlot), iMaxLen);
            return 1;
        }

        if (pMember->m_eType == ZeusStructType::TYPE_STRUCT_ARRAY)
        {
            int iElemIdx = (iNumArgs >= iFirstExtraArgIdx)
                ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[iFirstExtraArgIdx]))
                : 0;
            if (iElemIdx < 0 || iElemIdx >= pMember->m_stArray.iTotalElements)
            {
                return 0;
            }
            const uint8_t* pArrayBase = pMember->m_bIsPointer
                ? *reinterpret_cast<const uint8_t* const*>(pMemberSlot)
                : pMemberSlot;
            if (pArrayBase == nullptr)
            {
                return 0;
            }
            return reinterpret_cast<cell>(pArrayBase + static_cast<size_t>(iElemIdx) * static_cast<size_t>(pMember->m_iElementByteSize));
        }

        if (pMember->m_eType == ZeusStructType::TYPE_ARRAY)
        {
            if (iNumArgs < iFirstExtraArgIdx)
            {
                return 0;
            }
            const void* pArrayData = pMember->m_bIsPointer
                ? *reinterpret_cast<void* const*>(pMemberSlot)
                : static_cast<const void*>(pMemberSlot);
            if (pArrayData == nullptr)
            {
                return 0;
            }
            return g_pFunctionManager->ReadNativeArrayToPawn(
                hPlugin,
                pParams[iFirstExtraArgIdx],
                pArrayData,
                pMember->m_strType,
                pMember->m_stArray) ? 1 : 0;
        }

        return 0;
    }

    static cell WriteStructExtendedMember(
        AMX* hPlugin,
        void* pStructBase,
        const ZeusStructMember* pMember,
        cell* pParams,
        int iValueArgIdx)
    {
        if (pStructBase == nullptr || pMember == nullptr || g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        if (iNumArgs < iValueArgIdx)
        {
            return 0;
        }

        uint8_t* pMemberSlot = reinterpret_cast<uint8_t*>(pStructBase) + pMember->m_iOffset;

        if (pMember->m_eType == ZeusStructType::TYPE_CHAR_ARRAY)
        {
            const char* szStr = MF_GetAmxString(hPlugin, pParams[iValueArgIdx], 2, nullptr);
            int iBufSize = pMember->m_stArray.iTotalElements;
            if (iBufSize > 0)
            {
                char* pDest = reinterpret_cast<char*>(pMemberSlot);
                std::strncpy(pDest, szStr, static_cast<size_t>(iBufSize - 1));
                pDest[iBufSize - 1] = '\0';
            }
            return 1;
        }

        if (pMember->m_eType == ZeusStructType::TYPE_ARRAY)
        {
            void* pArrayData = pMember->m_bIsPointer
                ? *reinterpret_cast<void**>(pMemberSlot)
                : static_cast<void*>(pMemberSlot);
            if (pArrayData == nullptr)
            {
                return 0;
            }
            return g_pFunctionManager->WritePawnToNativeArray(
                hPlugin,
                pParams[iValueArgIdx],
                pArrayData,
                pMember->m_strType,
                pMember->m_stArray) ? 1 : 0;
        }

        return 0;
    }

    static cell DispatchStructMemberRead(
        AMX* hPlugin,
        void* pBaseAddress,
        const ZeusStructMember* pMember,
        cell* pParams,
        int iFirstExtraArgIdx)
    {
        if (g_pStructManager == nullptr || pBaseAddress == nullptr || pMember == nullptr)
        {
            return 0;
        }

        if (pMember->m_eType == ZeusStructType::TYPE_ARRAY ||
            pMember->m_eType == ZeusStructType::TYPE_CHAR_ARRAY ||
            pMember->m_eType == ZeusStructType::TYPE_STRUCT_ARRAY)
        {
            return ReadStructExtendedMember(hPlugin, pBaseAddress, pMember, pParams, iFirstExtraArgIdx);
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        if (pMember->m_eType == ZeusStructType::TYPE_INT &&
            pMember->m_bIsPointer &&
            !pMember->m_strBaseStruct.empty() &&
            iNumArgs >= iFirstExtraArgIdx)
        {
            int iElemIdx = (g_pFunctionManager != nullptr)
                ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[iFirstExtraArgIdx]))
                : static_cast<int>(pParams[iFirstExtraArgIdx]);
            if (iElemIdx < 0)
            {
                return 0;
            }
            const uint8_t* pSlot = reinterpret_cast<const uint8_t*>(pBaseAddress) + pMember->m_iOffset;
            const uint8_t* pTargetBase = *reinterpret_cast<const uint8_t* const*>(pSlot);
            if (pTargetBase == nullptr)
            {
                return 0;
            }
            return reinterpret_cast<cell>(pTargetBase + static_cast<size_t>(iElemIdx) * static_cast<size_t>(pMember->m_iElementByteSize));
        }

        ZeusStructData stData;
        if (!g_pStructManager->ReadMemberFromAddress(pBaseAddress, pMember, stData))
        {
            return 0;
        }

        switch (pMember->m_eType)
        {
        case ZeusStructType::TYPE_INT:
        case ZeusStructType::TYPE_FLOAT:
        case ZeusStructType::TYPE_EDICT:
        case ZeusStructType::TYPE_STRUCT:
        {
            return stData.cValue;
        }
        case ZeusStructType::TYPE_STRING:
        case ZeusStructType::TYPE_CSTRING:
        {
            if (iNumArgs >= iFirstExtraArgIdx + 1)
            {
                int iMaxLen = (g_pFunctionManager != nullptr)
                    ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[iFirstExtraArgIdx + 1]))
                    : static_cast<int>(pParams[iFirstExtraArgIdx + 1]);
                MF_SetAmxString(hPlugin, pParams[iFirstExtraArgIdx], stData.strValue.c_str(), iMaxLen);
            }
            return 1;
        }
        case ZeusStructType::TYPE_VECTOR:
        {
            if (iNumArgs >= iFirstExtraArgIdx)
            {
                cell* pPawnArray = MF_GetAmxAddr(hPlugin, pParams[iFirstExtraArgIdx]);
                int iVecCount = (pMember->m_iElementCount > 0 && pMember->m_iElementCount <= 3) ? pMember->m_iElementCount : 3;
                for (int i = 0; i < iVecCount; i++)
                {
                    pPawnArray[i] = amx_ftoc(stData.fVector[i]);
                }
            }
            return 1;
        }
        default:
        {
            return 0;
        }
        }
    }

    static cell DispatchStructMemberWrite(
        AMX* hPlugin,
        void* pBaseAddress,
        const ZeusStructMember* pMember,
        const char* szMemberName,
        cell* pParams,
        int iValueArgIdx,
        int iStringBufSlot)
    {
        if (g_pStructManager == nullptr || pBaseAddress == nullptr || pMember == nullptr)
        {
            return 0;
        }

        if (pMember->m_eType == ZeusStructType::TYPE_ARRAY || pMember->m_eType == ZeusStructType::TYPE_CHAR_ARRAY)
        {
            return WriteStructExtendedMember(hPlugin, pBaseAddress, pMember, pParams, iValueArgIdx);
        }

        if (pMember->m_eType == ZeusStructType::TYPE_STRUCT || pMember->m_eType == ZeusStructType::TYPE_STRUCT_ARRAY)
        {
            Zeus::AmxxLogEx("[Structs] Error: Cannot overwrite embedded struct member '{}' by value. Use Zeus_GetStructMember to get its address.",
                szMemberName ? szMemberName : "");
            return 0;
        }

        ZeusStructData stData;

        switch (pMember->m_eType)
        {
        case ZeusStructType::TYPE_INT:
        case ZeusStructType::TYPE_FLOAT:
        case ZeusStructType::TYPE_EDICT:
        {
            stData.cValue = (g_pFunctionManager != nullptr)
                ? g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[iValueArgIdx])
                : pParams[iValueArgIdx];
            break;
        }
        case ZeusStructType::TYPE_STRING:
        case ZeusStructType::TYPE_CSTRING:
        {
            stData.strValue = MF_GetAmxString(hPlugin, pParams[iValueArgIdx], iStringBufSlot, nullptr);
            break;
        }
        case ZeusStructType::TYPE_VECTOR:
        {
            cell* pPawnArray = MF_GetAmxAddr(hPlugin, pParams[iValueArgIdx]);
            int iVecCount = (pMember->m_iElementCount > 0 && pMember->m_iElementCount <= 3) ? pMember->m_iElementCount : 3;
            for (int i = 0; i < iVecCount; i++)
            {
                stData.fVector[i] = amx_ctof(pPawnArray[i]);
            }
            break;
        }
        default:
        {
            return 0;
        }
        }

        return g_pStructManager->WriteMemberToAddress(pBaseAddress, pMember, stData) ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_GetEntVar)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pStructManager == nullptr || g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iEntityId = static_cast<int>(pParams[1]);
        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);

        if (szMemberName == nullptr)
        {
            return 0;
        }

        ZeusStructMember* pMember = g_pStructManager->GetStructMember("entvars_t", szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown entvars_t member '%s'.", szMemberName);
            return 0;
        }

        entvars_t* pEntvars = g_pFunctionManager->m_TypeConversion.IdToEntvars(iEntityId);
        return DispatchStructMemberRead(hPlugin, pEntvars, pMember, pParams, 3);
    }

    AMXX_NATIVE(Zeus_SetEntVar)
    {
        PARAM_CHECK(pParams, 3);

        if (g_pStructManager == nullptr || g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iEntityId = static_cast<int>(pParams[1]);
        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);

        ZeusStructMember* pMember = g_pStructManager->GetStructMember("entvars_t", szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown entvars_t member '%s'.", szMemberName);
            return 0;
        }

        entvars_t* pEntvars = g_pFunctionManager->m_TypeConversion.IdToEntvars(iEntityId);
        return DispatchStructMemberWrite(hPlugin, pEntvars, pMember, szMemberName, pParams, 3, 1);
    }

    AMXX_NATIVE(Zeus_GetGlobalVar)
    {
        PARAM_MIN_CHECK(pParams, 1);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[1], 0, nullptr);

        ZeusStructMember* pMember = g_pStructManager->GetStructMember("globalvars_t", szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown globalvars_t member '%s'.", szMemberName);
            return 0;
        }

        return DispatchStructMemberRead(hPlugin, gpGlobals, pMember, pParams, 2);
    }

    AMXX_NATIVE(Zeus_SetGlobalVar)
    {
        PARAM_CHECK(pParams, 2);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[1], 0, nullptr);

        ZeusStructMember* pMember = g_pStructManager->GetStructMember("globalvars_t", szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown globalvars_t member '%s'.", szMemberName);
            return 0;
        }

        return DispatchStructMemberWrite(hPlugin, gpGlobals, pMember, szMemberName, pParams, 2, 1);
    }

    AMXX_NATIVE(Zeus_GetVariable)
    {
        PARAM_MIN_CHECK(pParams, 1);

        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iLen = 0;
        char* szName = MF_GetAmxString(hPlugin, pParams[1], 0, &iLen);
        ZeusVariable* pVar = g_pFunctionManager->GetVariableHandle(szName);

        if (pVar == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Database Error: Variable '%s' is not in the JSON database.", szName);
            return 0;
        }

        if (pVar->pAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Scan Error: Variable '%s' exists, but Sigil/Signature/Symbol scan failed.", szName);
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        ZeusTypeConfig* pCfg = (g_pTypeParser != nullptr) ? g_pTypeParser->GetType(pVar->strReturnType) : nullptr;

        // Handle fixed/multi-dimensional global arrays configured via "array_size"
        if (pVar->stArray.IsArray())
        {
            bool bIsExternalPtr = (!pVar->strReturnType.empty() &&
                pVar->strReturnType.back() == '*' &&
                !g_pFunctionManager->IsEntityClass(pVar->strReturnType));

            const void* pArrayData = bIsExternalPtr
                ? *reinterpret_cast<void* const*>(pVar->pAddress)
                : static_cast<const void*>(pVar->pAddress);

            if (bIsExternalPtr)
            {
                g_pFunctionManager->m_pLatestPointer = const_cast<void*>(pArrayData);
            }

            if (pArrayData == nullptr)
            {
                return 0;
            }

            if (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsExternalPtr && !pVar->stArray.IsMultiDim())
            {
                PARAM_MIN_CHECK(pParams, 3);
                int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]));
                MF_SetAmxString(hPlugin, pParams[2], reinterpret_cast<const char*>(pArrayData), iMaxLen);
                return 1;
            }

            PARAM_MIN_CHECK(pParams, 2);
            return g_pFunctionManager->ReadNativeArrayToPawn(
                hPlugin,
                pParams[2],
                pArrayData,
                pVar->strReturnType,
                pVar->stArray) ? 1 : 0;
        }

        bool bIsStringT = (pCfg != nullptr && pCfg->szHandler == "StringTHandler");
        bool bIsString = ZeusFunctionManager::IsCStringType(pCfg);
        bool bIsStruct = (pCfg != nullptr && pCfg->bIsComplexStruct);

        if (bIsStringT || bIsString)
        {
            PARAM_MIN_CHECK(pParams, 3);
            int iElement = (iNumArgs >= 4) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[4])) : 0;
            const char* szString = "";

            if (bIsStringT)
            {
                int iStringPoolIndex = *(reinterpret_cast<int*>(pVar->pAddress) + iElement);
                if (iStringPoolIndex != 0)
                {
                    szString = STRING(iStringPoolIndex);
                }
            }
            else if (pCfg->ePassMechanism == Pass_Pointer)
            {
                const char* pPtr = *(reinterpret_cast<const char**>(pVar->pAddress) + iElement);
                g_pFunctionManager->m_pLatestPointer = const_cast<char*>(pPtr);
                if (pPtr != nullptr)
                {
                    szString = pPtr;
                }
            }
            else
            {
                szString = reinterpret_cast<const char*>(pVar->pAddress) + (iElement * pCfg->iSize);
            }

            int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]));
            MF_SetAmxString(hPlugin, pParams[2], szString, iMaxLen);
            return 1;
        }
        else if (bIsStruct)
        {
            PARAM_MIN_CHECK(pParams, 2);
            int iElement = (iNumArgs >= 3) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3])) : 0;
            cell* pOutputArray = MF_GetAmxAddr(hPlugin, pParams[2]);
            const float* pStruct = reinterpret_cast<const float*>(
                reinterpret_cast<const char*>(pVar->pAddress) + (iElement * pCfg->iSize));

            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pOutputArray[i] = amx_ftoc(pStruct[i]);
            }
            return 1;
        }
        else if (pCfg != nullptr && pCfg->szBaseType == "float")
        {
            int iElement = (iNumArgs >= 2) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2])) : 0;
            float flVal = (pCfg->iSize == 8)
                ? static_cast<float>(*(reinterpret_cast<const double*>(pVar->pAddress) + iElement))
                : *(reinterpret_cast<const float*>(pVar->pAddress) + iElement);
            return amx_ftoc(flVal);
        }
        else if (pCfg != nullptr && pCfg->szHandler == "EhandleHandler")
        {
            int iElement = (iNumArgs >= 2) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2])) : 0;
            EHANDLE* pEhandle = reinterpret_cast<EHANDLE*>(pVar->pAddress) + iElement;
            return g_pFunctionManager->m_TypeConversion.EdictToId(pEhandle->Get());
        }
        else if (g_pFunctionManager->IsEntityClass(pVar->strReturnType))
        {
            int iElement = (iNumArgs >= 2) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2])) : 0;
            void* pEntPtr = *(reinterpret_cast<void**>(pVar->pAddress) + iElement);
            g_pFunctionManager->m_pLatestPointer = pEntPtr;

            return g_pFunctionManager->ConvertEntityPointerToId(pEntPtr, pVar->strReturnType);
        }
        else if (pCfg == nullptr &&
            g_pStructManager != nullptr &&
            !pVar->strReturnType.empty() &&
            pVar->strReturnType.back() != '*' &&
            g_pStructManager->HasStruct(pVar->strReturnType))
        {
            int iElement = (iNumArgs >= 2) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2])) : 0;
            int iStructSize = g_pStructManager->GetStructSize(pVar->strReturnType);
            void* pStructInstance = reinterpret_cast<char*>(pVar->pAddress) + (iElement * iStructSize);
            g_pFunctionManager->m_pLatestPointer = pStructInstance;
            return reinterpret_cast<cell>(pStructInstance);
        }
        else
        {
            int iElement = (iNumArgs >= 2) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2])) : 0;
            int iSize = (pCfg != nullptr) ? pCfg->iSize : 4;
            bool bIsUnsigned = (pCfg != nullptr) ? pCfg->bIsUnsigned : false;
            const char* pSlot = reinterpret_cast<const char*>(pVar->pAddress) + (iElement * iSize);

            cell cResult = 0;
            if (iSize == 1)
            {
                cResult = bIsUnsigned
                    ? static_cast<cell>(*reinterpret_cast<const uint8_t*>(pSlot))
                    : static_cast<cell>(*reinterpret_cast<const int8_t*>(pSlot));
            }
            else if (iSize == 2)
            {
                cResult = bIsUnsigned
                    ? static_cast<cell>(*reinterpret_cast<const uint16_t*>(pSlot))
                    : static_cast<cell>(*reinterpret_cast<const int16_t*>(pSlot));
            }
            else
            {
                cResult = bIsUnsigned
                    ? static_cast<cell>(*reinterpret_cast<const uint32_t*>(pSlot))
                    : static_cast<cell>(*reinterpret_cast<const int32_t*>(pSlot));
            }

            if (!pVar->strReturnType.empty() && pVar->strReturnType.back() == '*')
            {
                g_pFunctionManager->m_pLatestPointer = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cResult)));
            }

            if (pCfg != nullptr && pCfg->bIsBoolean)
            {
                return (cResult != 0) ? 1 : 0;
            }

            return cResult;
        }
    }

    AMXX_NATIVE(Zeus_SetVariable)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iLen = 0;
        char* szName = MF_GetAmxString(hPlugin, pParams[1], 0, &iLen);
        ZeusVariable* pVar = g_pFunctionManager->GetVariableHandle(szName);

        if (pVar == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Database Error: Variable '%s' is not in the JSON database.", szName);
            return 0;
        }

        if (pVar->pAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Scan Error: Variable '%s' exists, but Sigil/Signature/Symbol scan failed.", szName);
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        int iElement = (iNumArgs >= 3) ? static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3])) : 0;
        ZeusTypeConfig* pCfg = (g_pTypeParser != nullptr) ? g_pTypeParser->GetType(pVar->strReturnType) : nullptr;

        // Handle fixed/multi-dimensional global arrays configured via "array_size"
        if (pVar->stArray.IsArray())
        {
            bool bIsExternalPtr = (!pVar->strReturnType.empty() &&
                pVar->strReturnType.back() == '*' &&
                !g_pFunctionManager->IsEntityClass(pVar->strReturnType));

            void* pArrayData = bIsExternalPtr
                ? *reinterpret_cast<void**>(pVar->pAddress)
                : pVar->pAddress;

            if (pArrayData == nullptr)
            {
                return 0;
            }

            if (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsExternalPtr && !pVar->stArray.IsMultiDim())
            {
                const char* szNewString = MF_GetAmxString(hPlugin, pParams[2], 1, nullptr);
                int iBufBytes = pVar->stArray.iTotalElements;
                if (iBufBytes > 0)
                {
                    char* pDest = reinterpret_cast<char*>(pArrayData);
                    std::strncpy(pDest, szNewString, static_cast<size_t>(iBufBytes - 1));
                    pDest[iBufBytes - 1] = '\0';
                }
                return 1;
            }

            return g_pFunctionManager->WritePawnToNativeArray(
                hPlugin,
                pParams[2],
                pArrayData,
                pVar->strReturnType,
                pVar->stArray) ? 1 : 0;
        }

        bool bIsStringT = (pCfg != nullptr && pCfg->szHandler == "StringTHandler");
        bool bIsString = ZeusFunctionManager::IsCStringType(pCfg);
        bool bIsStruct = (pCfg != nullptr && pCfg->bIsComplexStruct);

        if (bIsStringT || bIsString)
        {
            const char* szNewString = MF_GetAmxString(hPlugin, pParams[2], 1, nullptr);

            if (bIsStringT)
            {
                *(reinterpret_cast<int*>(pVar->pAddress) + iElement) = ALLOC_STRING(szNewString);
            }
            else if (pCfg->ePassMechanism == Pass_Pointer)
            {
                *(reinterpret_cast<const char**>(pVar->pAddress) + iElement) = szNewString;
            }
            else if (pCfg->iSize > 0)
            {
                char* pDest = reinterpret_cast<char*>(pVar->pAddress) + (iElement * pCfg->iSize);
                std::strncpy(pDest, szNewString, static_cast<size_t>(pCfg->iSize - 1));
                pDest[pCfg->iSize - 1] = '\0';
            }
            return 1;
        }
        else if (bIsStruct)
        {
            cell* pInputArray = MF_GetAmxAddr(hPlugin, pParams[2]);
            float* pStruct = reinterpret_cast<float*>(
                reinterpret_cast<char*>(pVar->pAddress) + (iElement * pCfg->iSize));

            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pStruct[i] = amx_ctof(pInputArray[i]);
            }
            return 1;
        }
        else if (pCfg != nullptr && pCfg->szBaseType == "float")
        {
            float flVal = amx_ctof(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]));
            if (pCfg->iSize == 8)
            {
                *(reinterpret_cast<double*>(pVar->pAddress) + iElement) = static_cast<double>(flVal);
            }
            else
            {
                *(reinterpret_cast<float*>(pVar->pAddress) + iElement) = flVal;
            }
            return 1;
        }
        else if (pCfg != nullptr && pCfg->szHandler == "EhandleHandler")
        {
            int iTargetEnt = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]));
            edict_t* pTargetEdict = g_pFunctionManager->m_TypeConversion.IdToEdict(iTargetEnt);
            (reinterpret_cast<EHANDLE*>(pVar->pAddress) + iElement)->Set(pTargetEdict);
            return 1;
        }
        else if (g_pFunctionManager->IsEntityClass(pVar->strReturnType))
        {
            int iEntId = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]));
            void* pTargetPointer = g_pFunctionManager->ConvertEntityIdToPointer(iEntId, pVar->strReturnType);

            *(reinterpret_cast<void**>(pVar->pAddress) + iElement) = pTargetPointer;
            return 1;
        }
        else if (pCfg == nullptr &&
            g_pStructManager != nullptr &&
            !pVar->strReturnType.empty() &&
            pVar->strReturnType.back() != '*' &&
            g_pStructManager->HasStruct(pVar->strReturnType))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Cannot overwrite struct variable '%s' by value. Use Zeus_GetVariable + Zeus_SetStructMember instead.", szName);
            return 0;
        }
        else
        {
            int iSize = (pCfg != nullptr) ? pCfg->iSize : 4;
            cell cValue = g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[2]);
            bool bIsPointerType = (!pVar->strReturnType.empty() && pVar->strReturnType.back() == '*');

            if (pCfg != nullptr && pCfg->bIsBoolean)
            {
                cValue = (cValue != 0) ? 1 : 0;
            }
            else if (pCfg != nullptr && pCfg->bIsUnsigned && !bIsPointerType && iSize < 4 && cValue < 0)
            {
                Zeus::AmxxLogEx("[Error] Plugin passed negative value ({}) to an unsigned variable '{}'. Clamped to 0.", cValue, szName);
                cValue = 0;
            }

            char* pSlot = reinterpret_cast<char*>(pVar->pAddress) + (iElement * iSize);
            if (iSize == 1)
            {
                *reinterpret_cast<uint8_t*>(pSlot) = static_cast<uint8_t>(cValue);
            }
            else if (iSize == 2)
            {
                *reinterpret_cast<uint16_t*>(pSlot) = static_cast<uint16_t>(cValue);
            }
            else
            {
                *reinterpret_cast<uint32_t*>(pSlot) = static_cast<uint32_t>(cValue);
            }

            return 1;
        }
    }

    AMXX_NATIVE(Zeus_GetAddressMember)
    {
        PARAM_MIN_CHECK(pParams, 2);
        if (g_pFunctionManager == nullptr || g_pTypeParser == nullptr)
        {
            return 0;
        }

        void* pAddress = reinterpret_cast<void*>(pParams[1]);
        if (!pAddress)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid memory address provided.");
            return 0;
        }

        int iLen = 0;
        char* szType = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        std::string strCleanType = szType ? szType : "";
        ZeusArraySpec stAddrArray;

        if (ZeusFunctionManager::HasInlineArraySyntax(strCleanType))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid inline array syntax '%s'. Pass base pointer type and element count instead.", szType);
            return 0;
        }

        ZeusTypeConfig* pCfg = g_pTypeParser->GetType(strCleanType);

        if (!pCfg &&
            !g_pFunctionManager->IsEntityClass(strCleanType) &&
            !g_pFunctionManager->IsStructPointerType(strCleanType))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Unrecognized type '%s' in types.json.", szType);
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        if (pCfg != nullptr && pCfg->bIsDynamicArray && iNumArgs >= 4)
        {
            int iCount = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[4]));
            if (iCount > 0)
            {
                stAddrArray.vecDims.push_back(iCount);
                stAddrArray.RecalculateTotal();
            }
        }

        if (stAddrArray.IsArray())
        {
            PARAM_MIN_CHECK(pParams, 3);
            g_pFunctionManager->NormalizeTypeArraySpec(strCleanType, stAddrArray);
            return g_pFunctionManager->ReadNativeArrayToPawn(hPlugin, pParams[3], pAddress, strCleanType, stAddrArray) ? 1 : 0;
        }

        if (pCfg && pCfg->bIsComplexStruct)
        {
            PARAM_MIN_CHECK(pParams, 3);
            float* pStruct = reinterpret_cast<float*>(pAddress);
            cell* pOutputArray = MF_GetAmxAddr(hPlugin, pParams[3]);

            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pOutputArray[i] = amx_ftoc(pStruct[i]);
            }

            return 1;
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            PARAM_MIN_CHECK(pParams, 4);
            int iStringPoolIndex = *reinterpret_cast<int*>(pAddress);
            const char* szString = (iStringPoolIndex != 0) ? STRING(iStringPoolIndex) : "";
            int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[4]));

            MF_SetAmxString(hPlugin, pParams[3], szString, iMaxLen);
            return 1;
        }
        else if (pCfg && pCfg->szBaseType == "float")
        {
            float flValue = (pCfg->iSize == 8)
                ? static_cast<float>(*reinterpret_cast<const double*>(pAddress))
                : *reinterpret_cast<const float*>(pAddress);
            return amx_ftoc(flValue);
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            PARAM_MIN_CHECK(pParams, 4);
            const char* szString = *reinterpret_cast<const char**>(pAddress);

            if (szString)
            {
                int iMaxLen = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[4]));
                MF_SetAmxString(hPlugin, pParams[3], szString, iMaxLen);
            }

            return 1;
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            EHANDLE* pEhandle = reinterpret_cast<EHANDLE*>(pAddress);
            return g_pFunctionManager->m_TypeConversion.EdictToId(pEhandle->Get());
        }
        else if (g_pFunctionManager->IsEntityClass(strCleanType))
        {
            void* pEntPtr = *reinterpret_cast<void**>(pAddress);
            g_pFunctionManager->m_pLatestPointer = pEntPtr;
            return g_pFunctionManager->ConvertEntityPointerToId(pEntPtr, strCleanType);
        }
        else
        {
            int iSize = (pCfg != nullptr) ? pCfg->iSize : 4;
            bool bIsUnsigned = (pCfg != nullptr) ? pCfg->bIsUnsigned : false;

            if (iSize == 1)
            {
                return bIsUnsigned ? static_cast<cell>(*reinterpret_cast<uint8_t*>(pAddress)) : static_cast<cell>(*reinterpret_cast<int8_t*>(pAddress));
            }
            else if (iSize == 2)
            {
                return bIsUnsigned ? static_cast<cell>(*reinterpret_cast<uint16_t*>(pAddress)) : static_cast<cell>(*reinterpret_cast<int16_t*>(pAddress));
            }
            else
            {
                return bIsUnsigned ? static_cast<cell>(*reinterpret_cast<uint32_t*>(pAddress)) : static_cast<cell>(*reinterpret_cast<int32_t*>(pAddress));
            }
        }
    }

    AMXX_NATIVE(Zeus_SetAddressMember)
    {
        PARAM_MIN_CHECK(pParams, 3);
        if (g_pFunctionManager == nullptr || g_pTypeParser == nullptr)
        {
            return 0;
        }

        void* pAddress = reinterpret_cast<void*>(pParams[1]);

        if (!pAddress)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid memory address provided.");
            return 0;
        }

        int iLen = 0;
        char* szType = MF_GetAmxString(hPlugin, pParams[2], 0, &iLen);
        std::string strCleanType = szType ? szType : "";
        ZeusArraySpec stAddrArray;

        if (ZeusFunctionManager::HasInlineArraySyntax(strCleanType))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid inline array syntax '%s'. Pass base pointer type and element count instead.", szType);
            return 0;
        }

        ZeusTypeConfig* pCfg = g_pTypeParser->GetType(strCleanType);
        if (!pCfg &&
            !g_pFunctionManager->IsEntityClass(strCleanType) &&
            !g_pFunctionManager->IsStructPointerType(strCleanType))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Unrecognized type '%s' in types.json.", szType);
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        if (pCfg != nullptr && pCfg->bIsDynamicArray && iNumArgs >= 4)
        {
            int iCount = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[4]));
            if (iCount > 0)
            {
                stAddrArray.vecDims.push_back(iCount);
                stAddrArray.RecalculateTotal();
            }
        }

        if (stAddrArray.IsArray())
        {
            g_pFunctionManager->NormalizeTypeArraySpec(strCleanType, stAddrArray);
            return g_pFunctionManager->WritePawnToNativeArray(hPlugin, pParams[3], pAddress, strCleanType, stAddrArray) ? 1 : 0;
        }

        if (pCfg && pCfg->bIsComplexStruct)
        {
            cell* pInputArray = MF_GetAmxAddr(hPlugin, pParams[3]);
            float* pStruct = reinterpret_cast<float*>(pAddress);

            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pStruct[i] = amx_ctof(pInputArray[i]);
            }
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            const char* szNewString = MF_GetAmxString(hPlugin, pParams[3], 1, nullptr);
            *reinterpret_cast<int*>(pAddress) = ALLOC_STRING(szNewString);
        }
        else if (pCfg && pCfg->szBaseType == "float")
        {
            float flVal = amx_ctof(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]));
            if (pCfg->iSize == 8)
            {
                *reinterpret_cast<double*>(pAddress) = static_cast<double>(flVal);
            }
            else
            {
                *reinterpret_cast<float*>(pAddress) = flVal;
            }
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szNewString = MF_GetAmxString(hPlugin, pParams[3], 1, nullptr);
            *reinterpret_cast<const char**>(pAddress) = szNewString;
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            int iTargetEnt = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]));
            edict_t* pTargetEdict = g_pFunctionManager->m_TypeConversion.IdToEdict(iTargetEnt);
            reinterpret_cast<EHANDLE*>(pAddress)->Set(pTargetEdict);
        }
        else if (g_pFunctionManager->IsEntityClass(strCleanType))
        {
            int iTargetEnt = static_cast<int>(g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]));
            *reinterpret_cast<void**>(pAddress) = g_pFunctionManager->ConvertEntityIdToPointer(iTargetEnt, strCleanType);
        }
        else
        {
            cell cValue = g_pFunctionManager->UnwrapPawnCell(hPlugin, pParams[3]);
            int iSize = (pCfg != nullptr) ? pCfg->iSize : 4;
            bool bIsUnsigned = (pCfg != nullptr) ? pCfg->bIsUnsigned : false;

            if (bIsUnsigned && cValue < 0)
            {
                Zeus::AmxxLogEx("[Error] Plugin passed negative value ({}) to an unsigned parameter. Clamped to 0.", cValue);
                cValue = 0;
            }

            if (iSize == 1)
            {
                *reinterpret_cast<uint8_t*>(pAddress) = static_cast<uint8_t>(cValue);
            }
            else if (iSize == 2)
            {
                *reinterpret_cast<uint16_t*>(pAddress) = static_cast<uint16_t>(cValue);
            }
            else
            {
                *reinterpret_cast<uint32_t*>(pAddress) = static_cast<uint32_t>(cValue);
            }
        }

        return 1;
    }

    #ifdef ZEUS_DEBUG
    AMXX_NATIVE(Zeus_RunVacuumTest)
    {
        PARAM_CHECK(pParams, 0);

        if (g_pFunctionManager)
        {
            g_pFunctionManager->RunVacuumTest(hPlugin);
            return 1;
        }

        return 0;
    }
    #endif

    AMXX_NATIVE(Zeus_GetStructSize)
    {
        PARAM_CHECK(pParams, 1);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        const char* szStructName = MF_GetAmxString(hPlugin, pParams[1], 0, nullptr);
        if (szStructName == nullptr)
        {
            return 0;
        }

        return static_cast<cell>(g_pStructManager->GetStructSize(szStructName));
    }

    AMXX_NATIVE(Zeus_CreateStruct)
    {
        PARAM_MIN_CHECK(pParams, 1);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        const char* szStructName = MF_GetAmxString(hPlugin, pParams[1], 0, nullptr);
        int iCount = (iNumArgs >= 2) ? static_cast<int>(pParams[2]) : 1;

        if (szStructName == nullptr || !g_pStructManager->HasStruct(szStructName))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown struct '%s'.", szStructName ? szStructName : "");
            return 0;
        }

        if (iCount <= 0)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_CreateStruct count (%d) must be positive.", iCount);
            return 0;
        }

        void* pAllocated = g_pStructManager->CreateStructInstance(szStructName, iCount);
        return reinterpret_cast<cell>(pAllocated);
    }

    AMXX_NATIVE(Zeus_CloneStruct)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        const void* pSourceAddress = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(pParams[1])));
        const char* szStructName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
        int iCount = (iNumArgs >= 3) ? static_cast<int>(pParams[3]) : 1;

        if (pSourceAddress == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Null source address passed to Zeus_CloneStruct.");
            return 0;
        }

        if (szStructName == nullptr || !g_pStructManager->HasStruct(szStructName))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown struct '%s'.", szStructName ? szStructName : "");
            return 0;
        }

        void* pCloned = g_pStructManager->CloneStructInstance(pSourceAddress, szStructName, iCount);
        return reinterpret_cast<cell>(pCloned);
    }

    AMXX_NATIVE(Zeus_PackStructs)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        int iCount = static_cast<int>(pParams[2]);
        if (iCount <= 0 || iCount > 1048576)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Invalid struct count (%d) passed to Zeus_PackStructs.", iCount);
            return 0;
        }

        if (hPlugin != nullptr && hPlugin->stp > 0 &&
            (pParams[1] < 0 || static_cast<uintptr_t>(pParams[1]) + static_cast<size_t>(iCount) * sizeof(cell) > static_cast<uintptr_t>(hPlugin->stp)))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Struct handle array out of bounds in Zeus_PackStructs.");
            return 0;
        }

        const cell* pPawnHandles = MF_GetAmxAddr(hPlugin, pParams[1]);
        if (pPawnHandles == nullptr)
        {
            return 0;
        }

        std::string strExplicitStructName;
        if (iNumArgs >= 3)
        {
            const char* szStructName = MF_GetAmxString(hPlugin, pParams[3], 0, nullptr);
            if (szStructName != nullptr)
            {
                strExplicitStructName = szStructName;
            }
        }

        std::vector<const void*> vecSources(static_cast<size_t>(iCount), nullptr);
        for (int i = 0; i < iCount; i++)
        {
            vecSources[static_cast<size_t>(i)] = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(pPawnHandles[i])));
        }

        void* pPacked = g_pStructManager->PackStructInstances(vecSources, strExplicitStructName);
        if (pPacked == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Zeus_PackStructs could not determine struct type or allocate memory. Create elements via Zeus_CreateStruct or pass explicit struct name.");
            return 0;
        }

        return reinterpret_cast<cell>(pPacked);
    }

    AMXX_NATIVE(Zeus_GetStructFromAddress)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        int iNumArgs = pParams[0] / sizeof(cell);
        const uint8_t* pBaseAddress = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(static_cast<uint32_t>(pParams[1])));
        const char* szStructName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
        int iElementIndex = (iNumArgs >= 3) ? static_cast<int>(pParams[3]) : 0;

        if (pBaseAddress == nullptr)
        {
            return 0;
        }

        int iElemSize = (szStructName != nullptr) ? g_pStructManager->GetStructSize(szStructName) : 0;
        if (iElemSize <= 0)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown struct '%s' in Zeus_GetStructFromAddress.", szStructName ? szStructName : "");
            return 0;
        }

        if (iElementIndex < 0)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Negative element index (%d) in Zeus_GetStructFromAddress.", iElementIndex);
            return 0;
        }

        return reinterpret_cast<cell>(pBaseAddress + static_cast<size_t>(iElementIndex) * static_cast<size_t>(iElemSize));
    }

    AMXX_NATIVE(Zeus_FreeStruct)
    {
        PARAM_CHECK(pParams, 1);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        void* pAddress = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(pParams[1])));
        return g_pStructManager->FreeStructInstance(pAddress) ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_GetStructMember)
    {
        PARAM_MIN_CHECK(pParams, 3);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        void* pBaseAddress = reinterpret_cast<void*>(pParams[1]);
        const char* szStructName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[3], 1, nullptr);

        if (pBaseAddress == nullptr || szStructName == nullptr || szMemberName == nullptr)
        {
            return 0;
        }

        ZeusStructMember* pMember = g_pStructManager->GetStructMember(szStructName, szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown struct member '%s::%s'.", szStructName, szMemberName);
            return 0;
        }

        return DispatchStructMemberRead(hPlugin, pBaseAddress, pMember, pParams, 4);
    }

    AMXX_NATIVE(Zeus_SetStructMember)
    {
        PARAM_MIN_CHECK(pParams, 4);

        if (g_pStructManager == nullptr)
        {
            return 0;
        }

        void* pBaseAddress = reinterpret_cast<void*>(pParams[1]);
        const char* szStructName = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
        const char* szMemberName = MF_GetAmxString(hPlugin, pParams[3], 1, nullptr);

        if (pBaseAddress == nullptr || szStructName == nullptr || szMemberName == nullptr)
        {
            return 0;
        }

        ZeusStructMember* pMember = g_pStructManager->GetStructMember(szStructName, szMemberName);
        if (pMember == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Error: Unknown struct member '%s::%s'.", szStructName, szMemberName);
            return 0;
        }

        return DispatchStructMemberWrite(hPlugin, pBaseAddress, pMember, szMemberName, pParams, 4, 2);
    }

    AMXX_NATIVE(Zeus_GetPrivateData)
    {
        PARAM_MIN_CHECK(pParams, 3);

        if (g_pPrivateData == nullptr)
        {
            return 0;
        }

        return g_pPrivateData->Get(hPlugin, pParams);
    }

    AMXX_NATIVE(Zeus_SetPrivateData)
    {
        PARAM_MIN_CHECK(pParams, 4);

        if (g_pPrivateData == nullptr)
        {
            return 0;
        }

        return g_pPrivateData->Set(hPlugin, pParams);
    }

    AMXX_NATIVE(Zeus_GetClassCount)
    {
        PARAM_CHECK(pParams, 0);
        return static_cast<cell>(g_vecEntityClassNames.size());
    }

    AMXX_NATIVE(Zeus_GetEntityClassName)
    {
        PARAM_CHECK(pParams, 3);

        int iIndex = static_cast<int>(pParams[1]);

        if (iIndex < 0 || iIndex >= static_cast<int>(g_vecEntityClassNames.size()))
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid entity class index %d (Total: %d).", iIndex, g_vecEntityClassNames.size());
            return 0;
        }

        return MF_SetAmxString(hPlugin, pParams[2], g_vecEntityClassNames[iIndex].c_str(), pParams[3]);
    }

    typedef char* (*PFN_GET_AMXSTRING_NULL)(AMX*, cell, int, int*);

    // Resolves a callback string parameter, treating both AMXX 1.9+ NULL_STRING and "" as disabled.
    static const char* ResolveOptionalCallbackString(AMX* hPlugin, cell cAmxAddr, int iBufferId, bool& bOutDisable)
    {
        static bool s_bResolvedNullFn = false;
        static PFN_GET_AMXSTRING_NULL s_pfnGetAmxStringNull = nullptr;

        if (!s_bResolvedNullFn)
        {
            s_bResolvedNullFn = true;
            if (g_fn_RequestFunction != nullptr)
            {
                s_pfnGetAmxStringNull = reinterpret_cast<PFN_GET_AMXSTRING_NULL>(MF_RequestFunction("GetAmxStringNull"));
            }
        }

        int iLen = 0;
        const char* pszCallback = (s_pfnGetAmxStringNull != nullptr)
            ? s_pfnGetAmxStringNull(hPlugin, cAmxAddr, iBufferId, &iLen)
            : MF_GetAmxString(hPlugin, cAmxAddr, iBufferId, &iLen);

        if (pszCallback == nullptr || pszCallback[0] == '\0')
        {
            bOutDisable = true;
            return nullptr;
        }

        bOutDisable = false;
        return pszCallback;
    }

    // Native: Zeus_SetThink(const iEnt, const szCallBack[] = "", const Float: fNextThink = 0.0)
    AMXX_NATIVE(Zeus_SetThink)
    {
        PARAM_CHECK(pParams, 3);

        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iEnt = static_cast<int>(pParams[1]);
        bool bDisable = false;
        const char* pszCallback = ResolveOptionalCallbackString(hPlugin, pParams[2], 0, bDisable);
        float fNextThink = amx_ctof(pParams[3]);

        return g_pFunctionManager->SetEntityCallback(
            hPlugin,
            iEnt,
            ZeusEntCallback_Think,
            pszCallback,
            bDisable,
            fNextThink) ? 1 : 0;
    }

    // Native: Zeus_SetTouch(const iEnt, const szCallBack[] = "")
    AMXX_NATIVE(Zeus_SetTouch)
    {
        PARAM_CHECK(pParams, 2);

        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iEnt = static_cast<int>(pParams[1]);
        bool bDisable = false;
        const char* pszCallback = ResolveOptionalCallbackString(hPlugin, pParams[2], 0, bDisable);

        return g_pFunctionManager->SetEntityCallback(
            hPlugin,
            iEnt,
            ZeusEntCallback_Touch,
            pszCallback,
            bDisable) ? 1 : 0;
    }

    // Native: Zeus_SetUse(const iEnt, const szCallBack[] = "")
    AMXX_NATIVE(Zeus_SetUse)
    {
        PARAM_CHECK(pParams, 2);

        if (g_pFunctionManager == nullptr)
        {
            return 0;
        }

        int iEnt = static_cast<int>(pParams[1]);
        bool bDisable = false;
        const char* pszCallback = ResolveOptionalCallbackString(hPlugin, pParams[2], 0, bDisable);

        return g_pFunctionManager->SetEntityCallback(
            hPlugin,
            iEnt,
            ZeusEntCallback_Use,
            pszCallback,
            bDisable) ? 1 : 0;
    }

    // ========================================================================
    // TRACERAY NATIVES
    // ========================================================================

    AMXX_NATIVE(Zeus_TraceRay)
    {
        PARAM_MIN_CHECK(pParams, 3);

        if (g_pTraceManager == nullptr)
        {
            return 0;
        }

        cell* pStartAddr = MF_GetAmxAddr(hPlugin, pParams[1]);
        cell* pVecAddr = MF_GetAmxAddr(hPlugin, pParams[2]);

        if (pStartAddr == nullptr || pVecAddr == nullptr)
        {
            return 0;
        }

        float rgflStart[3] = { amx_ctof(pStartAddr[0]), amx_ctof(pStartAddr[1]), amx_ctof(pStartAddr[2]) };
        float rgflVec[3] = { amx_ctof(pVecAddr[0]),   amx_ctof(pVecAddr[1]),   amx_ctof(pVecAddr[2]) };

        int iFlags = static_cast<int>(pParams[3]);
        int iArgCount = pParams[0] / sizeof(cell);

        ZeusRayType eRayType = (iArgCount >= 4) ? static_cast<ZeusRayType>(pParams[4]) : RayType_EndPoint;
        std::string strFilter = (iArgCount >= 5) ? MF_GetAmxString(hPlugin, pParams[5], 0, nullptr) : "";
        cell cData = (iArgCount >= 6) ? pParams[6] : 0;
        ZeusTraceType eTraceType = (iArgCount >= 7) ? static_cast<ZeusTraceType>(pParams[7]) : TRACE_EVERYTHING;

        return g_pTraceManager->ExecuteTraceRay(hPlugin, rgflStart, rgflVec, iFlags, eRayType, strFilter, cData, eTraceType);
    }

    AMXX_NATIVE(Zeus_TraceHull)
    {
        PARAM_MIN_CHECK(pParams, 5);

        if (g_pTraceManager == nullptr)
        {
            return 0;
        }

        cell* pStartAddr = MF_GetAmxAddr(hPlugin, pParams[1]);
        cell* pEndAddr = MF_GetAmxAddr(hPlugin, pParams[2]);
        cell* pMinsAddr = MF_GetAmxAddr(hPlugin, pParams[3]);
        cell* pMaxsAddr = MF_GetAmxAddr(hPlugin, pParams[4]);

        if (pStartAddr == nullptr || pEndAddr == nullptr || pMinsAddr == nullptr || pMaxsAddr == nullptr)
        {
            return 0;
        }

        float rgflStart[3] = { amx_ctof(pStartAddr[0]), amx_ctof(pStartAddr[1]), amx_ctof(pStartAddr[2]) };
        float rgflEnd[3] = { amx_ctof(pEndAddr[0]),   amx_ctof(pEndAddr[1]),   amx_ctof(pEndAddr[2]) };
        float rgflMins[3] = { amx_ctof(pMinsAddr[0]),  amx_ctof(pMinsAddr[1]),  amx_ctof(pMinsAddr[2]) };
        float rgflMaxs[3] = { amx_ctof(pMaxsAddr[0]),  amx_ctof(pMaxsAddr[1]),  amx_ctof(pMaxsAddr[2]) };

        int iFlags = static_cast<int>(pParams[5]);
        int iArgCount = pParams[0] / sizeof(cell);

        std::string strFilter = (iArgCount >= 6) ? MF_GetAmxString(hPlugin, pParams[6], 0, nullptr) : "";
        cell cData = (iArgCount >= 7) ? pParams[7] : 0;
        ZeusTraceType eTraceType = (iArgCount >= 8) ? static_cast<ZeusTraceType>(pParams[8]) : TRACE_EVERYTHING;

        return ZeusTraceHull::ExecuteTraceHull(g_pTraceManager, hPlugin, rgflStart, rgflEnd, rgflMins, rgflMaxs, iFlags, strFilter, cData, eTraceType);
    }

    AMXX_NATIVE(Zeus_CloseTrace)
    {
        PARAM_CHECK(pParams, 1);

        if (g_pTraceManager == nullptr)
        {
            return 0;
        }

        cell* pHandleAddr = MF_GetAmxAddr(hPlugin, pParams[1]);
        if (pHandleAddr == nullptr)
        {
            return 0;
        }

        cell cHandle = *pHandleAddr;
        *pHandleAddr = 0;

        return g_pTraceManager->CloseTrace(cHandle) ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_DidHit)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return (pTrace->bStartSolid || pTrace->flFraction < 1.0f) ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_GetTraceFraction)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return amx_ftoc(1.0f);
        }

        return amx_ftoc(pTrace->flFraction);
    }

    AMXX_NATIVE(Zeus_GetTraceEndPosition)
    {
        PARAM_CHECK(pParams, 2);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        cell* pOut = MF_GetAmxAddr(hPlugin, pParams[2]);
        if (pOut == nullptr)
        {
            return 0;
        }

        pOut[0] = amx_ftoc(pTrace->rgflEndPos[0]);
        pOut[1] = amx_ftoc(pTrace->rgflEndPos[1]);
        pOut[2] = amx_ftoc(pTrace->rgflEndPos[2]);
        return 1;
    }

    AMXX_NATIVE(Zeus_GetTracePlaneNormal)
    {
        PARAM_CHECK(pParams, 2);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        cell* pOut = MF_GetAmxAddr(hPlugin, pParams[2]);
        if (pOut == nullptr)
        {
            return 0;
        }

        pOut[0] = amx_ftoc(pTrace->rgflPlaneNormal[0]);
        pOut[1] = amx_ftoc(pTrace->rgflPlaneNormal[1]);
        pOut[2] = amx_ftoc(pTrace->rgflPlaneNormal[2]);
        return 1;
    }

    AMXX_NATIVE(Zeus_GetTraceSurfaceAngles)
    {
        PARAM_MIN_CHECK(pParams, 2);

        if (g_pTraceManager == nullptr)
        {
            return 0;
        }

        ZeusTraceResult* pTrace = g_pTraceManager->GetTraceResult(pParams[1]);
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        int iArgCount = pParams[0] / sizeof(cell);
        ZeusSurfaceAngleMode eMode = (iArgCount >= 3)
            ? static_cast<ZeusSurfaceAngleMode>(pParams[3])
            : SurfaceAngle_BrushEdge;

        float rgflAngles[3] = { 0.0f, 0.0f, 0.0f };
        if (!g_pTraceManager->GetTraceSurfaceAngles(pParams[1], eMode, rgflAngles))
        {
            return 0;
        }

        cell* pOut = MF_GetAmxAddr(hPlugin, pParams[2]);
        if (pOut == nullptr)
        {
            return 0;
        }

        pOut[0] = amx_ftoc(rgflAngles[0]);
        pOut[1] = amx_ftoc(rgflAngles[1]);
        pOut[2] = amx_ftoc(rgflAngles[2]);
        return 1;
    }

    AMXX_NATIVE(Zeus_GetTraceEntity)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return -1;
        }

        return static_cast<cell>(pTrace->iEntityHit);
    }

    AMXX_NATIVE(Zeus_StartSolid)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return pTrace->bStartSolid ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_AllSolid)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return pTrace->bAllSolid ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_InOpen)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return pTrace->bInOpen ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_InWater)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return pTrace->bInWater ? 1 : 0;
    }

    AMXX_NATIVE(Zeus_GetTraceContents)
    {
        PARAM_CHECK(pParams, 1);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return static_cast<cell>(pTrace->iContents);
    }

    AMXX_NATIVE(Zeus_GetTraceTexture)
    {
        PARAM_CHECK(pParams, 3);

        ZeusTraceResult* pTrace = (g_pTraceManager != nullptr) ? g_pTraceManager->GetTraceResult(pParams[1]) : nullptr;
        if (pTrace == nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, ERR_INVALID_TRACE);
            return 0;
        }

        return MF_SetAmxString(hPlugin, pParams[2], pTrace->strHitTexture.c_str(), pParams[3]);
    }
}

// Global Native Registration Table
ZEUS_NATIVES(g_nZeusFuncNatives[]) =
{
    { "Zeus_GetEngineType",           ZeusNatives::Zeus_GetEngineType         },
    { "Zeus_GetEngineName",           ZeusNatives::Zeus_GetEngineName         },
    { "Zeus_IsNullPointer",           ZeusNatives::Zeus_IsNullPointer         },
    { "Zeus_GetFunction",             ZeusNatives::Zeus_GetFunction           },
    { "Zeus_GetFunctionFromClass",    ZeusNatives::Zeus_GetFunctionFromClass  },
    { "Zeus_GetFunctionFromEntity",       ZeusNatives::Zeus_GetFunctionFromEntity      },
    { "Zeus_GetFunctionFromObject",       ZeusNatives::Zeus_GetFunctionFromObject      },
    { "Zeus_CreateFunctionFromStruct",    ZeusNatives::Zeus_CreateFunctionFromStruct   },
    { "Zeus_GetFunctionAddress",          ZeusNatives::Zeus_GetFunctionAddress         },
    { "Zeus_CallFunction",                ZeusNatives::Zeus_CallFunction               },
    { "Zeus_CallFunctionEx",              ZeusNatives::Zeus_CallFunctionEx             },
    { "Zeus_CallFunctionFromStruct",      ZeusNatives::Zeus_CallFunctionFromStruct     },
    { "Zeus_CallFunctionExFromStruct",    ZeusNatives::Zeus_CallFunctionExFromStruct   },
    { "Zeus_GetVectorResult",         ZeusNatives::Zeus_GetVectorResult       },
    { "Zeus_GetArrayResult",          ZeusNatives::Zeus_GetArrayResult        },
    { "Zeus_GetStringResult",         ZeusNatives::Zeus_GetStringResult       },
    { "Zeus_CreateHook",              ZeusNatives::Zeus_CreateHook            },
    { "Zeus_CreateHookFromObject",    ZeusNatives::Zeus_CreateHookFromObject  },
    { "Zeus_RemoveHook",              ZeusNatives::Zeus_RemoveHook            },
    { "Zeus_GetHookReturn",           ZeusNatives::Zeus_GetHookReturn         },
    { "Zeus_SetHookReturn",           ZeusNatives::Zeus_SetHookReturn         },
    { "Zeus_SetHookParam",            ZeusNatives::Zeus_SetHookParam          },
    { "Zeus_GetEntVar",               ZeusNatives::Zeus_GetEntVar             },
    { "Zeus_SetEntVar",               ZeusNatives::Zeus_SetEntVar             },
    { "Zeus_GetGlobalVar",            ZeusNatives::Zeus_GetGlobalVar          },
    { "Zeus_SetGlobalVar",            ZeusNatives::Zeus_SetGlobalVar          },
    { "Zeus_GetVariable",             ZeusNatives::Zeus_GetVariable           },
    { "Zeus_SetVariable",             ZeusNatives::Zeus_SetVariable           },
    { "Zeus_GetAddressMember",        ZeusNatives::Zeus_GetAddressMember      },
    { "Zeus_SetAddressMember",        ZeusNatives::Zeus_SetAddressMember      },
    { "Zeus_GetStructSize",           ZeusNatives::Zeus_GetStructSize           },
    { "Zeus_CreateStruct",            ZeusNatives::Zeus_CreateStruct            },
    { "Zeus_CloneStruct",             ZeusNatives::Zeus_CloneStruct             },
    { "Zeus_PackStructs",             ZeusNatives::Zeus_PackStructs             },
    { "Zeus_GetStructFromAddress",    ZeusNatives::Zeus_GetStructFromAddress    },
    { "Zeus_FreeStruct",              ZeusNatives::Zeus_FreeStruct              },
    { "Zeus_GetStructMember",         ZeusNatives::Zeus_GetStructMember       },
    { "Zeus_SetStructMember",         ZeusNatives::Zeus_SetStructMember       },
    { "Zeus_GetPrivateData",          ZeusNatives::Zeus_GetPrivateData        },
    { "Zeus_SetPrivateData",          ZeusNatives::Zeus_SetPrivateData        },
    { "Zeus_SetThink",                ZeusNatives::Zeus_SetThink              },
    { "Zeus_SetTouch",                ZeusNatives::Zeus_SetTouch              },
    { "Zeus_SetUse",                  ZeusNatives::Zeus_SetUse                },
    { "Zeus_GetClassCount",           ZeusNatives::Zeus_GetClassCount         },
    { "Zeus_GetEntityClassName",      ZeusNatives::Zeus_GetEntityClassName    },
    #ifdef ZEUS_DEBUG
    { "Zeus_RunVacuumTest",           ZeusNatives::Zeus_RunVacuumTest         },
    #endif
    { "Zeus_TraceRay",                ZeusNatives::Zeus_TraceRay              },
    { "Zeus_TraceHull",               ZeusNatives::Zeus_TraceHull             },
    { "Zeus_CloseTrace",              ZeusNatives::Zeus_CloseTrace            },
    { "Zeus_DidHit",                  ZeusNatives::Zeus_DidHit                },
    { "Zeus_GetTraceFraction",        ZeusNatives::Zeus_GetTraceFraction      },
    { "Zeus_GetTraceEndPosition",     ZeusNatives::Zeus_GetTraceEndPosition   },
    { "Zeus_GetTracePlaneNormal",     ZeusNatives::Zeus_GetTracePlaneNormal   },
    { "Zeus_GetTraceSurfaceAngles",   ZeusNatives::Zeus_GetTraceSurfaceAngles },
    { "Zeus_GetTraceEntity",          ZeusNatives::Zeus_GetTraceEntity        },
    { "Zeus_StartSolid",              ZeusNatives::Zeus_StartSolid            },
    { "Zeus_AllSolid",                ZeusNatives::Zeus_AllSolid              },
    { "Zeus_InOpen",                  ZeusNatives::Zeus_InOpen                },
    { "Zeus_InWater",                 ZeusNatives::Zeus_InWater               },
    { "Zeus_GetTraceContents",        ZeusNatives::Zeus_GetTraceContents      },
    { "Zeus_GetTraceTexture",         ZeusNatives::Zeus_GetTraceTexture       },
    { nullptr,                        nullptr }
};

void ZeusRegisterNatives()
{
    MF_AddNatives(g_nZeusFuncNatives);
}