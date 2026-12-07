#include <fstream>
#include <filesystem>
#include <vector>
#include <cstring>
#include "ZeusJson.h"
#include "ZeusPrivateData.h"
#include "ZeusLogger.h"
#include "ZeusTypeParser.h"
#include "ZeusFunctionManager.h"
#include "ZeusStructManager.h"
#include "ZeusTypeConversion.h"

#undef close

namespace fs = std::filesystem;

extern std::string g_strBaseDir;

ZeusPrivateData* ZeusPrivateData::Create(ZeusTypeParser* pTypeParser, ZeusFunctionManager* pFuncManager)
{
    return new ZeusPrivateData(pTypeParser, pFuncManager);
}

ZeusPrivateData::ZeusPrivateData(ZeusTypeParser* pTypeParser, ZeusFunctionManager* pFuncManager)
{
    this->m_pTypeParser = pTypeParser;
    this->m_pFuncManager = pFuncManager;
}

void ZeusPrivateData::LoadPrivateDataOffsets(const std::string& strModName)
{
    if (!this->m_pTypeParser || !this->m_pFuncManager)
    {
        return;
    }

    // Loads pdata/mod/all followed by pdata/mod/<mod> so mod-specific offsets override shared ones.
    std::vector<fs::path> vecScanDirs;
    if (strModName != "all")
    {
        fs::path pathShared = g_strBaseDir;
        pathShared /= "pdata";
        pathShared /= "mod";
        pathShared /= "all";
        pathShared.make_preferred();
        vecScanDirs.push_back(pathShared);
    }

    fs::path pathModDir = g_strBaseDir;
    pathModDir /= "pdata";
    pathModDir /= "mod";
    pathModDir /= strModName;
    pathModDir.make_preferred();
    vecScanDirs.push_back(pathModDir);

    for (const fs::path& pathPdataDir : vecScanDirs)
    {
        if (!fs::exists(pathPdataDir) || !fs::is_directory(pathPdataDir))
        {
            continue;
        }

        for (const auto& entry : fs::directory_iterator(pathPdataDir))
        {
            if (entry.path().extension() != ".json")
            {
                continue;
            }

            ZeusJson jParsedFile;
            if (!jParsedFile.Open(entry.path().string()))
            {
                jParsedFile.Close();
                continue;
            }

            if (jParsedFile.IsDiscarded() || !jParsedFile.IsObject())
            {
                jParsedFile.Close();
                continue;
            }

            if (!jParsedFile.Contains("class") || !jParsedFile["class"].IsString())
            {
                jParsedFile.Close();
                continue;
            }

            std::string strClassName = jParsedFile["class"].GetString();

            if (!this->m_pFuncManager->IsEntityClass(strClassName))
            {
                jParsedFile.Close();
                continue;
            }

            if (jParsedFile.Contains("offsets") && jParsedFile["offsets"].IsObject())
            {
                ZeusClassOffsetsMap& mapClassOffsets = this->m_mapEntityOffsets[strClassName];

                for (const auto& item : jParsedFile["offsets"].Items())
                {
                    const std::string& strMemberName = item.key();
                    const ZeusJson& jOffsetNode = item.value();

                    if (!jOffsetNode.IsObject())
                    {
                        continue;
                    }

                    // Default member-function pointer entries without an explicit type (or tagged generically) to void*.
                    std::string strRawType = jOffsetNode.value("type", "");
                    if ((strRawType.empty() || strRawType == "function" || strRawType == "memberptr") &&
                        strMemberName.rfind("m_pfn", 0) == 0)
                    {
                        strRawType = "void*";
                    }

                    if (ZeusFunctionManager::HasInlineArraySyntax(strRawType))
                    {
                        Zeus::AmxxLogEx("[Pdata] Error: Class '{}' member '{}' uses invalid inline array syntax '{}'. Use base type with \"array_size\" key instead.",
                            strClassName, strMemberName, strRawType);
                        continue;
                    }

                    ZeusArraySpec stPdataArray;
                    ZeusTypeParser::ParseArraySpecFromObject(jOffsetNode, stPdataArray);

                    ZeusTypeConfig* pTypeConfig = this->m_pTypeParser->GetType(strRawType);

                    bool bIsEntityClass = this->m_pFuncManager->IsEntityClass(strRawType) ||
                        (!strRawType.empty() && strRawType.back() == '*' &&
                            this->m_pFuncManager->IsEntityClass(strRawType.substr(0, strRawType.size() - 1)));
                    bool bIsStructType = g_pStructManager && g_pStructManager->HasStruct(strRawType);
                    bool bIsStructPointer = (this->m_pFuncManager != nullptr && this->m_pFuncManager->IsStructPointerType(strRawType));
                    bool bIsClassTerm = (strRawType == "class_value" || strRawType == "class_pointer");

                    if (pTypeConfig == nullptr && !bIsEntityClass && !bIsStructType && !bIsStructPointer && !bIsClassTerm)
                    {
                        continue;
                    }

                    this->m_pFuncManager->NormalizeTypeArraySpec(strRawType, stPdataArray);

                    ZeusOffsetData stOffsetData;
                    stOffsetData.strType = strRawType;
                    stOffsetData.stArray = stPdataArray;
                    stOffsetData.iSize = jOffsetNode.value("size", stPdataArray.IsArray() ? stPdataArray.iTotalElements : 1);
                    stOffsetData.iWindows = jOffsetNode.value("windows", -1);
                    stOffsetData.iLinux = jOffsetNode.value("linux", -1);

                    if (stOffsetData.iWindows == -1 && stOffsetData.iLinux == -1)
                    {
                        continue;
                    }

                    mapClassOffsets[strMemberName] = stOffsetData;
                }

                if (mapClassOffsets.empty())
                {
                    this->m_mapEntityOffsets.erase(strClassName);
                }
            }

            jParsedFile.Close();
        }
    }
}

// Returns the platform byte offset for a class member, falling back to "cbase".
int ZeusPrivateData::ResolvePlatformOffset(const std::string& strClassName, const std::string& strMemberName)
{
    ZeusOffsetData* pOffsetData = this->GetOffsetConfig(strClassName, strMemberName);
    if (pOffsetData == nullptr && strClassName != "cbase")
    {
        pOffsetData = this->GetOffsetConfig("cbase", strMemberName);
    }

    if (pOffsetData == nullptr)
    {
        return -1;
    }

    #ifdef ZEUS_IS_WINDOWS
    int iOffset = pOffsetData->iWindows;
    #else
    int iOffset = pOffsetData->iLinux;
    #endif

    return (iOffset >= 0) ? iOffset : -1;
}

bool ZeusPrivateData::ResolveStructIntercept(ZeusOffsetData* pBaseOffsetData, int& iPawnElement, int& iOutOffset, ZeusTypeConfig*& pOutTypeCfg)
{
    if (!g_pStructManager || !g_pStructManager->HasStruct(pBaseOffsetData->strType))
    {
        return false;
    }

    const auto* pStructMembers = g_pStructManager->GetStruct(pBaseOffsetData->strType);
    if (!pStructMembers)
    {
        return false;
    }

    int iTargetIndex = 0;
    const ZeusStructMember* pTargetMember = nullptr;

    for (const auto& pair : *pStructMembers)
    {
        if (iTargetIndex == iPawnElement)
        {
            pTargetMember = &pair.second;
            break;
        }
        iTargetIndex++;
    }

    if (!pTargetMember)
    {
        return false;
    }

    iOutOffset += pTargetMember->m_iOffset;
    pOutTypeCfg = this->m_pTypeParser->GetType(pTargetMember->m_strType);
    iPawnElement = 0;

    return true;
}

ZeusOffsetData* ZeusPrivateData::GetOffsetConfig(const std::string& strClassName, const std::string& strMemberName)
{
    auto itClass = m_mapEntityOffsets.find(strClassName);

    if (itClass != m_mapEntityOffsets.end())
    {
        auto itMember = itClass->second.find(strMemberName);
        if (itMember != itClass->second.end())
        {
            return &(itMember->second);
        }
    }

    // Dynamic Inheritance Lookup
    std::string strBaseClass = "";
    if (this->m_pFuncManager->m_mapClassInheritance.count(strClassName) > 0)
    {
        strBaseClass = this->m_pFuncManager->m_mapClassInheritance[strClassName];
    }

    if (!strBaseClass.empty())
    {
        return this->GetOffsetConfig(strBaseClass, strMemberName);
    }

    return nullptr;
}

cell ZeusPrivateData::Get(AMX* hPlugin, cell* pParams)
{
    int iEnt = pParams[1];
    std::string strClass = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
    std::string strMember = MF_GetAmxString(hPlugin, pParams[3], 0, nullptr);

    ZeusOffsetData* pOffsetData = this->GetOffsetConfig(strClass, strMember);
    if (pOffsetData == nullptr)
    {
        return 0;
    }

    int iOffset = -1;
    #ifdef ZEUS_IS_WINDOWS
    iOffset = pOffsetData->iWindows;
    #else
    iOffset = pOffsetData->iLinux;
    #endif

    if (iOffset == -1)
    {
        return 0;
    }

    void* pPrivateData = this->m_pFuncManager->m_TypeConversion.IdToCbase(iEnt);
    if (pPrivateData == nullptr)
    {
        return 0;
    }

    int iNumArgs = pParams[0] / sizeof(cell);
    int iElement = 0;

    ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(pOffsetData->strType);

    // Explicitly handle dynamic / multi-dimensional pdata arrays configured via "array_size"
    if (pOffsetData->stArray.IsArray())
    {
        uint8_t* pSlotAddr = reinterpret_cast<uint8_t*>(pPrivateData) + iOffset;

        // Struct array (e.g. WayPoint_t[20], CSound[64]): return element pointer (or element 0 if index omitted).
        if (g_pStructManager && g_pStructManager->HasStruct(pOffsetData->strType))
        {
            iElement = (iNumArgs >= 4) ? static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4])) : 0;
            int iStructSize = g_pStructManager->GetStructSize(pOffsetData->strType);
            if (iStructSize <= 0 || iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements)
            {
                return 0;
            }
            return reinterpret_cast<cell>(pSlotAddr + static_cast<size_t>(iElement) * static_cast<size_t>(iStructSize));
        }

        bool bIsStringT = (pCfg != nullptr && pCfg->szHandler == "StringTHandler");
        bool bIsStringPtrElem = (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsStringT && pCfg->ePassMechanism == Pass_Pointer);
        bool bIsExternalPtr = (!bIsStringPtrElem &&
            !pOffsetData->strType.empty() &&
            pOffsetData->strType.back() == '*' &&
            !this->m_pFuncManager->IsEntityClass(pOffsetData->strType) &&
            !this->m_pFuncManager->IsStructPointerType(pOffsetData->strType));
        const void* pArrayData = bIsExternalPtr ? *reinterpret_cast<void* const*>(pSlotAddr) : static_cast<const void*>(pSlotAddr);

        if (pArrayData == nullptr)
        {
            return 0;
        }

        if (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsStringT && !bIsExternalPtr && !pOffsetData->stArray.IsMultiDim())
        {
            if (iNumArgs < 5)
            {
                return 0;
            }
            cell cMaxLen = this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]);
            const char* szStr = nullptr;
            if (bIsStringPtrElem)
            {
                iElement = (iNumArgs >= 6) ? static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[6])) : 0;
                if (iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements)
                {
                    return 0;
                }
                szStr = reinterpret_cast<const char* const*>(pSlotAddr)[iElement];
            }
            else
            {
                szStr = reinterpret_cast<const char*>(pArrayData);
            }
            MF_SetAmxString(hPlugin, pParams[4], szStr ? szStr : "", static_cast<int>(cMaxLen));
            return 1;
        }

        if (bIsStringT && !pOffsetData->stArray.IsMultiDim() && iNumArgs >= 5)
        {
            cell cMaxLen = this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]);
            iElement = (iNumArgs >= 6) ? static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[6])) : 0;
            if (iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements)
            {
                return 0;
            }
            int iStringPoolIndex = reinterpret_cast<const int*>(pArrayData)[iElement];
            const char* szStr = (iStringPoolIndex != 0) ? STRING(iStringPoolIndex) : "";
            MF_SetAmxString(hPlugin, pParams[4], szStr ? szStr : "", static_cast<int>(cMaxLen));
            return 1;
        }

        if (iNumArgs < 4)
        {
            return 0;
        }

        // Single-element lookup into a Vector array: Zeus_GetPrivateData(ent, cls, mem, vecOut, iElement)
        if (pCfg != nullptr && pCfg->bIsComplexStruct && pOffsetData->stArray.vecDims.size() == 2 && iNumArgs >= 5)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
            int iOuterCount = pOffsetData->stArray.vecDims[0];
            if (iElement < 0 || iElement >= iOuterCount)
            {
                return 0;
            }
            const float* pVecData = reinterpret_cast<const float*>(pArrayData) + iElement * pCfg->iElementCount;
            cell* pOutArray = MF_GetAmxAddr(hPlugin, pParams[4]);
            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pOutArray[i] = amx_ftoc(pVecData[i]);
            }
            return 1;
        }

        return this->m_pFuncManager->ReadNativeArrayToPawn(
            hPlugin,
            pParams[4],
            pArrayData,
            pOffsetData->strType,
            pOffsetData->stArray) ? 1 : 0;
    }

    // Explicitly separate string_t and scalar 1-byte char from C-string pointers
    bool bIsStringT = (pCfg && pCfg->szHandler == "StringTHandler");
    bool bIsString = ZeusFunctionManager::IsCStringType(pCfg);
    bool bIsStruct = (pCfg && pCfg->bIsComplexStruct);

    // --- STRUCTURE CHECK ---
    if (pOffsetData && g_pStructManager && g_pStructManager->HasStruct(pOffsetData->strType))
    {
        if (iNumArgs >= 6)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[6]));
        }
        else if (iNumArgs == 5)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
        }
        else if (iNumArgs == 4)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]));
        }

        if (!this->ResolveStructIntercept(pOffsetData, iElement, iOffset, pCfg))
        {
            return 0;
        }

        bIsStringT = (pCfg && pCfg->szHandler == "StringTHandler");
        bIsString = ZeusFunctionManager::IsCStringType(pCfg);
        bIsStruct = (pCfg && pCfg->bIsComplexStruct);
    }
    else
    {
        // Flexible Element Index parsing
        if (bIsStringT || bIsString)
        {
            if (iNumArgs >= 6)
            {
                iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[6]));
            }
        }
        else if (bIsStruct)
        {
            if (iNumArgs >= 5)
            {
                iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
            }
        }
        else
        {
            if (iNumArgs >= 4)
            {
                iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]));
            }
        }
    }
    // -------------------------

    // --- TEMPLATE-DRIVEN DATA EXTRACTION ---
    if (bIsStringT || bIsString)
    {
        int iMaxLen = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
        const char* szString = "";

        if (bIsStringT)
        {
            int iStringPoolIndex = GetPdata<int>(pPrivateData, iOffset, iElement);
            if (iStringPoolIndex != 0)
            {
                szString = STRING(iStringPoolIndex);
            }
        }
        else
        {
            if (pCfg->ePassMechanism == Pass_Pointer)
            {
                szString = GetPdata<const char*>(pPrivateData, iOffset, iElement);
            }
            else
            {
                szString = GetPdataDirect<const char*>(pPrivateData, iOffset, iElement, pCfg->iSize);
            }

            if (szString == nullptr)
            {
                szString = "";
            }
        }

        MF_SetAmxString(hPlugin, pParams[4], szString, iMaxLen);
        return 1;
    }
    else if (bIsStruct)
    {
        cell* pArray = MF_GetAmxAddr(hPlugin, pParams[4]);
        float* pPhysicalData = GetPdataDirect<float*>(pPrivateData, iOffset, iElement, pCfg->iSize);

        for (int i = 0; i < pCfg->iElementCount; i++)
        {
            pArray[i] = amx_ftoc(pPhysicalData[i]);
        }
        return 1;
    }
    else if (pCfg && pCfg->szBaseType == "float")
    {
        float flVal = (pCfg->iSize == 8)
            ? static_cast<float>(GetPdata<double>(pPrivateData, iOffset, iElement))
            : GetPdata<float>(pPrivateData, iOffset, iElement);
        return amx_ftoc(flVal);
    }
    else if (pCfg && pCfg->szHandler == "EhandleHandler")
    {
        EHANDLE eHandle = GetPdata<EHANDLE>(pPrivateData, iOffset, iElement);
        return this->m_pFuncManager->m_TypeConversion.EdictToId(eHandle.Get());
    }
    else if (pOffsetData->strType == "class_value")
    {
        // Ignore JSON size completely. Treat iElement explicitly as a raw byte shift requested by the scripter.
        return reinterpret_cast<cell>(reinterpret_cast<char*>(pPrivateData) + iOffset + iElement);
    }
    else if (pOffsetData->strType == "class_pointer")
    {
        // Treat iElement as a raw byte shift and read the 4-byte pointer manually to avoid template math
        uint32_t* pTarget = reinterpret_cast<uint32_t*>(reinterpret_cast<char*>(pPrivateData) + iOffset + iElement);
        return static_cast<cell>(*pTarget);
    }
    else if (this->m_pFuncManager->IsEntityClass(pOffsetData->strType))
    {
        void* pEntPointer = GetPdata<void*>(pPrivateData, iOffset, iElement);
        return this->m_pFuncManager->m_TypeConversion.CbaseToId(pEntPointer);
    }
    else // Integer, Boolean, Byte
    {
        int iSize = pCfg ? pCfg->iSize : 4;
        bool bIsUnsigned = pCfg ? pCfg->bIsUnsigned : false;

        if (iSize == 1)
        {
            return bIsUnsigned ? static_cast<cell>(GetPdata<uint8_t>(pPrivateData, iOffset, iElement))
                : static_cast<cell>(GetPdata<int8_t>(pPrivateData, iOffset, iElement));
        }
        if (iSize == 2)
        {
            return bIsUnsigned ? static_cast<cell>(GetPdata<uint16_t>(pPrivateData, iOffset, iElement))
                : static_cast<cell>(GetPdata<int16_t>(pPrivateData, iOffset, iElement));
        }

        return bIsUnsigned ? static_cast<cell>(GetPdata<uint32_t>(pPrivateData, iOffset, iElement))
            : static_cast<cell>(GetPdata<int32_t>(pPrivateData, iOffset, iElement));
    }
}

cell ZeusPrivateData::Set(AMX* hPlugin, cell* pParams)
{
    int iEnt = pParams[1];
    std::string strClass = MF_GetAmxString(hPlugin, pParams[2], 0, nullptr);
    std::string strMember = MF_GetAmxString(hPlugin, pParams[3], 0, nullptr);

    ZeusOffsetData* pOffsetData = this->GetOffsetConfig(strClass, strMember);
    if (pOffsetData == nullptr)
    {
        return 0;
    }

    int iOffset = -1;
    #ifdef ZEUS_IS_WINDOWS
    iOffset = pOffsetData->iWindows;
    #else
    iOffset = pOffsetData->iLinux;
    #endif

    if (iOffset == -1)
    {
        return 0;
    }

    void* pPrivateData = this->m_pFuncManager->m_TypeConversion.IdToCbase(iEnt);
    if (pPrivateData == nullptr)
    {
        return 0;
    }

    int iNumArgs = pParams[0] / sizeof(cell);
    int iElement = 0;

    ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(pOffsetData->strType);

    // Explicitly handle dynamic / multi-dimensional pdata arrays configured via "array_size"
    if (pOffsetData->stArray.IsArray())
    {
        if (iNumArgs < 4)
        {
            return 0;
        }

        if (g_pStructManager && g_pStructManager->HasStruct(pOffsetData->strType))
        {
            Zeus::AmxxLogEx("[Error] You cannot overwrite an entire embedded struct array ('{}') by value. Use Zeus_GetPrivateData and Zeus_SetStructMember instead.", strMember);
            return 0;
        }

        uint8_t* pSlotAddr = reinterpret_cast<uint8_t*>(pPrivateData) + iOffset;
        bool bIsStringT = (pCfg != nullptr && pCfg->szHandler == "StringTHandler");
        bool bIsStringPtrElem = (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsStringT && pCfg->ePassMechanism == Pass_Pointer);
        bool bIsExternalPtr = (!bIsStringPtrElem &&
            !pOffsetData->strType.empty() &&
            pOffsetData->strType.back() == '*' &&
            !this->m_pFuncManager->IsEntityClass(pOffsetData->strType) &&
            !this->m_pFuncManager->IsStructPointerType(pOffsetData->strType));
        void* pArrayData = bIsExternalPtr ? *reinterpret_cast<void**>(pSlotAddr) : static_cast<void*>(pSlotAddr);

        if (pArrayData == nullptr)
        {
            return 0;
        }

        if (pCfg != nullptr && pCfg->szBaseType == "string" && !bIsStringT && !bIsExternalPtr && !pOffsetData->stArray.IsMultiDim())
        {
            const char* szInputString = MF_GetAmxString(hPlugin, pParams[4], 0, nullptr);
            if (bIsStringPtrElem)
            {
                iElement = (iNumArgs >= 5) ? static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5])) : 0;
                if (iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements || g_pStructManager == nullptr)
                {
                    return 0;
                }
                const char* szInterned = g_pStructManager->InternCString(szInputString ? szInputString : "");
                reinterpret_cast<const char**>(pSlotAddr)[iElement] = szInterned;
                return 1;
            }

            int iBufBytes = pOffsetData->stArray.iTotalElements;
            if (iBufBytes > 0)
            {
                char* pDest = reinterpret_cast<char*>(pArrayData);
                strncpy(pDest, szInputString, static_cast<size_t>(iBufBytes - 1));
                pDest[iBufBytes - 1] = '\0';
            }
            return 1;
        }

        if (bIsStringT && !pOffsetData->stArray.IsMultiDim())
        {
            const char* szInputString = MF_GetAmxString(hPlugin, pParams[4], 0, nullptr);
            iElement = (iNumArgs >= 5) ? static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5])) : 0;
            if (iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements)
            {
                return 0;
            }
            reinterpret_cast<int*>(pArrayData)[iElement] = ALLOC_STRING(szInputString);
            return 1;
        }

        // Single-element write into a Vector array: Zeus_SetPrivateData(ent, cls, mem, vecIn, iElement)
        if (pCfg != nullptr && pCfg->bIsComplexStruct && pOffsetData->stArray.vecDims.size() == 2 && iNumArgs >= 5)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
            int iOuterCount = pOffsetData->stArray.vecDims[0];
            if (iElement < 0 || iElement >= iOuterCount)
            {
                return 0;
            }
            float* pVecData = reinterpret_cast<float*>(pArrayData) + iElement * pCfg->iElementCount;
            cell* pInArray = MF_GetAmxAddr(hPlugin, pParams[4]);
            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                pVecData[i] = amx_ctof(pInArray[i]);
            }
            return 1;
        }

        // Single-element scalar/pointer/EHANDLE write: Zeus_SetPrivateData(ent, cls, mem, val, iElement)
        if (!bIsExternalPtr && !pOffsetData->stArray.IsMultiDim() && iNumArgs >= 5)
        {
            iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
            if (iElement < 0 || iElement >= pOffsetData->stArray.iTotalElements)
            {
                return 0;
            }
        }
        else
        {
            return this->m_pFuncManager->WritePawnToNativeArray(
                hPlugin,
                pParams[4],
                pArrayData,
                pOffsetData->strType,
                pOffsetData->stArray) ? 1 : 0;
        }
    }
    else if (iNumArgs >= 5)
    {
        iElement = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[5]));
    }

    bool bIsStringT = (pCfg && pCfg->szHandler == "StringTHandler");
    bool bIsString = ZeusFunctionManager::IsCStringType(pCfg);
    bool bIsStruct = (pCfg && pCfg->bIsComplexStruct);

    // --- STRUCTURE CHECK ---
    if (pOffsetData && g_pStructManager && g_pStructManager->HasStruct(pOffsetData->strType))
    {
        if (!this->ResolveStructIntercept(pOffsetData, iElement, iOffset, pCfg))
        {
            return 0;
        }

        bIsStringT = (pCfg && pCfg->szHandler == "StringTHandler");
        bIsString = ZeusFunctionManager::IsCStringType(pCfg);
        bIsStruct = (pCfg && pCfg->bIsComplexStruct);
    }
    // -------------------------

    // --- TEMPLATE-DRIVEN DATA INJECTION ---
    if (bIsStringT || bIsString)
    {
        const char* szInputString = MF_GetAmxString(hPlugin, pParams[4], 0, nullptr);

        if (bIsStringT)
        {
            SetPdata<int>(pPrivateData, iOffset, ALLOC_STRING(szInputString), iElement);
        }
        else
        {
            if (pCfg->ePassMechanism == Pass_Pointer)
            {
                SetPdata<const char*>(pPrivateData, iOffset, szInputString, iElement);
            }
            else
            {
                char* pDest = GetPdataDirect<char*>(pPrivateData, iOffset, iElement, pCfg->iSize);
                if (pDest != nullptr)
                {
                    strncpy(pDest, szInputString, pCfg->iSize - 1);
                    pDest[pCfg->iSize - 1] = '\0';
                }
            }
        }
        return 1;
    }
    else if (bIsStruct)
    {
        cell* pArray = MF_GetAmxAddr(hPlugin, pParams[4]);
        float* pPhysicalData = GetPdataDirect<float*>(pPrivateData, iOffset, iElement, pCfg->iSize);

        for (int i = 0; i < pCfg->iElementCount; i++)
        {
            pPhysicalData[i] = amx_ctof(pArray[i]);
        }
        return 1;
    }
    else if (pCfg && pCfg->szBaseType == "float")
    {
        cell cRawVal = this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]);
        if (pCfg->iSize == 8)
        {
            SetPdata<double>(pPrivateData, iOffset, static_cast<double>(amx_ctof(cRawVal)), iElement);
        }
        else
        {
            SetPdata<float>(pPrivateData, iOffset, amx_ctof(cRawVal), iElement);
        }
        return 1;
    }
    else if (pCfg && pCfg->szHandler == "EhandleHandler")
    {
        int iTargetEnt = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]));
        edict_t* pTargetEdict = this->m_pFuncManager->m_TypeConversion.IdToEdict(iTargetEnt);
        RefPdata<EHANDLE>(pPrivateData, iOffset, iElement).Set(pTargetEdict);
        return 1;
    }
    else if (pOffsetData->strType == "class_value")
    {
        Zeus::AmxxLogEx("[Error] You cannot overwrite an entire embedded class ('{}') by value. Use Zeus_SetStructMember instead.", strMember);
        return 0;
    }
    else if (pOffsetData->strType == "class_pointer")
    {
        // Treat iElement as a raw byte shift and explicitly cast to safely set the 4-byte pointer
        cell cPtrVal = this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]);
        uint32_t* pTarget = reinterpret_cast<uint32_t*>(reinterpret_cast<char*>(pPrivateData) + iOffset + iElement);
        *pTarget = static_cast<uint32_t>(cPtrVal);
        return 1;
    }
    else if (this->m_pFuncManager->IsEntityClass(pOffsetData->strType))
    {
        int iTargetEnt = static_cast<int>(this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]));
        void* pTargetCbase = this->m_pFuncManager->m_TypeConversion.IdToCbase(iTargetEnt);
        SetPdata<void*>(pPrivateData, iOffset, pTargetCbase, iElement);
        return 1;
    }
    else // Integer, Boolean, Byte
    {
        int iSize = pCfg ? pCfg->iSize : 4;
        cell cValue = this->m_pFuncManager->UnwrapPawnCell(hPlugin, pParams[4]);

        if (pCfg && pCfg->bIsUnsigned && cValue < 0)
        {
            Zeus::AmxxLogEx("[Error] Plugin passed negative value ({}) to an unsigned pdata parameter '{}'. Clamped to 0.", cValue, strMember);
            cValue = 0;
        }

        if (iSize == 1)
        {
            SetPdata<uint8_t>(pPrivateData, iOffset, static_cast<uint8_t>(cValue), iElement);
        }
        else if (iSize == 2)
        {
            SetPdata<uint16_t>(pPrivateData, iOffset, static_cast<uint16_t>(cValue), iElement);
        }
        else
        {
            SetPdata<uint32_t>(pPrivateData, iOffset, static_cast<uint32_t>(cValue), iElement);
        }
        return 1;
    }
}

void ZeusPrivateData::Delete(ZeusPrivateData*& pThis)
{
    if (pThis != nullptr)
    {
        // Clean up any internal dynamic memory or maps first
        pThis->m_mapEntityOffsets.clear();

        // Commit suicide
        delete pThis;
        pThis = nullptr;
    }
}