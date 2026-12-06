#include "ZeusTypeParser.h"
#include "ZeusPlatform.h"
#include "ZeusJson.h"
#include <filesystem>
#include <algorithm>
#include <cstdlib>
#include <cctype>

namespace fs = std::filesystem;

ZeusTypeParser::ZeusTypeParser()
{}

ZeusTypeParser::~ZeusTypeParser()
{
    this->m_mapRegisteredTypes.clear();
}

bool ZeusTypeParser::ParseArraySizeNode(const ZeusJson& jNode, ZeusArraySpec& stOut)
{
    stOut = ZeusArraySpec();

    if (jNode.IsInteger())
    {
        int iDim = jNode.GetInt(0);
        if (iDim > 0)
        {
            stOut.vecDims.push_back(iDim);
            stOut.RecalculateTotal();
        }
        return stOut.IsArray();
    }

    if (jNode.IsArray())
    {
        for (const auto& jElem : jNode)
        {
            if (jElem.IsInteger())
            {
                int iDim = jElem.GetInt(0);
                if (iDim <= 0)
                {
                    stOut = ZeusArraySpec();
                    return false;
                }
                stOut.vecDims.push_back(iDim);
            }
            else if (jElem.IsString())
            {
                int iDim = std::atoi(jElem.GetString().c_str());
                if (iDim <= 0)
                {
                    stOut = ZeusArraySpec();
                    return false;
                }
                stOut.vecDims.push_back(iDim);
            }
            else
            {
                stOut = ZeusArraySpec();
                return false;
            }
        }
        stOut.RecalculateTotal();
        return stOut.IsArray();
    }

    if (jNode.IsString())
    {
        std::string strRaw = jNode.GetString();
        size_t i = 0;
        while (i < strRaw.size())
        {
            while (i < strRaw.size() && !std::isdigit(static_cast<unsigned char>(strRaw[i])) && strRaw[i] != '-')
            {
                i++;
            }
            if (i >= strRaw.size())
            {
                break;
            }
            char* pEnd = nullptr;
            long lVal = std::strtol(strRaw.c_str() + i, &pEnd, 10);
            if (pEnd == strRaw.c_str() + i || lVal <= 0)
            {
                stOut = ZeusArraySpec();
                return false;
            }
            stOut.vecDims.push_back(static_cast<int>(lVal));
            i = static_cast<size_t>(pEnd - strRaw.c_str());
        }
        stOut.RecalculateTotal();
        return stOut.IsArray();
    }

    return false;
}

bool ZeusTypeParser::ParseArraySpecFromObject(const ZeusJson& jParent, ZeusArraySpec& stOut)
{
    stOut = ZeusArraySpec();
    if (!jParent.IsObject() || !jParent.Contains("array_size"))
    {
        return false;
    }

    std::string strOSKey = ZEUS_PLATFORM_KEY;
    const ZeusJson& jArrNode = jParent["array_size"];
    if (jArrNode.IsObject() && jArrNode.Contains(strOSKey))
    {
        return ParseArraySizeNode(jArrNode[strOSKey], stOut);
    }

    return ParseArraySizeNode(jArrNode, stOut);
}

bool ZeusTypeParser::LoadTypes(const std::string& strFilePath)
{
    ZeusJson jData;
    if (!jData.Open(strFilePath))
    {
        jData.Close();
        return false;
    }

    // ABORT PROTECTION: Check this BEFORE the loop to save the process.
    if (jData.IsDiscarded() || !jData.IsObject())
    {
        jData.Close();
        return false;
    }

    for (const auto& it : jData.Items())
    {
        const ZeusJson& jConfig = it.value();

        if (!jConfig.IsObject())
        {
            continue;
        }

        std::string strTypeName = it.key();
        std::string strOSKey = ZEUS_PLATFORM_KEY;

        // FIX: Check jConfig, not jData
        std::string strArgVectorStruct = jConfig.Contains("is_complex_struct_" + strOSKey) ?
            "is_complex_struct_" + strOSKey :
            "is_complex_struct";

        ZeusTypeConfig stType;

        stType.szBaseType = jConfig.value("baseType", "int");
        stType.iSize = jConfig.value("size", 4);
        stType.iElementCount = jConfig.value("elements", 1);
        stType.bIsDynamicArray = jConfig.value("array_dynamic", false);
        stType.bIsBoolean = jConfig.value("is_boolean", false);
        stType.bIsUnsigned = jConfig.value("unsigned", false);
        stType.bIsComplexStruct = jConfig.value(strArgVectorStruct, false);

        // --- THE VECTOR ABI FIX ---
        // Dynamically check for pass_linux or pass_windows, fallback to default "pass"
        std::string strPassKey = "pass_" + strOSKey;
        std::string strPass = jConfig.value(strPassKey, jConfig.value("pass", "value"));

        if (strPass == "pointer")
        {
            stType.ePassMechanism = Pass_Pointer;
        }
        else if (strPass == "reference")
        {
            stType.ePassMechanism = Pass_Reference;
        }
        else
        {
            stType.ePassMechanism = Pass_Value;
        }

        stType.szHandler = jConfig.value("handler", "none");

        if (jConfig.Contains("element_size"))
        {
            stType.iElementByteSize = jConfig.value("element_size", 4);
        }
        else if (stType.szHandler == "EhandleHandler")
        {
            stType.iElementByteSize = 8;
        }
        else if (stType.ePassMechanism == Pass_Value && stType.iElementCount > 1 && stType.iSize >= stType.iElementCount)
        {
            stType.iElementByteSize = stType.iSize / stType.iElementCount;
        }
        else if (stType.ePassMechanism == Pass_Value && stType.iSize > 0)
        {
            stType.iElementByteSize = stType.iSize;
        }
        else
        {
            stType.iElementByteSize = 4;
        }

        this->m_mapRegisteredTypes[strTypeName] = stType;
    }

    // Second pass: resolve element byte sizes for pointer/reference types (e.g. float* -> float, short* -> short)
    for (auto& pair : this->m_mapRegisteredTypes)
    {
        const std::string& strName = pair.first;
        ZeusTypeConfig& stCfg = pair.second;

        if (!strName.empty() && (strName.back() == '*' || strName.back() == '&'))
        {
            std::string strBase = strName.substr(0, strName.size() - 1);
            auto itBase = this->m_mapRegisteredTypes.find(strBase);
            if (itBase != this->m_mapRegisteredTypes.end() && itBase->second.iElementByteSize > 0)
            {
                stCfg.iElementByteSize = itBase->second.iElementByteSize;
            }
        }
    }

    jData.Close();
    return true;
}

bool ZeusTypeParser::LoadLongTypes(const std::string& strDirectoryPath)
{
    if (!fs::exists(strDirectoryPath) || !fs::is_directory(strDirectoryPath))
    {
        return false;
    }

    for (const auto& entry : fs::directory_iterator(strDirectoryPath))
    {
        if (entry.path().extension() != ".json")
        {
            continue;
        }

        // Extract the filename without the .json extension (e.g., "USE_TYPE")
        std::string strExpecteSigilme = entry.path().stem().string();

        ZeusJson jData;
        if (!jData.Open(entry.path().string()))
        {
            jData.Close();
            continue;
        }

        // Validate that the root node is a non-empty JSON array
        if (jData.IsDiscarded() || !jData.IsArray() || jData.Empty())
        {
            jData.Close();
            continue;
        }

        // Ensure the first element is a string
        if (!jData[0].IsString())
        {
            jData.Close();
            continue;
        }

        std::string strParseSigilme = jData[0].GetString();

        // STRICT VALIDATION: The name inside the JSON must match the filename
        if (strParseSigilme != strExpecteSigilme)
        {
            jData.Close();
            continue;
        }

        // Create a standard signed integer configuration matching types.json ("integer")
        ZeusTypeConfig stType;
        stType.szBaseType = "integer";
        stType.iSize = 4;
        stType.iElementByteSize = 4;
        stType.iElementCount = 1;
        stType.ePassMechanism = Pass_Value;
        stType.szHandler = "none";
        stType.bIsComplexStruct = false;
        stType.bIsDynamicArray = false;
        stType.bIsBoolean = false;
        stType.bIsUnsigned = false;

        // Inject it directly into the main types map
        this->m_mapRegisteredTypes[strParseSigilme] = stType;

        jData.Close();
    }

    return true;
}

ZeusTypeParser* ZeusTypeParser::Create()
{
    // Internalizes the 'new' keyword
    return new ZeusTypeParser();
}

void ZeusTypeParser::Remove(ZeusTypeParser*& pParser)
{
    // The King's safety check
    if (pParser != ZeusNullParser)
    {
        delete pParser;

        // Automatically nullify the pointer in the calling scope
        pParser = ZeusNullParser;
    }
}

std::string ZeusTypeParser::Trim(const std::string& szInput)
{
    std::string szResult = szInput;

    // 1. Remove JSON formatting artifacts (Quotes, commas, colons, newlines, tabs)
    szResult.erase(std::remove(szResult.begin(), szResult.end(), '\"'), szResult.end());
    szResult.erase(std::remove(szResult.begin(), szResult.end(), ','), szResult.end());
    szResult.erase(std::remove(szResult.begin(), szResult.end(), ':'), szResult.end());
    szResult.erase(std::remove(szResult.begin(), szResult.end(), '\t'), szResult.end());
    szResult.erase(std::remove(szResult.begin(), szResult.end(), '\r'), szResult.end());
    szResult.erase(std::remove(szResult.begin(), szResult.end(), '\n'), szResult.end());

    // 2. TRUE TRIM: Remove only leading spaces
    size_t start = szResult.find_first_not_of(' ');
    if (start == std::string::npos)
    {
        return ""; // The string is entirely spaces
    }
    szResult = szResult.substr(start);

    // 3. TRUE TRIM: Remove only trailing spaces
    size_t end = szResult.find_last_not_of(' ');
    if (end != std::string::npos)
    {
        szResult = szResult.substr(0, end + 1);
    }

    return szResult;
}

// Update the signature to use const std::string&
ZeusTypeConfig* ZeusTypeParser::GetType(const std::string& strTypeName)
{
    std::string strClean = this->Trim(strTypeName);
    if (strClean.empty())
    {
        return ZeusNullParser;
    }

    // 1. Direct Lookup
    auto it = this->m_mapRegisteredTypes.find(strClean);
    if (it != this->m_mapRegisteredTypes.end())
    {
        return &it->second;
    }

    // 2. Dynamic Pointer/Reference Resolution
    // If the type isn't in the JSON, check if it's a variation of a base type.
    if (strClean.back() == '*' || strClean.back() == '&')
    {
        bool bIsReference = (strClean.back() == '&');
        std::string strBase = strClean.substr(0, strClean.length() - 1);
        while (!strBase.empty() && strBase.back() == ' ')
        {
            strBase.pop_back();
        }

        // Look up the base type (e.g., "int" from "int*")
        auto itBase = this->m_mapRegisteredTypes.find(strBase);
        if (itBase != this->m_mapRegisteredTypes.end())
        {
            // Create a new dynamic entry in the map for this pointer/ref
            ZeusTypeConfig stNew = itBase->second;
            stNew.iElementByteSize = (itBase->second.iElementByteSize > 0) ? itBase->second.iElementByteSize : itBase->second.iSize;
            stNew.iSize = 4; // All pointers/references in x86 are 4 bytes
            stNew.ePassMechanism = bIsReference ? Pass_Reference : Pass_Pointer;
            stNew.bIsComplexStruct = false; // Even if base is Vector, Vector* is just a pointer

            this->m_mapRegisteredTypes[strClean] = stNew;
            return &this->m_mapRegisteredTypes[strClean];
        }
    }

    return ZeusNullParser;
}