// 1. ALL Standard C++ Libraries MUST go first
#include <filesystem>
#include <fstream>
#include <vector>
#include <string>
#include <unordered_map>
#include <cstring>

// 2. Zeus headers
#include "ZeusJson.h"
#include "ZeusTypeParser.h"
#include "ZeusFunctionManager.h"
#include "ZeusStructManager.h"
#include "ZeusLogger.h"
#undef close

namespace fs = std::filesystem;

extern std::string g_strEngineName;
extern std::string g_strZeusModName;
extern ZeusFunctionManager* g_pFunctionManager;

ZeusStructManager* g_pStructManager = nullptr;

ZeusStructManager::~ZeusStructManager()
{
	this->FreeAllAllocatedStructs();
}

ZeusStructManager* ZeusStructManager::Create()
{
	return new ZeusStructManager();
}

void ZeusStructManager::Destroy(ZeusStructManager*& pManager)
{
	if (pManager != nullptr)
	{
		delete pManager;
		pManager = nullptr;
	}
}

bool ZeusStructManager::LoadStructDefinitions(const std::string& strBaseDir)
{
	std::string strModName = g_strZeusModName.empty() ? "valve" : g_strZeusModName;

	// 1. Define search paths from lowest priority to highest priority.
	std::vector<std::string> vecSearchPaths =
	{
		strBaseDir + "/structs/engine/any",
		strBaseDir + "/structs/engine/all",
		strBaseDir + "/structs/engine/" + g_strEngineName,
		strBaseDir + "/structs/engine/custom", // Strictly for custom engines (e.g., sven if undetected)
		strBaseDir + "/structs/mod/all",
		strBaseDir + "/structs/mod/" + strModName
	};

	std::unordered_map<std::string, std::string> mapStructFiles;

	for (const std::string& strPath : vecSearchPaths)
	{
		if (!fs::exists(strPath) || !fs::is_directory(strPath))
		{
			continue;
		}

		for (const auto& entry : fs::recursive_directory_iterator(strPath))
		{
			if (entry.path().extension() == ".json")
			{
				std::string strFileName = entry.path().stem().string();
				mapStructFiles[strFileName] = entry.path().string();
			}
		}
	}

	if (mapStructFiles.empty())
	{
		Zeus::AmxxLogEx("[Structs] Fatal: No struct JSON files found.");
		return false;
	}

	m_mapStructs.clear();
	m_mapStructSizes.clear();
	m_mapStructAlignments.clear();

	struct ZeusPendingStruct
	{
		std::string strCleanName;
		std::string strFileName;
		ZeusJson jMembers;
		bool bParsed;
		bool bInvalidSyntax;
	};

	std::vector<ZeusPendingStruct> vecPending;

	// 1. Pre-load all files into memory
	for (const auto& pair : mapStructFiles)
	{
		std::string strExpectedStructName = pair.first;
		std::string strTargetFile = pair.second;

		ZeusJson jData;
		if (!jData.Open(strTargetFile))
		{
			jData.Close();
			continue;
		}

		if (jData.IsDiscarded() || !jData.IsObject())
		{
			jData.Close();
			continue;
		}

		for (const auto& stItem : jData.Items())
		{
			if (!stItem.value().IsArray())
			{
				continue;
			}

			std::string strCleanStructName = stItem.key();
			while (!strCleanStructName.empty() && strCleanStructName.back() == '*')
			{
				strCleanStructName.pop_back();
			}

			if (strCleanStructName != strExpectedStructName)
			{
				Zeus::AmxxLogEx("[Structs] Warning: Root key '{}' does not match filename '{}.json'.", stItem.key(), strExpectedStructName);
				continue;
			}

			ZeusPendingStruct stPending;
			stPending.strCleanName = strCleanStructName;
			stPending.strFileName = strExpectedStructName;
			stPending.jMembers = stItem.value(); // Invokes deep copy assignment operator
			stPending.bParsed = false;
			stPending.bInvalidSyntax = false;
			vecPending.push_back(std::move(stPending));
		}

		// The King's Safety Check: Force memory clearance after reading
		jData.Close();
	}

	bool bChangesMade = true;
	int iPassCount = 0;

	// 2. The 2-Pass Compilation Loop
	while (bChangesMade && iPassCount < 20)
	{
		bChangesMade = false;
		iPassCount++;

		for (auto& stPending : vecPending)
		{
			if (stPending.bParsed || stPending.bInvalidSyntax) continue;

			bool bMissingDependency = false;

			for (const auto& jMember : stPending.jMembers)
			{
				if (!jMember.Contains("type")) continue;
				std::string strType = jMember["type"].GetString();
				if (ZeusFunctionManager::HasInlineArraySyntax(strType))
				{
					Zeus::AmxxLogEx("[Structs] Error: Struct '{}' member '{}' uses invalid inline array syntax '{}'. Use base type with \"array_size\" key instead.",
						stPending.strCleanName, jMember.value("name", "<unnamed>"), strType);
					stPending.bInvalidSyntax = true;
					bMissingDependency = true;
					break;
				}

				ZeusTypeConfig* pCfg = g_pFunctionManager->m_pTypeParser->GetType(strType);

				if (pCfg == nullptr &&
					!g_pFunctionManager->IsEntityClass(strType) &&
					(strType.empty() || strType.back() != '*') &&
					strType != "byte" &&
					strType != "short")
				{
					if (m_mapStructSizes.find(strType) == m_mapStructSizes.end())
					{
						bMissingDependency = true;
						break;
					}
				}
			}

			if (bMissingDependency) continue;

			int iCurrentOffset = 0;
			int iMemberCount = 0;
			int iMaxStructAlign = 1;

			for (const auto& jMember : stPending.jMembers)
			{
				if (!jMember.Contains("name") || !jMember.Contains("type"))
				{
					continue;
				}

				ZeusStructMember stNewMember;
				std::string strName = jMember["name"].GetString();
				stNewMember.m_strType = jMember["type"].GetString();

				ZeusArraySpec stMemberArr;
				ZeusTypeParser::ParseArraySpecFromObject(jMember, stMemberArr);

				int iSize = jMember.value("size", 0);
				int iAlignment = 4;

				ZeusTypeConfig* pCfg = g_pFunctionManager->m_pTypeParser->GetType(stNewMember.m_strType);
				bool bIsEntityType = g_pFunctionManager->IsEntityClass(stNewMember.m_strType);
				bool bEndsWithStar = (!stNewMember.m_strType.empty() && stNewMember.m_strType.back() == '*');
				std::string strNoStar;
				if (bEndsWithStar)
				{
					strNoStar = stNewMember.m_strType.substr(0, stNewMember.m_strType.size() - 1);
					while (!strNoStar.empty() && (strNoStar.back() == ' ' || strNoStar.back() == '\t'))
					{
						strNoStar.pop_back();
					}
				}

				if (stMemberArr.IsArray())
				{
					// 1. Inline char buffer inside struct (char with "array_size")
					if (pCfg != nullptr && pCfg->szBaseType == "string" && !bEndsWithStar && !stMemberArr.IsMultiDim())
					{
						stNewMember.m_eType = ZeusStructType::TYPE_CHAR_ARRAY;
						stNewMember.m_stArray = stMemberArr;
						stNewMember.m_iElementByteSize = 1;
						stNewMember.m_bIsPointer = false;
						iAlignment = 1;
						if (iSize == 0)
						{
							iSize = stMemberArr.iTotalElements;
						}
					}
					// 2. Inline array of nested structs (e.g. hull_t with "array_size": 4) or pointer to struct array
					else if (!bEndsWithStar && m_mapStructSizes.count(stNewMember.m_strType) > 0)
					{
						int iSubStructSize = m_mapStructSizes[stNewMember.m_strType];
						stNewMember.m_eType = ZeusStructType::TYPE_STRUCT_ARRAY;
						stNewMember.m_strBaseStruct = stNewMember.m_strType;
						stNewMember.m_stArray = stMemberArr;
						stNewMember.m_iElementByteSize = iSubStructSize;
						stNewMember.m_bIsPointer = false;
						iAlignment = m_mapStructAlignments.count(stNewMember.m_strType) ? m_mapStructAlignments[stNewMember.m_strType] : 4;
						if (iSize == 0)
						{
							iSize = iSubStructSize * stMemberArr.iTotalElements;
						}
					}
					else if (bEndsWithStar && !bIsEntityType && m_mapStructSizes.count(strNoStar) > 0)
					{
						int iSubStructSize = m_mapStructSizes[strNoStar];
						stNewMember.m_eType = ZeusStructType::TYPE_STRUCT_ARRAY;
						stNewMember.m_strBaseStruct = strNoStar;
						stNewMember.m_stArray = stMemberArr;
						stNewMember.m_iElementByteSize = iSubStructSize;
						stNewMember.m_bIsPointer = true;
						iAlignment = 4;
						if (iSize == 0)
						{
							iSize = 4;
						}
					}
					// 3. Pointer to external primitive array (float* with array_size) vs inline array (float/int/edict_t* with array_size)
					else
					{
						g_pFunctionManager->NormalizeTypeArraySpec(stNewMember.m_strType, stMemberArr);
						int iElemBytes = g_pFunctionManager->GetArrayElementByteSize(stNewMember.m_strType);
						bool bIsExternalArrayPtr = (bEndsWithStar && !bIsEntityType);

						stNewMember.m_eType = ZeusStructType::TYPE_ARRAY;
						stNewMember.m_stArray = stMemberArr;
						stNewMember.m_iElementByteSize = iElemBytes;
						stNewMember.m_bIsPointer = bIsExternalArrayPtr;

						if (bIsExternalArrayPtr)
						{
							iAlignment = 4;
							if (iSize == 0)
							{
								iSize = 4;
							}
						}
						else
						{
							iAlignment = (iElemBytes == 1) ? 1 : ((iElemBytes == 2) ? 2 : 4);
							if (iSize == 0)
							{
								iSize = iElemBytes * stMemberArr.iTotalElements;
							}
						}
					}
				}
				else if (pCfg != nullptr)
				{
					if (pCfg->szHandler == "StringTHandler" || pCfg->szBaseType == "string_t")
					{
						stNewMember.m_eType = ZeusStructType::TYPE_STRING;
					}
					else if (pCfg->szBaseType == "string")
					{
						if (!bEndsWithStar && pCfg->iSize == 1)
						{
							stNewMember.m_eType = ZeusStructType::TYPE_INT;
						}
						else
						{
							stNewMember.m_eType = ZeusStructType::TYPE_CSTRING;
							stNewMember.m_bIsPointer = true;
						}
					}
					else if (pCfg->szBaseType == "integer" || pCfg->szBaseType == "int")
					{
						stNewMember.m_eType = ZeusStructType::TYPE_INT;
					}
					else if (pCfg->szBaseType == "float")
					{
						if (pCfg->szHandler == "VectorHandler" || pCfg->iElementCount > 1)
						{
							stNewMember.m_eType = ZeusStructType::TYPE_VECTOR;
							stNewMember.m_iElementCount = (pCfg->iElementCount > 0) ? pCfg->iElementCount : 3;
						}
						else
						{
							stNewMember.m_eType = ZeusStructType::TYPE_FLOAT;
						}
					}
					if (iSize == 0)
					{
						iSize = (pCfg->iSize > 0) ? pCfg->iSize : 4;
					}
					if (bEndsWithStar)
					{
						stNewMember.m_bIsPointer = true;
						iAlignment = 4;
					}
					else if (pCfg->iSize == 1 || stNewMember.m_strType == "byte")
					{
						iAlignment = 1;
					}
					else if (pCfg->iSize == 2 || stNewMember.m_strType == "short")
					{
						iAlignment = 2;
					}
					#ifdef ZEUS_IS_WINDOWS
					else if (pCfg->iSize == 8)
					{
						iAlignment = 8;
					}
					#endif
				}
				else if (bIsEntityType)
				{
					stNewMember.m_eType = ZeusStructType::TYPE_EDICT;
					stNewMember.m_bIsPointer = true;

					if (iSize == 0)
					{
						iSize = 4;
					}
				}
				else if (bEndsWithStar)
				{
					stNewMember.m_eType = ZeusStructType::TYPE_INT;
					stNewMember.m_bIsPointer = true;
					if (m_mapStructSizes.count(strNoStar) > 0)
					{
						stNewMember.m_strBaseStruct = strNoStar;
						stNewMember.m_iElementByteSize = m_mapStructSizes[strNoStar];
					}

					if (iSize == 0)
					{
						iSize = 4;
					}
				}
				else if (m_mapStructSizes.count(stNewMember.m_strType) > 0)
				{
					stNewMember.m_eType = ZeusStructType::TYPE_STRUCT;
					stNewMember.m_strBaseStruct = stNewMember.m_strType;
					stNewMember.m_iElementByteSize = m_mapStructSizes[stNewMember.m_strType];
					iAlignment = m_mapStructAlignments.count(stNewMember.m_strType) ? m_mapStructAlignments[stNewMember.m_strType] : 4;

					if (iSize == 0)
					{
						iSize = m_mapStructSizes[stNewMember.m_strType];
					}
				}
				else
				{
					stNewMember.m_eType = ZeusStructType::TYPE_UNKNOWN;
					Zeus::AmxxLogEx("[Structs] Warning: Unknown type '{}'.", stNewMember.m_strType);

					if (iSize == 0)
					{
						iSize = 4;
					}
				}

				if (stNewMember.m_strType == "byte")
				{
					iAlignment = 1;
				}
				else if (stNewMember.m_strType == "short")
				{
					iAlignment = 2;
				}

				if (iAlignment > iMaxStructAlign)
				{
					iMaxStructAlign = iAlignment;
				}

				if (iCurrentOffset % iAlignment != 0)
				{
					iCurrentOffset += iAlignment - (iCurrentOffset % iAlignment);
				}

				stNewMember.m_iOffset = iCurrentOffset;
				stNewMember.m_iByteSize = iSize;
				m_mapStructs[stPending.strCleanName][strName] = stNewMember;

				iCurrentOffset += iSize;
				iMemberCount++;
			}

			if (iMaxStructAlign > 1 && (iCurrentOffset % iMaxStructAlign) != 0)
			{
				iCurrentOffset += iMaxStructAlign - (iCurrentOffset % iMaxStructAlign);
			}

			m_mapStructSizes[stPending.strCleanName] = iCurrentOffset;
			m_mapStructAlignments[stPending.strCleanName] = iMaxStructAlign;
			Zeus::AmxxLogEx("[Structs] Mapped struct '{}': {} members, {} bytes.", stPending.strCleanName, iMemberCount, iCurrentOffset);

			stPending.bParsed = true;
			bChangesMade = true;
		}
	}

	// Post-pass: resolve struct target metadata for pointer members (supports circular/out-of-order definitions)
	for (auto& structPair : m_mapStructs)
	{
		for (auto& memberPair : structPair.second)
		{
			ZeusStructMember& stMem = memberPair.second;
			if (!stMem.m_bIsPointer || !stMem.m_strBaseStruct.empty() || stMem.m_strType.empty() || stMem.m_strType.back() != '*')
			{
				continue;
			}

			std::string strBase = stMem.m_strType.substr(0, stMem.m_strType.size() - 1);
			while (!strBase.empty() && (strBase.back() == ' ' || strBase.back() == '\t'))
			{
				strBase.pop_back();
			}

			auto itSz = m_mapStructSizes.find(strBase);
			if (itSz != m_mapStructSizes.end())
			{
				stMem.m_strBaseStruct = strBase;
				stMem.m_iElementByteSize = itSz->second;
				if (stMem.m_eType == ZeusStructType::TYPE_ARRAY && stMem.m_stArray.IsArray())
				{
					stMem.m_eType = ZeusStructType::TYPE_STRUCT_ARRAY;
				}
			}
		}
	}

	for (const auto& stPending : vecPending)
	{
		if (!stPending.bParsed && !stPending.bInvalidSyntax)
		{
			Zeus::AmxxLogEx("[Structs] Warning: Failed to map struct '{}' due to an unresolved member type.", stPending.strCleanName);
		}
	}

	return true;
}

ZeusStructMember* ZeusStructManager::GetStructMember(const std::string& strStructName, const std::string& strMemberName)
{
	auto itStruct = m_mapStructs.find(strStructName);

	if (itStruct != m_mapStructs.end())
	{
		auto itMember = itStruct->second.find(strMemberName);

		if (itMember != itStruct->second.end())
		{
			return &itMember->second;
		}
	}

	return nullptr;
}

bool ZeusStructManager::ReadMemberFromAddress(void* pBaseAddress, const ZeusStructMember* pMember, ZeusStructData& outData)
{
	if (pBaseAddress == nullptr || pMember == nullptr)
	{
		return false;
	}

	uint8_t* pMemoryAddress = reinterpret_cast<uint8_t*>(pBaseAddress) + pMember->m_iOffset;

	switch (pMember->m_eType)
	{
		case ZeusStructType::TYPE_INT:
		{
			ZeusTypeConfig* pCfg = (g_pFunctionManager != nullptr && g_pFunctionManager->m_pTypeParser != nullptr)
				? g_pFunctionManager->m_pTypeParser->GetType(pMember->m_strType)
				: nullptr;
			bool bIsUnsigned = (pCfg != nullptr) ? pCfg->bIsUnsigned : false;
			bool bIsBool = (pCfg != nullptr) ? pCfg->bIsBoolean : false;

			cell cVal = 0;
			if (pMember->m_iByteSize == 1)
			{
				cVal = (bIsUnsigned || bIsBool)
					? static_cast<cell>(*reinterpret_cast<const uint8_t*>(pMemoryAddress))
					: static_cast<cell>(*reinterpret_cast<const int8_t*>(pMemoryAddress));
			}
			else if (pMember->m_iByteSize == 2)
			{
				cVal = bIsUnsigned
					? static_cast<cell>(*reinterpret_cast<const uint16_t*>(pMemoryAddress))
					: static_cast<cell>(*reinterpret_cast<const int16_t*>(pMemoryAddress));
			}
			else
			{
				cVal = bIsUnsigned
					? static_cast<cell>(*reinterpret_cast<const uint32_t*>(pMemoryAddress))
					: static_cast<cell>(*reinterpret_cast<const int32_t*>(pMemoryAddress));
			}

			if (bIsBool)
			{
				cVal = (cVal != 0) ? 1 : 0;
			}

			outData.cValue = cVal;
			break;
		}
		case ZeusStructType::TYPE_FLOAT:
		{
			if (pMember->m_iByteSize == 8)
			{
				float flConv = static_cast<float>(*reinterpret_cast<const double*>(pMemoryAddress));
				outData.cValue = amx_ftoc(flConv);
			}
			else
			{
				outData.cValue = amx_ftoc(*reinterpret_cast<const float*>(pMemoryAddress));
			}
			break;
		}
		case ZeusStructType::TYPE_STRING:
		{
			int iStringOffset = *reinterpret_cast<const int*>(pMemoryAddress);
			outData.strValue = (iStringOffset != 0) ? STRING(iStringOffset) : "";
			break;
		}
		case ZeusStructType::TYPE_CSTRING:
		{
			const char* szPtr = *reinterpret_cast<const char* const*>(pMemoryAddress);
			outData.strValue = (szPtr != nullptr) ? szPtr : "";
			break;
		}
		case ZeusStructType::TYPE_VECTOR:
		{
			const float* pEngineVector = reinterpret_cast<const float*>(pMemoryAddress);
			int iCount = (pMember->m_iElementCount > 0 && pMember->m_iElementCount <= 3) ? pMember->m_iElementCount : 3;
			for (int i = 0; i < iCount; i++)
			{
				outData.fVector[i] = pEngineVector[i];
			}
			break;
		}
		case ZeusStructType::TYPE_STRUCT:
		{
			outData.cValue = reinterpret_cast<cell>(pMemoryAddress);
			break;
		}
		case ZeusStructType::TYPE_EDICT:
		{
			std::string strCleanType = pMember->m_strType;
			if (!strCleanType.empty() && strCleanType.back() == '*')
			{
				strCleanType.pop_back();
			}

			std::string strBaseClass = "cbase";
			if (g_pFunctionManager->m_mapClassInheritance.count(strCleanType) > 0)
			{
				strBaseClass = g_pFunctionManager->m_mapClassInheritance[strCleanType];
			}
			else if (strCleanType == "edict" || strCleanType == "entvars")
			{
				strBaseClass = strCleanType;
			}

			if (strBaseClass == "edict")
			{
				edict_t* pEdict = *reinterpret_cast<edict_t* const*>(pMemoryAddress);
				outData.cValue = g_pFunctionManager->m_TypeConversion.EdictToId(pEdict);
			}
			else if (strBaseClass == "entvars")
			{
				entvars_t* pVars = *reinterpret_cast<entvars_t* const*>(pMemoryAddress);
				outData.cValue = g_pFunctionManager->m_TypeConversion.EntvarsToId(pVars);
			}
			else
			{
				void* pCbase = *reinterpret_cast<void* const*>(pMemoryAddress);
				outData.cValue = g_pFunctionManager->m_TypeConversion.CbaseToId(pCbase);
			}
			break;
		}
		default:
		{
			return false;
		}
	}

	return true;
}

bool ZeusStructManager::WriteMemberToAddress(void* pBaseAddress, const ZeusStructMember* pMember, const ZeusStructData& inData)
{
	if (pBaseAddress == nullptr || pMember == nullptr)
	{
		return false;
	}

	uint8_t* pMemoryAddress = reinterpret_cast<uint8_t*>(pBaseAddress) + pMember->m_iOffset;

	switch (pMember->m_eType)
	{
		case ZeusStructType::TYPE_INT:
		{
			ZeusTypeConfig* pCfg = (g_pFunctionManager != nullptr && g_pFunctionManager->m_pTypeParser != nullptr)
				? g_pFunctionManager->m_pTypeParser->GetType(pMember->m_strType)
				: nullptr;
			bool bIsBool = (pCfg != nullptr) ? pCfg->bIsBoolean : false;
			cell cVal = bIsBool ? ((inData.cValue != 0) ? 1 : 0) : inData.cValue;

			if (pMember->m_iByteSize == 1)
			{
				*reinterpret_cast<uint8_t*>(pMemoryAddress) = static_cast<uint8_t>(cVal);
			}
			else if (pMember->m_iByteSize == 2)
			{
				*reinterpret_cast<uint16_t*>(pMemoryAddress) = static_cast<uint16_t>(cVal);
			}
			else
			{
				*reinterpret_cast<uint32_t*>(pMemoryAddress) = static_cast<uint32_t>(cVal);
			}
			break;
		}
		case ZeusStructType::TYPE_FLOAT:
		{
			if (pMember->m_iByteSize == 8)
			{
				*reinterpret_cast<double*>(pMemoryAddress) = static_cast<double>(amx_ctof(inData.cValue));
			}
			else
			{
				*reinterpret_cast<float*>(pMemoryAddress) = amx_ctof(inData.cValue);
			}
			break;
		}
		case ZeusStructType::TYPE_STRING:
		{
			int iNewStringOffset = (!inData.strValue.empty()) ? ALLOC_STRING(inData.strValue.c_str()) : 0;
			*reinterpret_cast<int*>(pMemoryAddress) = iNewStringOffset;
			break;
		}
		case ZeusStructType::TYPE_CSTRING:
		{
			const char* szAlloc = this->InternCString(inData.strValue);
			*reinterpret_cast<const char**>(pMemoryAddress) = szAlloc;
			break;
		}
		case ZeusStructType::TYPE_VECTOR:
		{
			float* pEngineVector = reinterpret_cast<float*>(pMemoryAddress);
			int iCount = (pMember->m_iElementCount > 0 && pMember->m_iElementCount <= 3) ? pMember->m_iElementCount : 3;
			for (int i = 0; i < iCount; i++)
			{
				pEngineVector[i] = inData.fVector[i];
			}
			break;
		}
		case ZeusStructType::TYPE_EDICT:
		{
			std::string strCleanType = pMember->m_strType;
			if (!strCleanType.empty() && strCleanType.back() == '*')
			{
				strCleanType.pop_back();
			}

			std::string strBaseClass = "cbase";
			if (g_pFunctionManager->m_mapClassInheritance.count(strCleanType) > 0)
			{
				strBaseClass = g_pFunctionManager->m_mapClassInheritance[strCleanType];
			}
			else if (strCleanType == "edict" || strCleanType == "entvars")
			{
				strBaseClass = strCleanType;
			}

			if (strBaseClass == "edict")
			{
				*reinterpret_cast<edict_t**>(pMemoryAddress) = g_pFunctionManager->m_TypeConversion.IdToEdict(inData.cValue);
			}
			else if (strBaseClass == "entvars")
			{
				*reinterpret_cast<entvars_t**>(pMemoryAddress) = g_pFunctionManager->m_TypeConversion.IdToEntvars(inData.cValue);
			}
			else
			{
				*reinterpret_cast<void**>(pMemoryAddress) = g_pFunctionManager->m_TypeConversion.IdToCbase(inData.cValue);
			}
			break;
		}
		default:
		{
			return false;
		}
	}

	return true;
}

bool ZeusStructManager::GetPevValue(int iEntityId, const std::string& strMember, ZeusStructData& outData)
{
	entvars_t* pEntvars = g_pFunctionManager->m_TypeConversion.IdToEntvars(iEntityId);
	return this->ReadMemberFromAddress(pEntvars, this->GetStructMember("entvars_t", strMember), outData);
}

bool ZeusStructManager::SetPevValue(int iEntityId, const std::string& strMember, const ZeusStructData& inData)
{
	entvars_t* pEntvars = g_pFunctionManager->m_TypeConversion.IdToEntvars(iEntityId);
	return this->WriteMemberToAddress(pEntvars, this->GetStructMember("entvars_t", strMember), inData);
}

bool ZeusStructManager::GetGlobalValue(const std::string& strMember, ZeusStructData& outData)
{
	return this->ReadMemberFromAddress(gpGlobals, this->GetStructMember("globalvars_t", strMember), outData);
}

bool ZeusStructManager::SetGlobalValue(const std::string& strMember, const ZeusStructData& inData)
{
	return this->WriteMemberToAddress(gpGlobals, this->GetStructMember("globalvars_t", strMember), inData);
}

bool ZeusStructManager::GetMemoryValue(void* pBaseAddress, const std::string& strStructName, const std::string& strMemberName, ZeusStructData& outData)
{
	return this->ReadMemberFromAddress(pBaseAddress, this->GetStructMember(strStructName, strMemberName), outData);
}

bool ZeusStructManager::SetMemoryValue(void* pBaseAddress, const std::string& strStructName, const std::string& strMemberName, const ZeusStructData& inData)
{
	return this->WriteMemberToAddress(pBaseAddress, this->GetStructMember(strStructName, strMemberName), inData);
}

void* ZeusStructManager::CreateStructInstance(const std::string& strStructName, int iCount)
{
	if (iCount <= 0 || iCount > 1048576)
	{
		return nullptr;
	}

	int iElemSize = this->GetStructSize(strStructName);
	if (iElemSize <= 0)
	{
		return nullptr;
	}

	size_t uTotal = static_cast<size_t>(iElemSize) * static_cast<size_t>(iCount);
	if (uTotal == 0 || uTotal > 67108864u)
	{
		return nullptr;
	}

	uint8_t* pBlock = new uint8_t[uTotal]();

	ZeusAllocatedStructInfo stInfo;
	stInfo.strStructName = strStructName;
	stInfo.iElementByteSize = iElemSize;
	stInfo.iCount = iCount;
	stInfo.uTotalBytes = uTotal;
	m_mapAllocatedStructs[pBlock] = std::move(stInfo);

	return pBlock;
}

void* ZeusStructManager::CloneStructInstance(const void* pSource, const std::string& strStructName, int iCount)
{
	if (pSource == nullptr)
	{
		return nullptr;
	}

	void* pClone = this->CreateStructInstance(strStructName, iCount);
	if (pClone == nullptr)
	{
		return nullptr;
	}

	size_t uTotal = m_mapAllocatedStructs[pClone].uTotalBytes;
	std::memcpy(pClone, pSource, uTotal);
	return pClone;
}

void* ZeusStructManager::PackStructInstances(const std::vector<const void*>& vecSources, const std::string& strStructName)
{
	if (vecSources.empty() || vecSources.size() > 1048576u)
	{
		return nullptr;
	}

	std::string strResolvedName = strStructName;
	if (strResolvedName.empty())
	{
		for (const void* pSrc : vecSources)
		{
			if (pSrc == nullptr)
			{
				continue;
			}
			auto itAlloc = m_mapAllocatedStructs.find(const_cast<void*>(pSrc));
			if (itAlloc != m_mapAllocatedStructs.end() && !itAlloc->second.strStructName.empty())
			{
				strResolvedName = itAlloc->second.strStructName;
				break;
			}
		}
	}

	if (strResolvedName.empty())
	{
		return nullptr;
	}

	int iElemSize = this->GetStructSize(strResolvedName);
	if (iElemSize <= 0)
	{
		return nullptr;
	}

	uint8_t* pPacked = static_cast<uint8_t*>(this->CreateStructInstance(strResolvedName, static_cast<int>(vecSources.size())));
	if (pPacked == nullptr)
	{
		return nullptr;
	}

	for (size_t i = 0; i < vecSources.size(); i++)
	{
		if (vecSources[i] != nullptr)
		{
			std::memcpy(pPacked + i * static_cast<size_t>(iElemSize), vecSources[i], static_cast<size_t>(iElemSize));
		}
	}

	return pPacked;
}

bool ZeusStructManager::FreeStructInstance(void* pAddress)
{
	if (pAddress == nullptr)
	{
		return false;
	}

	auto it = m_mapAllocatedStructs.find(pAddress);
	if (it == m_mapAllocatedStructs.end())
	{
		return false;
	}

	delete[] static_cast<uint8_t*>(it->first);
	m_mapAllocatedStructs.erase(it);
	return true;
}

void ZeusStructManager::FreeAllAllocatedStructs()
{
	for (auto& pair : m_mapAllocatedStructs)
	{
		delete[] static_cast<uint8_t*>(pair.first);
	}
	m_mapAllocatedStructs.clear();
	m_setInternedCStrings.clear();
}

const char* ZeusStructManager::InternCString(const std::string& strVal)
{
	if (strVal.empty())
	{
		return "";
	}

	auto pair = m_setInternedCStrings.insert(strVal);
	return pair.first->c_str();
}