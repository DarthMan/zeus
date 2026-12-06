#ifndef ZEUS_PEV_MANAGER_H
#define ZEUS_PEV_MANAGER_H

#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>
#include "ZeusTypeParser.h"
#include "../amxxsdk/amxxmodule.h"

enum struct ZeusStructType
{
	TYPE_UNKNOWN = 0,
	TYPE_STRING = 1,
	TYPE_VECTOR = 2,
	TYPE_FLOAT = 3,
	TYPE_INT = 4,
	TYPE_EDICT = 5,
	TYPE_ARRAY = 6,
	TYPE_CHAR_ARRAY = 7,
	TYPE_STRUCT_ARRAY = 8,
	TYPE_CSTRING = 9,
	TYPE_STRUCT = 10
};

struct ZeusStructMember
{
	int m_iOffset;
	int m_iByteSize;
	int m_iElementByteSize;
	int m_iElementCount;
	ZeusStructType m_eType;
	std::string m_strType;
	std::string m_strBaseStruct;
	ZeusArraySpec m_stArray;
	bool m_bIsPointer;

	ZeusStructMember() :
		m_iOffset(0),
		m_iByteSize(4),
		m_iElementByteSize(4),
		m_iElementCount(1),
		m_eType(ZeusStructType::TYPE_UNKNOWN),
		m_strType(""),
		m_strBaseStruct(""),
		m_bIsPointer(false)
	{}
};

struct ZeusStructData
{
	cell cValue;
	float fVector[3];
	std::string strValue;

	ZeusStructData() : cValue(0), fVector{ 0.0f, 0.0f, 0.0f }, strValue("") {}
};

struct ZeusAllocatedStructInfo
{
	std::string strStructName;
	int iElementByteSize;
	int iCount;
	size_t uTotalBytes;

	ZeusAllocatedStructInfo() :
		iElementByteSize(0),
		iCount(0),
		uTotalBytes(0)
	{}
};

class ZeusStructManager
{
public:
	ZeusStructManager() = default;
	~ZeusStructManager();

	static ZeusStructManager* Create();
	static void Destroy(ZeusStructManager*& pManager);

	bool LoadStructDefinitions(const std::string& strBaseDir);

	// Updated to require the target struct name (e.g., "entvars_t")
	ZeusStructMember* GetStructMember(const std::string& strStructName, const std::string& strMemberName);

	bool GetPevValue(int iEntityId, const std::string& strMember, ZeusStructData& outData);
	bool SetPevValue(int iEntityId, const std::string& strMember, const ZeusStructData& inData);
	bool GetGlobalValue(const std::string& strMember, ZeusStructData& outData);
	bool SetGlobalValue(const std::string& strMember, const ZeusStructData& inData);
	bool GetMemoryValue(void* pBaseAddress, const std::string& strStructName, const std::string& strMemberName, ZeusStructData& outData);
	bool SetMemoryValue(void* pBaseAddress, const std::string& strStructName, const std::string& strMemberName, const ZeusStructData& inData);
	bool ReadMemberFromAddress(void* pBaseAddress, const ZeusStructMember* pMember, ZeusStructData& outData);
	bool WriteMemberToAddress(void* pBaseAddress, const ZeusStructMember* pMember, const ZeusStructData& inData);

	// Returns true if the struct exists in the parsed JSON definitions
	bool HasStruct(const std::string& strStructName) const
	{
		return m_mapStructs.find(strStructName) != m_mapStructs.end();
	}

	// Returns a pointer to the member map for a specific struct
	const std::unordered_map<std::string, ZeusStructMember>* GetStruct(const std::string& strStructName) const
	{
		auto it = m_mapStructs.find(strStructName);
		if (it != m_mapStructs.end())
		{
			return &it->second;
		}
		return nullptr;
	}

	int GetStructSize(const std::string& strStructName) const
	{
		auto it = m_mapStructSizes.find(strStructName);
		return (it != m_mapStructSizes.end() && it->second > 0) ? it->second : 0;
	}

	void* CreateStructInstance(const std::string& strStructName, int iCount = 1);
	void* CloneStructInstance(const void* pSource, const std::string& strStructName, int iCount = 1);
	void* PackStructInstances(const std::vector<const void*>& vecSources, const std::string& strStructName = "");
	bool FreeStructInstance(void* pAddress);
	void FreeAllAllocatedStructs();
	const char* InternCString(const std::string& strVal);

private:
	// Maps Struct Name -> (Maps Member Name -> Member Data)
	std::unordered_map<std::string, std::unordered_map<std::string, ZeusStructMember>> m_mapStructs;

	// Tracks the total size and natural alignment of each struct independently
	std::unordered_map<std::string, int> m_mapStructSizes;
	std::unordered_map<std::string, int> m_mapStructAlignments;

	// Map-scoped managed struct allocations and interned C-strings
	std::unordered_map<void*, ZeusAllocatedStructInfo> m_mapAllocatedStructs;
	std::unordered_set<std::string> m_setInternedCStrings;
};

extern ZeusStructManager* g_pStructManager;

#endif // ZEUS_PEV_MANAGER_H