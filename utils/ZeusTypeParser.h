#ifndef ZEUS_TYPE_PARSER_H
#define ZEUS_TYPE_PARSER_H

#include <string>
#include <unordered_map>
#include <vector>
#include <cstddef>

class ZeusJson;

enum ZeusPassType
{
    Pass_Value,
    Pass_Pointer,
    Pass_Reference
};

// Dimension metadata parsed strictly from JSON "array_size" (e.g. 3 or [3, 4]).
struct ZeusArraySpec
{
    std::vector<int> vecDims;
    int iTotalElements;

    ZeusArraySpec() :
        iTotalElements(0)
    {}

    bool IsArray() const
    {
        return !vecDims.empty() && iTotalElements > 0;
    }

    bool IsMultiDim() const
    {
        return vecDims.size() >= 2 && iTotalElements > 0;
    }

    size_t DimCount() const
    {
        return vecDims.size();
    }

    void RecalculateTotal()
    {
        if (vecDims.empty())
        {
            iTotalElements = 0;
            return;
        }

        long long llProd = 1;
        for (int iDim : vecDims)
        {
            if (iDim <= 0)
            {
                vecDims.clear();
                iTotalElements = 0;
                return;
            }
            llProd *= static_cast<long long>(iDim);
            if (llProd > 16777216LL)
            {
                vecDims.clear();
                iTotalElements = 0;
                return;
            }
        }
        iTotalElements = static_cast<int>(llProd);
    }

    size_t ComputePawnCellCount(size_t uDepth = 0) const
    {
        if (uDepth >= vecDims.size())
        {
            return 0;
        }
        size_t uDim = static_cast<size_t>(vecDims[uDepth]);
        if (uDepth + 1 == vecDims.size())
        {
            return uDim;
        }
        return uDim + uDim * ComputePawnCellCount(uDepth + 1);
    }
};

struct ZeusTypeConfig
{
	std::string szBaseType;
	std::string szHandler;
	int iSize;
	int iElementByteSize;
	int iElementCount;
	int ePassMechanism;
	bool bIsComplexStruct;
	bool bIsDynamicArray;
	bool bIsBoolean; // Map this from "is_boolean" in JSON
	bool bIsUnsigned;

	ZeusTypeConfig() :
		iSize(4),
		iElementByteSize(4),
		iElementCount(1),
		ePassMechanism(Pass_Value),
		bIsComplexStruct(false),
		bIsDynamicArray(false),
		bIsBoolean(false),
		bIsUnsigned(false)
	{}
};

class ZeusTypeParser
{
public:
	// The King's null, restricted to this class for now
	static constexpr auto ZeusNullParser = nullptr;

	// Factory methods for management
	static ZeusTypeParser* Create();
	static void Remove(ZeusTypeParser*& pParser);

	ZeusTypeParser();
	~ZeusTypeParser();

	bool LoadTypes(const std::string& strFilePath);
	bool LoadLongTypes(const std::string& strDirectoryPath);
	ZeusTypeConfig* GetType(const std::string& strTypeName);

	static bool ParseArraySizeNode(const ZeusJson& jNode, ZeusArraySpec& stOut);
	static bool ParseArraySpecFromObject(const ZeusJson& jParent, ZeusArraySpec& stOut);

private:
	std::unordered_map<std::string, ZeusTypeConfig> m_mapRegisteredTypes;
	std::string Trim(const std::string& szInput);
};

#endif // ZEUS_TYPE_PARSER_H