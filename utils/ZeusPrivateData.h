#ifndef ZEUS_PDATA_H
#define ZEUS_PDATA_H

#include <string>
#include <unordered_map>
#include "../amxxsdk/amxxmodule.h"
#include "ZeusTypeParser.h"
#include "ZeusStructManager.h" // Required for struct interception

class ZeusFunctionManager;

struct ZeusOffsetData
{
    std::string strType;
    ZeusArraySpec stArray;
    int iWindows;
    int iLinux;
    int iSize;

    ZeusOffsetData() :
        iWindows(-1),
        iLinux(-1),
        iSize(1)
    {}
};

typedef std::unordered_map<std::string, ZeusOffsetData> ZeusClassOffsetsMap;

class ZeusPrivateData
{
public:
    static ZeusPrivateData* Create(ZeusTypeParser* pTypeParser, ZeusFunctionManager* pFuncManager);
    ~ZeusPrivateData() = default;

    void LoadPrivateDataOffsets(const std::string& strModName);

    // Resolves the byte offset for a registered pdata member on the current OS, or -1 if absent.
    int ResolvePlatformOffset(const std::string& strClassName, const std::string& strMemberName);

    cell Get(AMX* pAmx, cell* pParams);
    cell Set(AMX* pAmx, cell* pParams);

    static void Delete(ZeusPrivateData*& pThis);

private:
    ZeusPrivateData(ZeusTypeParser* pTypeParser, ZeusFunctionManager* pFuncManager);

    ZeusTypeParser* m_pTypeParser;
    ZeusFunctionManager* m_pFuncManager;

    std::unordered_map<std::string, ZeusClassOffsetsMap> m_mapEntityOffsets;

    ZeusOffsetData* GetOffsetConfig(const std::string& strClassName, const std::string& strMemberName);

    // The Interceptor Helper
    bool ResolveStructIntercept(ZeusOffsetData* pBaseOffsetData, int& iPawnElement, int& iOutOffset, ZeusTypeConfig*& pOutTypeCfg);
};

#endif // ZEUS_PDATA_H