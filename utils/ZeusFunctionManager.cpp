#include "../amxxsdk/amxxmodule.h"
#undef close
#undef read
#undef eof
#include "ZeusFunctionManager.h"
#include "ZeusStructManager.h"
#include "ZeusPrivateData.h"
#include "ZeusVectorHandler.h"
#include "ZeusPath.h"
#include "ZeusLogger.h"
#include "ZeusJit.h"
#include "ZeusUtils.h"

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#undef min
#undef max
#else
#include <sys/mman.h>
#include <unistd.h>
#include <cstring>
#include <link.h>
#include <dlfcn.h>
#include <stdio.h>
#include <elf.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <deque>
#include <queue>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <cctype>
#include <algorithm>
#include "ZeusJson.h"
#include "asm/asm.h"

#ifndef ZEUS_IS_WINDOWS
// Teach GCC how to handle MSVC's __cdecl keyword
#define __cdecl __attribute__((cdecl))
#endif

// A simple target function guaranteed to exist in memory without breaking -fPIC
#ifdef ZEUS_IS_WINDOWS
__declspec(noinline) cell __cdecl ZeusDummyTarget(cell iValue)
#else
__attribute__((noinline, used)) cell __cdecl ZeusDummyTarget(cell iValue)
#endif
{
    Zeus::ConsoleLog("[ZEUS TEST] 6. The original target was executed natively. Value: {}", iValue);
    return iValue * 2;
}

extern std::string g_strEngineName;
extern ZeusFunctionManager* g_pFunctionManager;
extern ZeusPrivateData* g_pPrivateData;
namespace fs = std::filesystem;

extern std::string g_strZeusModName;
int g_iPevOffset = 4;

// Global flag to enable/disable Zeus Entity Natives dynamically based on JSON presence
bool g_bCanUseEntityHooks = false;

namespace ZeusMemory
{
    static std::string TrimPatternWhitespace(const std::string& strInput)
    {
        size_t uFirst = strInput.find_first_not_of(" \t\r\n");
        if (uFirst == std::string::npos)
        {
            return "";
        }
        size_t uLast = strInput.find_last_not_of(" \t\r\n");
        return strInput.substr(uFirst, (uLast - uFirst) + 1);
    }

    static std::string StripSurroundingQuotes(const std::string& strInput)
    {
        std::string strClean = TrimPatternWhitespace(strInput);
        if (strClean.size() >= 2)
        {
            char cFirst = strClean.front();
            char cLast = strClean.back();
            if ((cFirst == '"' && cLast == '"') || (cFirst == '\'' && cLast == '\''))
            {
                strClean = TrimPatternWhitespace(strClean.substr(1, strClean.size() - 2));
            }
        }
        return strClean;
    }

    static bool ParseSignedOffsetString(const std::string& strText, intptr_t& iOutOffset)
    {
        std::string strTrimmed = TrimPatternWhitespace(strText);
        if (strTrimmed.empty())
        {
            return false;
        }

        bool bNegative = false;
        size_t uPos = 0;
        if (strTrimmed[uPos] == '+' || strTrimmed[uPos] == '-')
        {
            bNegative = (strTrimmed[uPos] == '-');
            uPos++;
        }

        if (uPos >= strTrimmed.size())
        {
            return false;
        }

        int iBase = 10;
        if (uPos + 2 <= strTrimmed.size() &&
            strTrimmed[uPos] == '0' &&
            (strTrimmed[uPos + 1] == 'x' || strTrimmed[uPos + 1] == 'X'))
        {
            iBase = 16;
            uPos += 2;
        }

        if (uPos >= strTrimmed.size())
        {
            return false;
        }

        const char* pszStart = strTrimmed.c_str() + uPos;
        char* pEnd = nullptr;
        errno = 0;
        unsigned long long ullVal = std::strtoull(pszStart, &pEnd, iBase);

        if (errno == ERANGE || pEnd == pszStart || (pEnd != nullptr && *pEnd != '\0'))
        {
            return false;
        }

        intptr_t iSigned = static_cast<intptr_t>(ullVal);
        iOutOffset = bNegative ? -iSigned : iSigned;
        return true;
    }

    static void SplitInlineSigilOffset(
        const std::string& strRaw,
        std::string& strOutClean,
        intptr_t& iOutOffset,
        bool& bOutHasOffset)
    {
        strOutClean = StripSurroundingQuotes(strRaw);
        iOutOffset = 0;
        bOutHasOffset = false;

        if (strOutClean.empty())
        {
            return;
        }

        // '/' is excluded from g_szSigilAlphabet and byte signatures, making "<sigil>/+0x10" or "<sigil>/-0x24" unambiguous
        size_t uSlashPos = strOutClean.rfind('/');
        if (uSlashPos != std::string::npos && uSlashPos > 0)
        {
            intptr_t iParsed = 0;
            if (ParseSignedOffsetString(strOutClean.substr(uSlashPos + 1), iParsed))
            {
                strOutClean = TrimPatternWhitespace(strOutClean.substr(0, uSlashPos));
                iOutOffset = iParsed;
                bOutHasOffset = true;
                return;
            }
        }

        // For \x byte signatures, also accept "@+0x..." / "@-0x..." or "|+0x..." / "|-0x..."
        if (strOutClean.find("\\x") != std::string::npos || strOutClean.find("\\X") != std::string::npos)
        {
            size_t uSepPos = strOutClean.find_last_of("@|");
            if (uSepPos != std::string::npos && uSepPos > 0)
            {
                intptr_t iParsed = 0;
                if (ParseSignedOffsetString(strOutClean.substr(uSepPos + 1), iParsed))
                {
                    strOutClean = TrimPatternWhitespace(strOutClean.substr(0, uSepPos));
                    iOutOffset = iParsed;
                    bOutHasOffset = true;
                }
            }
        }
    }

    static bool IsIdaHexSignature(const std::string& strClean)
    {
        if (strClean.empty() || strClean[0] == '@')
        {
            return false;
        }

        if (strClean.find_first_of(" \t?") == std::string::npos)
        {
            return false;
        }

        size_t uTokenCount = 0;
        size_t i = 0;
        while (i < strClean.size())
        {
            while (i < strClean.size() && (strClean[i] == ' ' || strClean[i] == '\t'))
            {
                i++;
            }
            if (i >= strClean.size())
            {
                break;
            }

            size_t uStart = i;
            while (i < strClean.size() && strClean[i] != ' ' && strClean[i] != '\t')
            {
                i++;
            }

            size_t uLen = i - uStart;
            if ((uLen == 1 && strClean[uStart] == '?') ||
                (uLen == 2 && strClean[uStart] == '?' && strClean[uStart + 1] == '?'))
            {
                uTokenCount++;
            }
            else if (uLen == 2 &&
                std::isxdigit(static_cast<unsigned char>(strClean[uStart])) &&
                std::isxdigit(static_cast<unsigned char>(strClean[uStart + 1])))
            {
                uTokenCount++;
            }
            else
            {
                return false;
            }
        }

        return (uTokenCount >= 2);
    }

    static bool IsByteSignatureString(const std::string& strPattern)
    {
        std::string strClean;
        intptr_t iDummyOff = 0;
        bool bDummyHas = false;
        SplitInlineSigilOffset(strPattern, strClean, iDummyOff, bDummyHas);

        if (strClean.empty() || strClean[0] == '@')
        {
            return false;
        }

        if (strClean.find("\\x") != std::string::npos || strClean.find("\\X") != std::string::npos)
        {
            return true;
        }

        return IsIdaHexSignature(strClean);
    }

    static void ParseByteSignaturePattern(
        const std::string& strPattern,
        std::vector<unsigned char>& vecPattern,
        std::vector<bool>& vecWildcards)
    {
        vecPattern.clear();
        vecWildcards.clear();

        std::string strClean;
        intptr_t iDummyOff = 0;
        bool bDummyHas = false;
        SplitInlineSigilOffset(strPattern, strClean, iDummyOff, bDummyHas);

        if (strClean.empty())
        {
            return;
        }

        if (strClean.find("\\x") == std::string::npos &&
            strClean.find("\\X") == std::string::npos &&
            IsIdaHexSignature(strClean))
        {
            size_t i = 0;
            while (i < strClean.size())
            {
                while (i < strClean.size() && (strClean[i] == ' ' || strClean[i] == '\t'))
                {
                    i++;
                }
                if (i >= strClean.size())
                {
                    break;
                }

                size_t uStart = i;
                while (i < strClean.size() && strClean[i] != ' ' && strClean[i] != '\t')
                {
                    i++;
                }

                size_t uLen = i - uStart;
                if (strClean[uStart] == '?')
                {
                    vecPattern.push_back(0x2A);
                    vecWildcards.push_back(true);
                }
                else if (uLen == 2)
                {
                    char szByte[3] = { strClean[uStart], strClean[uStart + 1], '\0' };
                    unsigned char uByte = static_cast<unsigned char>(std::strtoul(szByte, nullptr, 16));
                    vecPattern.push_back(uByte);
                    vecWildcards.push_back(false);
                }
            }
            return;
        }

        for (size_t i = 0; i < strClean.length(); i++)
        {
            unsigned char uByte = 0;
            bool bWildcard = false;

            if (strClean[i] == '\\' && (i + 1) < strClean.length() &&
                (strClean[i + 1] == 'x' || strClean[i + 1] == 'X'))
            {
                if (i + 3 < strClean.length() &&
                    std::isxdigit(static_cast<unsigned char>(strClean[i + 2])) &&
                    std::isxdigit(static_cast<unsigned char>(strClean[i + 3])))
                {
                    char szByte[3] = { strClean[i + 2], strClean[i + 3], '\0' };
                    uByte = static_cast<unsigned char>(std::strtoul(szByte, nullptr, 16));
                    bWildcard = (uByte == 0x2A);
                    i += 3;
                }
                else
                {
                    continue;
                }
            }
            else if (strClean[i] == '?')
            {
                if ((i + 1) < strClean.length() && strClean[i + 1] == '?')
                {
                    i++;
                }
                uByte = 0x2A;
                bWildcard = true;
            }
            else if (strClean[i] == ' ' || strClean[i] == '\t')
            {
                continue;
            }
            else
            {
                uByte = static_cast<unsigned char>(strClean[i]);
                bWildcard = (uByte == 0x2A);
            }

            vecPattern.push_back(uByte);
            vecWildcards.push_back(bWildcard);
        }
    }

    void* ScanPattern(unsigned char* pBase, size_t uSize, const std::string& strPattern)
    {
        std::vector<unsigned char> vecPattern;
        std::vector<bool> vecWildcards;
        ParseByteSignaturePattern(strPattern, vecPattern, vecWildcards);

        if (vecPattern.empty() || uSize < vecPattern.size())
        {
            return nullptr;
        }

        for (size_t i = 0; i <= uSize - vecPattern.size(); i++)
        {
            bool bFound = true;
            for (size_t j = 0; j < vecPattern.size(); j++)
            {
                if (!vecWildcards[j] && pBase[i + j] != vecPattern[j])
                {
                    bFound = false;
                    break;
                }
            }

            if (bFound)
            {
                return &pBase[i];
            }
        }

        return nullptr;
    }

    std::vector<void*> FindAllPatternMatches(unsigned char* pBase, size_t uSize, const std::string& strPattern)
    {
        std::vector<void*> vecResults;
        std::vector<unsigned char> vecPattern;
        std::vector<bool> vecWildcards;
        ParseByteSignaturePattern(strPattern, vecPattern, vecWildcards);

        if (vecPattern.empty() || uSize < vecPattern.size())
        {
            return vecResults;
        }

        for (size_t i = 0; i <= uSize - vecPattern.size(); i++)
        {
            bool bFound = true;
            for (size_t j = 0; j < vecPattern.size(); j++)
            {
                if (!vecWildcards[j] && pBase[i + j] != vecPattern[j])
                {
                    bFound = false;
                    break;
                }
            }

            if (bFound)
            {
                vecResults.push_back(&pBase[i]);
            }
        }

        return vecResults;
    }
}

#ifndef ZEUS_IS_WINDOWS
struct ZeusLinuxSearch
{
    uintptr_t uAnchor;
    std::string strTargetName;
    bool bIsAmxxModule;
    bool bIsMetamodPlugin;
    bool bCopySegments;
    void* pBase;
    size_t iSize;
    uintptr_t uLoadBias;
    std::string strFilePath;
    uint8_t* pOutBuffer;
    std::vector<ZeusExecRange> vecExecRanges;
    std::vector<ZeusExecRange> vecDataRanges;
    bool bHasDynamic;
    uintptr_t uDynamicVaddr;
    size_t uDynamicSize;
    bool bHasEhFrameHdr;
    uintptr_t uEhFrameHdrVaddr;
    size_t uEhFrameHdrSize;

    ZeusLinuxSearch() :
        uAnchor(0),
        bIsAmxxModule(false),
        bIsMetamodPlugin(false),
        bCopySegments(false),
        pBase(nullptr),
        iSize(0),
        uLoadBias(0),
        pOutBuffer(nullptr),
        bHasDynamic(false),
        uDynamicVaddr(0),
        uDynamicSize(0),
        bHasEhFrameHdr(false),
        uEhFrameHdrVaddr(0),
        uEhFrameHdrSize(0)
    {}
};

static std::string ZeusNormalizeLinuxLibName(const char* pszPath, bool bIsAmxxModule, bool bIsMetamodPlugin)
{
    if (pszPath == nullptr || pszPath[0] == '\0')
    {
        return "";
    }

    const char* pszSlash = strrchr(pszPath, '/');
    std::string strFile = (pszSlash != nullptr) ? (pszSlash + 1) : pszPath;

    for (size_t i = 0; i < strFile.size(); i++)
    {
        if (strFile[i] >= 'A' && strFile[i] <= 'Z')
        {
            strFile[i] = static_cast<char>(strFile[i] + ('a' - 'A'));
        }
    }

    if (bIsAmxxModule)
    {
        size_t uTagPos = strFile.find("_amxx");
        if (uTagPos == std::string::npos)
        {
            return "";
        }

        std::string strTail = strFile.substr(uTagPos + 5);
        if (strTail != ".so" && strTail != "_i386.so" && strTail != "_i486.so" && strTail != "_i686.so")
        {
            return "";
        }

        return strFile.substr(0, uTagPos);
    }

    if (bIsMetamodPlugin)
    {
        if (strFile.find("_amxx") != std::string::npos)
        {
            return "";
        }

        if (strFile.size() > 3 && strFile.compare(strFile.size() - 3, 3, ".so") == 0)
        {
            strFile.erase(strFile.size() - 3);
        }

        const char* rgSzArchTags[] = { "_i386", "_i486", "_i686" };
        for (const char* szTag : rgSzArchTags)
        {
            size_t uTagLen = strlen(szTag);
            if (strFile.size() > uTagLen && strFile.compare(strFile.size() - uTagLen, uTagLen, szTag) == 0)
            {
                strFile.erase(strFile.size() - uTagLen);
                break;
            }
        }

        if (strFile.size() > 3 && strFile.compare(strFile.size() - 3, 3, "_mm") == 0)
        {
            strFile.erase(strFile.size() - 3);
        }

        if (strFile == "metamod" || strFile == "metamod-p" || strFile == "amxmodx" || strFile == "zeus")
        {
            return "";
        }

        return strFile;
    }

    return "";
}

int ZeusPhdrCallback(struct dl_phdr_info* pInfo, size_t iSize, void* pData)
{
    ZeusLinuxSearch* pSearch = static_cast<ZeusLinuxSearch*>(pData);
    uintptr_t uLibBase = pInfo->dlpi_addr;
    bool bMatched = false;

    if (pSearch->uAnchor != 0)
    {
        for (int i = 0; i < pInfo->dlpi_phnum; i++)
        {
            if (pInfo->dlpi_phdr[i].p_type == PT_LOAD)
            {
                uintptr_t uSegStart = uLibBase + pInfo->dlpi_phdr[i].p_vaddr;
                uintptr_t uSegEnd = uSegStart + pInfo->dlpi_phdr[i].p_memsz;

                if (pSearch->uAnchor >= uSegStart && pSearch->uAnchor < uSegEnd)
                {
                    bMatched = true;
                    break;
                }
            }
        }
    }
    else if (!pSearch->strTargetName.empty())
    {
        std::string strNormalized = ZeusNormalizeLinuxLibName(
            pInfo->dlpi_name,
            pSearch->bIsAmxxModule,
            pSearch->bIsMetamodPlugin);

        if (!strNormalized.empty() && strNormalized == pSearch->strTargetName)
        {
            bMatched = true;
        }
    }

    if (!bMatched)
    {
        return 0;
    }

    uintptr_t uMinAddr = static_cast<uintptr_t>(-1);
    uintptr_t uMaxAddr = 0;

    for (int i = 0; i < pInfo->dlpi_phnum; i++)
    {
        if (pInfo->dlpi_phdr[i].p_type == PT_LOAD && pInfo->dlpi_phdr[i].p_memsz > 0)
        {
            uintptr_t uSegStart = uLibBase + pInfo->dlpi_phdr[i].p_vaddr;
            uintptr_t uSegEnd = uSegStart + pInfo->dlpi_phdr[i].p_memsz;

            if (uSegStart < uMinAddr)
            {
                uMinAddr = uSegStart;
            }
            if (uSegEnd > uMaxAddr)
            {
                uMaxAddr = uSegEnd;
            }
        }
    }

    if (uMinAddr >= uMaxAddr)
    {
        return 0;
    }

    pSearch->pBase = reinterpret_cast<void*>(uMinAddr);
    pSearch->iSize = uMaxAddr - uMinAddr;
    pSearch->uLoadBias = uLibBase;
    pSearch->strFilePath = (pInfo->dlpi_name != nullptr) ? pInfo->dlpi_name : "";
    pSearch->vecExecRanges.clear();
    pSearch->vecDataRanges.clear();
    pSearch->bHasDynamic = false;
    pSearch->bHasEhFrameHdr = false;

    for (int i = 0; i < pInfo->dlpi_phnum; i++)
    {
        if (pInfo->dlpi_phdr[i].p_type == PT_LOAD && pInfo->dlpi_phdr[i].p_memsz > 0)
        {
            uintptr_t uSegStart = uLibBase + pInfo->dlpi_phdr[i].p_vaddr;
            uintptr_t uSegEnd = uSegStart + pInfo->dlpi_phdr[i].p_memsz;
            size_t uRelStart = uSegStart - uMinAddr;
            size_t uRelEnd = uSegEnd - uMinAddr;

            if ((pInfo->dlpi_phdr[i].p_flags & PF_X) != 0)
            {
                pSearch->vecExecRanges.push_back({ uRelStart, uRelEnd });
            }
            else if ((pInfo->dlpi_phdr[i].p_flags & PF_W) != 0)
            {
                pSearch->vecDataRanges.push_back({ uRelStart, uRelEnd });
            }

            if (pSearch->bCopySegments && pSearch->pOutBuffer != nullptr)
            {
                memcpy(pSearch->pOutBuffer + uRelStart, reinterpret_cast<const void*>(uSegStart), pInfo->dlpi_phdr[i].p_memsz);
            }
        }
        else if (pInfo->dlpi_phdr[i].p_type == PT_DYNAMIC && pInfo->dlpi_phdr[i].p_memsz > 0)
        {
            pSearch->bHasDynamic = true;
            pSearch->uDynamicVaddr = pInfo->dlpi_phdr[i].p_vaddr;
            pSearch->uDynamicSize = pInfo->dlpi_phdr[i].p_memsz;
        }
        else if (pInfo->dlpi_phdr[i].p_type == 0x6474e550u && pInfo->dlpi_phdr[i].p_filesz >= 12)
        {
            pSearch->bHasEhFrameHdr = true;
            pSearch->uEhFrameHdrVaddr = pInfo->dlpi_phdr[i].p_vaddr;
            pSearch->uEhFrameHdrSize = pInfo->dlpi_phdr[i].p_filesz;
        }
    }

    return 1;
}
#endif

ZeusFunctionManager* ZeusFunctionManager::Create(ZeusTypeParser* pTypeParser)
{
    return new ZeusFunctionManager(pTypeParser);
}

void ZeusFunctionManager::Remove(ZeusFunctionManager*& pManager)
{
    if (pManager)
    {
        delete pManager;
        pManager = ZeusNullFunction;
    }
}

void ZeusFunctionManager::ClearMapCaches()
{
    m_mapVTableCache.clear();
}

ZeusFunctionManager::ZeusFunctionManager(ZeusTypeParser* pTypeParser)
    : m_pTypeParser(pTypeParser), m_pLatestPointer(nullptr)
{}

ZeusFunctionManager::~ZeusFunctionManager()
{
    m_iEntityCleanupHookId = 0;
    m_bEntityCleanupReady = false;
    this->ClearAllEntityCallbacks(false);

    while (!this->m_mapHooks.empty())
    {
        this->RemoveHook(this->m_mapHooks.begin()->first);
    }
    m_mapHooks.clear();
    this->FlushRetiredGateways();

    for (auto& stPair : this->m_mapFunctions)
    {
        delete stPair.second;
    }
    m_mapFunctions.clear();

    for (auto& stPair : this->m_mapStructFunctions)
    {
        delete stPair.second;
    }
    m_mapStructFunctions.clear();

    for (auto& stPair : this->m_mapVariables)
    {
        delete stPair.second;
    }
    m_mapVariables.clear();

    m_mapVTableCache.clear();
}

// --- Sigil Logic ---

static inline uint16_t ZeusReadU16LE(const uint8_t* pPtr) noexcept
{
    uint16_t uVal = 0;
    std::memcpy(&uVal, pPtr, sizeof(uint16_t));
    return uVal;
}

static inline uint32_t ZeusReadU32LE(const uint8_t* pPtr) noexcept
{
    uint32_t uVal = 0;
    std::memcpy(&uVal, pPtr, sizeof(uint32_t));
    return uVal;
}

static inline int32_t ZeusReadI32LE(const uint8_t* pPtr) noexcept
{
    int32_t iVal = 0;
    std::memcpy(&iVal, pPtr, sizeof(int32_t));
    return iVal;
}

static inline void ZeusWriteU32LE(uint8_t* pPtr, uint32_t uVal) noexcept
{
    std::memcpy(pPtr, &uVal, sizeof(uint32_t));
}

// Safe 86-char alphabet: excludes space, ", ', `, ., /, ;, ?, and backslash
static const char g_szSigilAlphabet[] =
"!#$%&()*+,-0123456789:<=>@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{|}~";

static bool DecodeSigilNibbles(const std::string& strSigil, std::vector<int>& vecOutNibbles)
{
    vecOutNibbles.clear();
    if (strSigil.empty() || strSigil.back() < '1' || strSigil.back() > '6')
    {
        return false;
    }

    size_t uPos = 0;
    while (uPos < strSigil.length())
    {
        unsigned int uSum = 0;
        unsigned int uMult = 1;
        int iCount = 6;

        while (uPos < strSigil.length())
        {
            char c = strSigil[uPos++];
            if (c == '.')
            {
                break;
            }

            if (uPos == strSigil.length() && c >= '1' && c <= '6')
            {
                iCount = 6 - (c - '1');
                break;
            }

            int iDigit = -1;
            for (int d = 0; d < 86; d++)
            {
                if (g_szSigilAlphabet[d] == c)
                {
                    iDigit = d;
                    break;
                }
            }

            if (iDigit < 0)
            {
                vecOutNibbles.clear();
                return false;
            }

            uSum += static_cast<unsigned int>(iDigit) * uMult;
            uMult *= 86;
        }

        for (int n = 0; n < iCount; n++)
        {
            vecOutNibbles.push_back(static_cast<int>(uSum & 0x0Fu));
            uSum >>= 4;
        }
    }

    return !vecOutNibbles.empty();
}

enum ZeusGlobalAccessKind
{
    GlobalAccess_None = 0,
    GlobalAccess_WriteCallRet = 1,
    GlobalAccess_WriteImm = 2,
    GlobalAccess_Write = 3,
    GlobalAccess_Read = 4,
    GlobalAccess_Address = 5
};

struct ZeusDecodedSigil
{
    bool bValid;
    bool bExtractsGlobal;
    bool bIsExtendedMarker;
    size_t uMarkerTokenIdx;
    int iTargetAccessKind;
    int iTargetSlotOrdinal;
    int iRetSlots;
    std::vector<int> vecTokens;
    std::vector<int> vecPureFuncNibbles;

    ZeusDecodedSigil() :
        bValid(false),
        bExtractsGlobal(false),
        bIsExtendedMarker(false),
        uMarkerTokenIdx(0),
        iTargetAccessKind(0),
        iTargetSlotOrdinal(0),
        iRetSlots(-1)
    {}
};

static void PackSigilTokensToNibbles(
    const std::vector<int>& vecTokens,
    size_t uStartIdx,
    size_t uEndIdx,
    std::vector<int>& vecOutNibbles)
{
    if (uEndIdx > vecTokens.size())
    {
        uEndIdx = vecTokens.size();
    }

    for (size_t i = uStartIdx; i < uEndIdx; i++)
    {
        int iTok = vecTokens[i];
        int iTag = (iTok >> 8) & 0x0F;
        int iVal = iTok & 0xFF;

        if (iTag == 2 || iTag == 3 || iTag == 7 || iTag == 8 || iTag == 12 || iTag == 13)
        {
            vecOutNibbles.push_back(iTag);
            vecOutNibbles.push_back(iVal & 0x0F);
            vecOutNibbles.push_back((iVal >> 4) & 0x0F);
        }
        else if (iTag == 9 || iTag == 14 || iTag == 15)
        {
            vecOutNibbles.push_back(iTag);
            vecOutNibbles.push_back(iVal & 0x0F);
        }
        else if (iTag >= 1 && iTag <= 6)
        {
            vecOutNibbles.push_back(iTag);
        }
    }
}

static bool DecodeSigilDescriptor(const std::string& strSigil, ZeusDecodedSigil& stOut)
{
    stOut = ZeusDecodedSigil();

    std::vector<int> vecNibbles;
    if (!DecodeSigilNibbles(strSigil, vecNibbles) || vecNibbles.empty() || vecNibbles[0] == 0)
    {
        return false;
    }

    for (size_t i = 0; i < vecNibbles.size(); )
    {
        int iTag = vecNibbles[i++];
        if (iTag == 2 || iTag == 3 || iTag == 7 || iTag == 8 || iTag == 12 || iTag == 13)
        {
            if (i + 1 >= vecNibbles.size())
            {
                break;
            }
            int iLo = vecNibbles[i];
            int iHi = vecNibbles[i + 1];
            i += 2;

            stOut.vecPureFuncNibbles.push_back(iTag);
            stOut.vecPureFuncNibbles.push_back(iLo);
            stOut.vecPureFuncNibbles.push_back(iHi);
            stOut.vecTokens.push_back((iTag << 8) | (iLo | (iHi << 4)));
        }
        else if (iTag == 9)
        {
            if (i >= vecNibbles.size())
            {
                break;
            }
            stOut.iRetSlots = vecNibbles[i++];
            stOut.vecPureFuncNibbles.push_back(9);
            stOut.vecPureFuncNibbles.push_back(stOut.iRetSlots);
            stOut.vecTokens.push_back((9 << 8) | stOut.iRetSlots);
        }
        else if (iTag == 14 || iTag == 15)
        {
            if (i >= vecNibbles.size())
            {
                break;
            }
            int iSub = vecNibbles[i++];
            stOut.vecPureFuncNibbles.push_back(iTag);
            stOut.vecPureFuncNibbles.push_back(iSub);
            stOut.vecTokens.push_back((iTag << 8) | iSub);
        }
        else if (iTag >= 1 && iTag <= 6)
        {
            stOut.vecPureFuncNibbles.push_back(iTag);
            stOut.vecTokens.push_back(iTag << 8);
        }
        else if (iTag == 10)
        {
            // Embedded Global Variable Extraction Marker: [10, kind, slotOrdinal]
            if (i + 1 >= vecNibbles.size())
            {
                break;
            }
            stOut.bExtractsGlobal = true;
            stOut.bIsExtendedMarker = false;
            stOut.uMarkerTokenIdx = stOut.vecTokens.size();
            stOut.iTargetAccessKind = vecNibbles[i];
            stOut.iTargetSlotOrdinal = vecNibbles[i + 1];
            i += 2;
        }
        else if (iTag == 11)
        {
            // Extended Global Variable Marker (for globals past the function prefix):
            // [11, kind, extraTokensLo, extraTokensHi, slotOrdinal]
            if (i + 3 >= vecNibbles.size())
            {
                break;
            }
            int iExtraTokens = vecNibbles[i + 1] | (vecNibbles[i + 2] << 4);
            stOut.bExtractsGlobal = true;
            stOut.bIsExtendedMarker = true;
            stOut.uMarkerTokenIdx = stOut.vecTokens.size() + static_cast<size_t>(iExtraTokens);
            stOut.iTargetAccessKind = vecNibbles[i];
            stOut.iTargetSlotOrdinal = vecNibbles[i + 3];
            i += 4;
        }
    }

    stOut.bValid = (!stOut.vecTokens.empty() || stOut.bExtractsGlobal);
    return stOut.bValid;
}

static void UnpackSigilTokens(const std::vector<int>& vecNibbles, std::vector<int>& vecOutTokens, int& iOutRetSlots)
{
    vecOutTokens.clear();
    iOutRetSlots = -1;

    for (size_t i = 0; i < vecNibbles.size(); )
    {
        int iTag = vecNibbles[i++];
        if (iTag == 2 || iTag == 3 || iTag == 7 || iTag == 8 || iTag == 12 || iTag == 13)
        {
            if (i + 1 >= vecNibbles.size())
            {
                break;
            }
            int iVal = vecNibbles[i] | (vecNibbles[i + 1] << 4);
            i += 2;
            vecOutTokens.push_back((iTag << 8) | iVal);
        }
        else if (iTag == 9)
        {
            if (i >= vecNibbles.size())
            {
                break;
            }
            iOutRetSlots = vecNibbles[i++];
            vecOutTokens.push_back((9 << 8) | iOutRetSlots);
        }
        else if (iTag == 14 || iTag == 15)
        {
            if (i >= vecNibbles.size())
            {
                break;
            }
            int iSub = vecNibbles[i++];
            vecOutTokens.push_back((iTag << 8) | iSub);
        }
        else if (iTag >= 1 && iTag <= 6)
        {
            vecOutTokens.push_back(iTag << 8);
        }
        else if (iTag == 10)
        {
            i += 2;
        }
        else if (iTag == 11)
        {
            i += 4;
        }
    }
}

static int GetSigilTokenWeight(int iToken)
{
    int iTag = iToken >> 8;
    if (iTag == 2 || iTag == 7)
    {
        return 4; // Engine API slot or string literal hash
    }
    if (iTag == 3 || iTag == 8 || iTag == 9 || iTag == 12 || iTag == 13)
    {
        return 2; // Vtable slot, constant, RETN cleanup, callee fingerprint, or struct offset
    }
    return 1; // Generic call, branch, loop, float block, ALU op class, or condition code
}

static int GetSigilAnchorWeight(const std::vector<int>& vecTokens)
{
    int iAnchorWeight = 0;
    for (int iTok : vecTokens)
    {
        int iTag = iTok >> 8;
        if (iTag == 2 || iTag == 7)
        {
            iAnchorWeight += 4;
        }
        else if (iTag == 3 || iTag == 8 || iTag == 12 || iTag == 13)
        {
            iAnchorWeight += 2;
        }
    }
    return iAnchorWeight;
}

static int GetCompatibleSigilMatchWeight(int iTokenA, int iTokenB, int& iOutAnchorWeight)
{
    iOutAnchorWeight = 0;
    int iTagA = iTokenA >> 8;

    if (iTokenA == iTokenB)
    {
        int iW = GetSigilTokenWeight(iTokenA);
        if (iTagA == 2 || iTagA == 3 || iTagA == 7 || iTagA == 8 || iTagA == 12 || iTagA == 13)
        {
            iOutAnchorWeight = iW;
        }
        return iW;
    }

    int iTagB = iTokenB >> 8;
    if (iTagA != iTagB)
    {
        if ((iTagA == 4 && iTagB == 15) || (iTagA == 15 && iTagB == 4))
        {
            return 1;
        }
        // Structural call compatibility when an internal E8 call compiles via thunk/PLT/indirect call
        if ((iTagA == 1 && iTagB == 12) || (iTagA == 12 && iTagB == 1))
        {
            return 1;
        }
        return 0;
    }

    int iValA = iTokenA & 0xFF;
    int iValB = iTokenB & 0xFF;

    // Allow +/- 2 full-weight and +/- 4 partial-weight slot tolerance when C++ vtables grow across major updates
    if (iTagA == 3)
    {
        int iDiff = (iValA >= iValB) ? (iValA - iValB) : (iValB - iValA);
        if (iDiff <= 2)
        {
            iOutAnchorWeight = 2;
            return 2;
        }
        if (iDiff <= 4)
        {
            iOutAnchorWeight = 1;
            return 1;
        }
        return 0;
    }

    // Internal direct E8 call where the callee body changed across recompiles
    if (iTagA == 12)
    {
        return 1;
    }

    // Allow +/- 1 full-weight and +/- 2 partial-weight dword struct field drift with matching read/write mode
    if (iTagA == 13 && (iValA & 0x80) == (iValB & 0x80))
    {
        int iSlotA = iValA & 0x7F;
        int iSlotB = iValB & 0x7F;
        int iDiff = (iSlotA >= iSlotB) ? (iSlotA - iSlotB) : (iSlotB - iSlotA);
        if (iDiff <= 1)
        {
            iOutAnchorWeight = 2;
            return 2;
        }
        if (iDiff == 2)
        {
            iOutAnchorWeight = 1;
            return 1;
        }
        return 0;
    }

    // Allow inverted condition codes (e.g. JZ <-> JNZ) when basic blocks are reordered
    if (iTagA == 15)
    {
        return ((iValA >> 1) == (iValB >> 1)) ? 1 : 0;
    }

    return 0;
}

static bool AreSigilTokensCompatible(int iTokenA, int iTokenB)
{
    int iDummyAnchor = 0;
    return GetCompatibleSigilMatchWeight(iTokenA, iTokenB, iDummyAnchor) > 0;
}

static int ComputeWeightedSigilLcs(const std::vector<int>& vecTokensA, const int* pTokensB, size_t uLenB, int& iOutAnchorWeight)
{
    iOutAnchorWeight = 0;
    if (vecTokensA.empty() || uLenB == 0)
    {
        return 0;
    }

    // Pack (matchedTotalWeight << 16) | matchedAnchorWeight into uint32_t for single-pass tie-breaking DP
    std::vector<uint32_t> vecDp(uLenB + 1, 0u);
    for (int iTokA : vecTokensA)
    {
        uint32_t uPrev = 0u;
        for (size_t b = 1; b <= uLenB; b++)
        {
            uint32_t uTemp = vecDp[b];
            int iAnchorW = 0;
            int iMatchW = GetCompatibleSigilMatchWeight(iTokA, pTokensB[b - 1], iAnchorW);
            if (iMatchW > 0)
            {
                uint32_t uCand = uPrev + ((static_cast<uint32_t>(iMatchW) << 16) | static_cast<uint32_t>(iAnchorW));
                if (uCand > vecDp[b])
                {
                    vecDp[b] = uCand;
                }
            }
            if (vecDp[b - 1] > vecDp[b])
            {
                vecDp[b] = vecDp[b - 1];
            }
            uPrev = uTemp;
        }
    }

    uint32_t uPacked = vecDp[uLenB];
    iOutAnchorWeight = static_cast<int>(uPacked & 0xFFFFu);
    return static_cast<int>(uPacked >> 16);
}

static bool IsMsvcEhUnwindStub(const uint8_t* pMem, size_t uOff, size_t uLibSize)
{
    if (uOff + 20 >= uLibSize)
    {
        return false;
    }

    // Compiler-synthesized __ehhandler$: mov edx, [esp+8]; lea eax, [edx+0Ch]
    if (pMem[uOff] == 0x8B && pMem[uOff + 1] == 0x54 && pMem[uOff + 2] == 0x24 && pMem[uOff + 3] == 0x08 &&
        pMem[uOff + 4] == 0x8D && pMem[uOff + 5] == 0x42 && pMem[uOff + 6] == 0x0C)
    {
        return true;
    }

    // Compiler-synthesized __unwindfunclet$ guard: mov eax, [ebp+disp]; and eax, imm8; jz near +0Ch
    if (pMem[uOff] == 0x8B && (pMem[uOff + 1] == 0x45 || pMem[uOff + 1] == 0x85))
    {
        size_t uPos = uOff + ((pMem[uOff + 1] == 0x45) ? 3u : 6u);
        if (uPos + 9 < uLibSize &&
            pMem[uPos] == 0x83 && pMem[uPos + 1] == 0xE0 &&
            pMem[uPos + 3] == 0x0F && pMem[uPos + 4] == 0x84 && pMem[uPos + 5] == 0x0C)
        {
            return true;
        }
    }

    return false;
}

static bool IsElfPltStub(const uint8_t* pMem, size_t uOff, size_t uLibSize)
{
    size_t uPos = uOff;
    if (uPos + 4 <= uLibSize &&
        pMem[uPos] == 0xF3 && pMem[uPos + 1] == 0x0F && pMem[uPos + 2] == 0x1E && pMem[uPos + 3] == 0xFB)
    {
        uPos += 4;
    }

    // Standard and CET .plt / .plt.sec stub: jmp [ebx+disp32] or jmp [addr32] followed by lazy-bind push+jmp or 6-byte NOP
    if (uPos + 12 <= uLibSize && pMem[uPos] == 0xFF && (pMem[uPos + 1] == 0xA3 || pMem[uPos + 1] == 0x25))
    {
        if (uPos + 16 <= uLibSize && pMem[uPos + 6] == 0x68 && pMem[uPos + 11] == 0xE9)
        {
            return true;
        }
        if (pMem[uPos + 6] == 0x66 && pMem[uPos + 7] == 0x0F && pMem[uPos + 8] == 0x1F &&
            pMem[uPos + 9] == 0x44 && pMem[uPos + 10] == 0x00 && pMem[uPos + 11] == 0x00)
        {
            return true;
        }
    }

    // .plt[0] lazy resolver header: push [ebx+4]/[addr]; jmp [ebx+8]/[addr]
    if (uPos + 12 <= uLibSize && pMem[uPos] == 0xFF && (pMem[uPos + 1] == 0xB3 || pMem[uPos + 1] == 0x35) &&
        pMem[uPos + 6] == 0xFF && (pMem[uPos + 7] == 0xA3 || pMem[uPos + 7] == 0x25))
    {
        return true;
    }

    return false;
}

static int GetAlignmentNopLength(ZeusFunctionManager* pMgr, const uint8_t* pMirror, size_t uLibSize, size_t uOffset)
{
    if (pMirror == nullptr || uOffset >= uLibSize)
    {
        return 0;
    }

    uint8_t b0 = pMirror[uOffset];
    if (b0 == 0x90)
    {
        return 1;
    }
    if (b0 == 0x66 && uOffset + 2 <= uLibSize && pMirror[uOffset + 1] == 0x90)
    {
        return 2;
    }
    if (b0 == 0x0F && uOffset + 3 <= uLibSize && pMirror[uOffset + 1] == 0x1F)
    {
        return (pMgr != nullptr) ? pMgr->GetInstructionLength(const_cast<uint8_t*>(&pMirror[uOffset])) : 3;
    }
    if (b0 == 0x66 && uOffset + 4 <= uLibSize && pMirror[uOffset + 1] == 0x0F && pMirror[uOffset + 2] == 0x1F)
    {
        return (pMgr != nullptr) ? pMgr->GetInstructionLength(const_cast<uint8_t*>(&pMirror[uOffset])) : 4;
    }
    if (b0 == 0x8D)
    {
        if (uOffset + 3 <= uLibSize &&
            (pMirror[uOffset + 1] == 0x76 || pMirror[uOffset + 1] == 0x7F) &&
            pMirror[uOffset + 2] == 0x00)
        {
            return 3;
        }
        if (uOffset + 4 <= uLibSize &&
            ((pMirror[uOffset + 1] == 0x74 && pMirror[uOffset + 2] == 0x26) ||
                (pMirror[uOffset + 1] == 0x7C && pMirror[uOffset + 2] == 0x27)) &&
            pMirror[uOffset + 3] == 0x00)
        {
            return 4;
        }
        if (uOffset + 6 <= uLibSize &&
            (pMirror[uOffset + 1] == 0xB6 || pMirror[uOffset + 1] == 0xBF) &&
            pMirror[uOffset + 2] == 0x00 && pMirror[uOffset + 3] == 0x00 &&
            pMirror[uOffset + 4] == 0x00 && pMirror[uOffset + 5] == 0x00)
        {
            return 6;
        }
        if (uOffset + 7 <= uLibSize &&
            ((pMirror[uOffset + 1] == 0xB4 && pMirror[uOffset + 2] == 0x26) ||
                (pMirror[uOffset + 1] == 0xBC && pMirror[uOffset + 2] == 0x27)) &&
            pMirror[uOffset + 3] == 0x00 && pMirror[uOffset + 4] == 0x00 &&
            pMirror[uOffset + 5] == 0x00 && pMirror[uOffset + 6] == 0x00)
        {
            return 7;
        }
    }
    return 0;
}

static bool IsTopFramePrologue(const uint8_t* pMirror, size_t uLibSize, size_t uOffset)
{
    if (pMirror == nullptr || uOffset + 6 >= uLibSize)
    {
        return false;
    }
    if (pMirror[uOffset] == 0xF3 && pMirror[uOffset + 1] == 0x0F &&
        pMirror[uOffset + 2] == 0x1E && pMirror[uOffset + 3] == 0xFB)
    {
        return true;
    }
    uint8_t p0 = pMirror[uOffset];
    uint8_t p1 = pMirror[uOffset + 1];
    uint8_t p2 = pMirror[uOffset + 2];
    return p0 == 0x55 && ((p1 == 0x8B && p2 == 0xEC) || (p1 == 0x89 && p2 == 0xE5));
}

std::string ZeusFunctionManager::EncodeDistances(const std::vector<int>& vecDistances)
{
    std::string strResult;
    size_t uIndex = 0;

    while (uIndex < vecDistances.size())
    {
        unsigned int uSum = 0;
        unsigned int uMult = 1;
        size_t uBlockIndex = 0;

        for (; uBlockIndex <= 5 && uIndex < vecDistances.size(); uBlockIndex++, uIndex++)
        {
            uSum += uMult * (static_cast<unsigned int>(vecDistances[uIndex]) & 0x0Fu);
            uMult *= 0x10;
        }

        while (uSum > 0)
        {
            unsigned int uRemainder = uSum % 86;
            uSum /= 86;
            strResult += g_szSigilAlphabet[uRemainder];
        }

        if (uIndex == vecDistances.size())
        {
            strResult += static_cast<char>((6 - uBlockIndex) + 49);
        }
        else
        {
            strResult += '.';
        }
    }

    return strResult;
}

static bool ZeusReadBinaryFileBytes(const std::string& strPath, std::vector<uint8_t>& vecOut)
{
    vecOut.clear();
    if (strPath.empty())
    {
        return false;
    }
    FILE* pFile = std::fopen(strPath.c_str(), "rb");
    if (pFile == nullptr)
    {
        return false;
    }
    if (std::fseek(pFile, 0, SEEK_END) != 0)
    {
        std::fclose(pFile);
        return false;
    }
    long lFileSz = std::ftell(pFile);
    if (lFileSz <= 64 || static_cast<unsigned long>(lFileSz) > (256ul * 1024ul * 1024ul))
    {
        std::fclose(pFile);
        return false;
    }
    if (std::fseek(pFile, 0, SEEK_SET) != 0)
    {
        std::fclose(pFile);
        return false;
    }
    vecOut.resize(static_cast<size_t>(lFileSz));
    size_t uRead = std::fread(vecOut.data(), 1, static_cast<size_t>(lFileSz), pFile);
    std::fclose(pFile);
    if (uRead != static_cast<size_t>(lFileSz))
    {
        vecOut.clear();
        return false;
    }
    return true;
}

static std::string ZeusReadBoundedCString(const uint8_t* pBuf, size_t uBufSize, size_t uStartOff, size_t uMaxLen = 512)
{
    if (pBuf == nullptr || uStartOff >= uBufSize)
    {
        return "";
    }
    size_t uLimit = std::min(uBufSize - uStartOff, uMaxLen);
    size_t uLen = 0;
    while (uLen < uLimit && pBuf[uStartOff + uLen] != 0)
    {
        uLen++;
    }
    if (uLen == 0 || (uStartOff + uLen >= uBufSize && uLen == uLimit && pBuf[uStartOff + uLen - 1] != 0))
    {
        if (uStartOff + uLen >= uBufSize)
        {
            return "";
        }
    }
    return std::string(reinterpret_cast<const char*>(pBuf + uStartOff), uLen);
}

static void ZeusParseElf32EhFrameHdr(
    const uint8_t* pHdr,
    size_t uHdrLen,
    uint32_t uHdrVaddr,
    uint32_t uMinAddr,
    uint32_t uLoadBias,
    size_t uImgSize,
    std::vector<size_t>& vecOutFuncs)
{
    if (pHdr == nullptr || uHdrLen < 12)
    {
        return;
    }
    uint8_t uVer = pHdr[0];
    uint8_t uFdeEnc = pHdr[2] & 0x0Fu;
    uint8_t uTabEnc = pHdr[3];
    if (uVer != 1 || (uFdeEnc != 2 && uFdeEnc != 3 && uFdeEnc != 4) || uTabEnc != 0x3Bu)
    {
        return;
    }
    uint32_t uFdeCount = std::min<uint32_t>(ZeusReadU32LE(pHdr + 8), 65536u);
    size_t uPos = 12;
    for (uint32_t k = 0; k < uFdeCount && (uPos + 8) <= uHdrLen; k++, uPos += 8)
    {
        int32_t iInitRel = ZeusReadI32LE(pHdr + uPos);
        uint32_t uFnLive = uLoadBias + static_cast<uint32_t>(uHdrVaddr + static_cast<uint32_t>(iInitRel));
        if (uFnLive >= uMinAddr && (uFnLive - uMinAddr) < uImgSize)
        {
            vecOutFuncs.push_back(static_cast<size_t>(uFnLive - uMinAddr));
        }
    }
}

static void ZeusParseElf32DynamicInMemory(
    ZeusMirror& mirror,
    size_t uDynOff,
    size_t uDynSize,
    uint32_t* puOutSymEngfuncs,
    uint32_t* puOutSymGiveFnptrs)
{
    size_t uImgSize = mirror.vecMemory.size();
    if (uImgSize < 64 || uDynOff >= uImgSize)
    {
        return;
    }

    uint8_t* pMem = mirror.vecMemory.data();
    uint32_t uMinAddr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mirror.pBaseAddress));
    uint32_t uLoadBias = static_cast<uint32_t>(mirror.uLoadBias);
    size_t uDynEnd = std::min(uImgSize, uDynOff + uDynSize);

    auto DynPtrToOff = [&](uint32_t uRaw, size_t& uOutOff) -> bool
        {
            if (uRaw == 0)
            {
                return false;
            }
            if (uRaw >= uMinAddr && (uRaw - uMinAddr) < uImgSize)
            {
                uOutOff = static_cast<size_t>(uRaw - uMinAddr);
                return true;
            }
            uint32_t uBiased = uLoadBias + uRaw;
            if (uBiased >= uMinAddr && (uBiased - uMinAddr) < uImgSize)
            {
                uOutOff = static_cast<size_t>(uBiased - uMinAddr);
                return true;
            }
            return false;
        };

    uint32_t uRawPltGot = 0, uRawHash = 0, uRawGnuHash = 0;
    uint32_t uRawStrTab = 0, uRawSymTab = 0, uStrSz = 0;
    uint32_t uRawRel = 0, uRelSz = 0, uRawJmpRel = 0, uPltRelSz = 0, uPltRelType = 17;

    for (size_t uPos = uDynOff; uPos + 8 <= uDynEnd; uPos += 8)
    {
        int32_t iTag = ZeusReadI32LE(pMem + uPos);
        uint32_t uVal = ZeusReadU32LE(pMem + uPos + 4);
        if (iTag == 0)
        {
            break;
        }
        switch (static_cast<uint32_t>(iTag))
        {
            case 2u:          uPltRelSz = uVal; break;   // DT_PLTRELSZ
            case 3u:          uRawPltGot = uVal; break;  // DT_PLTGOT
            case 4u:          uRawHash = uVal; break;    // DT_HASH
            case 5u:          uRawStrTab = uVal; break;  // DT_STRTAB
            case 6u:          uRawSymTab = uVal; break;  // DT_SYMTAB
            case 10u:         uStrSz = uVal; break;      // DT_STRSZ
            case 17u:         uRawRel = uVal; break;     // DT_REL
            case 18u:         uRelSz = uVal; break;      // DT_RELSZ
            case 20u:         uPltRelType = uVal; break; // DT_PLTREL
            case 23u:         uRawJmpRel = uVal; break;  // DT_JMPREL
            case 0x6ffffef5u: uRawGnuHash = uVal; break; // DT_GNU_HASH
            default:          break;
        }
    }

    size_t uPltGotOff = 0;
    if (DynPtrToOff(uRawPltGot, uPltGotOff))
    {
        mirror.uGotBase = static_cast<uintptr_t>(uMinAddr + uPltGotOff);
    }

    size_t uSymOff = 0, uStrOff = 0;
    bool bHasSyms = DynPtrToOff(uRawSymTab, uSymOff) && DynPtrToOff(uRawStrTab, uStrOff);
    size_t uMaxStrEnd = bHasSyms ? std::min(uImgSize, uStrOff + (uStrSz ? static_cast<size_t>(uStrSz) : (uImgSize - uStrOff))) : 0;

    size_t uDynSymCount = 0;
    if (bHasSyms)
    {
        size_t uHashOff = 0;
        if (DynPtrToOff(uRawHash, uHashOff) && uHashOff + 8 <= uImgSize)
        {
            uDynSymCount = ZeusReadU32LE(pMem + uHashOff + 4);
        }
        else if (DynPtrToOff(uRawGnuHash, uHashOff) && uHashOff + 16 <= uImgSize)
        {
            uint32_t uNbuckets = ZeusReadU32LE(pMem + uHashOff);
            uint32_t uSymOffset = ZeusReadU32LE(pMem + uHashOff + 4);
            uint32_t uBloomSize = ZeusReadU32LE(pMem + uHashOff + 8);
            size_t uBucketsOff = uHashOff + 16 + static_cast<size_t>(uBloomSize) * 4u;
            if (uNbuckets <= 262144u && uBucketsOff + static_cast<size_t>(uNbuckets) * 4u <= uImgSize)
            {
                uint32_t uMaxSym = 0;
                for (uint32_t b = 0; b < uNbuckets; b++)
                {
                    uMaxSym = std::max(uMaxSym, ZeusReadU32LE(pMem + uBucketsOff + static_cast<size_t>(b) * 4u));
                }
                if (uMaxSym < uSymOffset)
                {
                    uDynSymCount = uSymOffset;
                }
                else
                {
                    size_t uChainsOff = uBucketsOff + static_cast<size_t>(uNbuckets) * 4u;
                    uint32_t uIdx = uMaxSym;
                    while (uIdx < 262144u && uChainsOff + static_cast<size_t>(uIdx - uSymOffset + 1u) * 4u <= uImgSize)
                    {
                        uint32_t uChainVal = ZeusReadU32LE(pMem + uChainsOff + static_cast<size_t>(uIdx - uSymOffset) * 4u);
                        uIdx++;
                        if ((uChainVal & 1u) != 0)
                        {
                            break;
                        }
                    }
                    uDynSymCount = uIdx;
                }
            }
        }
        size_t uMaxFit = (uImgSize - uSymOff) / 16u;
        if (uDynSymCount > uMaxFit)
        {
            uDynSymCount = uMaxFit;
        }
    }

    auto ProcessDynRelTable = [&](uint32_t uRawTablePtr, uint32_t uTableBytes)
        {
            size_t uTableOff = 0;
            if (uTableBytes < 8 || !DynPtrToOff(uRawTablePtr, uTableOff))
            {
                return;
            }
            size_t uTableEnd = std::min(uImgSize, uTableOff + static_cast<size_t>(uTableBytes));
            for (size_t rPos = uTableOff; rPos + 8 <= uTableEnd; rPos += 8)
            {
                uint32_t uROffset = ZeusReadU32LE(pMem + rPos);
                uint32_t uRInfo = ZeusReadU32LE(pMem + rPos + 4);
                uint32_t uRType = uRInfo & 0xFFu;
                uint32_t uRSym = uRInfo >> 8;

                uint32_t uTargetLive = uLoadBias + uROffset;
                if (uTargetLive < uMinAddr || (uTargetLive - uMinAddr) + 4 > uImgSize)
                {
                    continue;
                }
                size_t uTargetOff = static_cast<size_t>(uTargetLive - uMinAddr);

                uint32_t uStVal = 0;
                uint16_t uStShndx = 0;
                std::string strSymName;
                if (bHasSyms && uRSym != 0 && uSymOff + static_cast<size_t>(uRSym + 1u) * 16u <= uImgSize)
                {
                    if (uDynSymCount <= uRSym)
                    {
                        uDynSymCount = uRSym + 1u;
                    }
                    const uint8_t* pSym = pMem + uSymOff + static_cast<size_t>(uRSym) * 16u;
                    uint32_t uStName = ZeusReadU32LE(pSym);
                    uStVal = ZeusReadU32LE(pSym + 4);
                    uStShndx = ZeusReadU16LE(pSym + 14);
                    if (uStrOff + uStName < uMaxStrEnd)
                    {
                        strSymName = ZeusReadBoundedCString(pMem, uMaxStrEnd, uStrOff + uStName);
                    }
                }

                bool bUndefined = (uRSym != 0 && uStShndx == 0);
                if (uRType == 1u || uRType == 6u || uRType == 7u || uRType == 8u)
                {
                    mirror.setRelocOffsets.insert(uTargetOff);
                }

                if (bUndefined && !strSymName.empty())
                {
                    if (uRType == 6u || uRType == 7u)
                    {
                        mirror.mapImportSlots[uTargetOff] = strSymName;
                        uint32_t uCurVal = ZeusReadU32LE(pMem + uTargetOff);
                        if (uCurVal != 0 && (uCurVal < uMinAddr || (uCurVal - uMinAddr) >= uImgSize))
                        {
                            mirror.mapExternNames[uCurVal] = strSymName;
                        }
                    }
                    else if (uRType == 1u || uRType == 2u)
                    {
                        mirror.mapImportRefs[uTargetOff] = strSymName;
                        if (uRType == 2u)
                        {
                            uint32_t uExtTgt = uTargetLive + 4u + ZeusReadU32LE(pMem + uTargetOff);
                            if (uExtTgt != 0 && (uExtTgt < uMinAddr || (uExtTgt - uMinAddr) >= uImgSize))
                            {
                                mirror.mapExternNames[uExtTgt] = strSymName;
                            }
                        }
                    }
                }
                else if (!bUndefined && uRSym != 0 && uRType == 7u && uStVal != 0)
                {
                    // Resolve un-triggered lazy PLT JMP_SLOT for defined internal functions
                    uint32_t uDefinedAddr = uLoadBias + uStVal;
                    uint32_t uCurVal = ZeusReadU32LE(pMem + uTargetOff);
                    if (uCurVal != uDefinedAddr && uCurVal >= uMinAddr && (uCurVal - uMinAddr) + 6 <= uImgSize)
                    {
                        size_t uPushOff = static_cast<size_t>(uCurVal - uMinAddr);
                        if (pMem[uPushOff] == 0x68 && pMem[uPushOff + 5] == 0xE9)
                        {
                            ZeusWriteU32LE(pMem + uTargetOff, uDefinedAddr);
                        }
                    }
                }
            }
        };

    ProcessDynRelTable(uRawRel, uRelSz);
    if (uPltRelType == 17u || uPltRelType == 0u)
    {
        ProcessDynRelTable(uRawJmpRel, uPltRelSz);
    }

    if (bHasSyms && uDynSymCount > 1)
    {
        size_t uSafeCount = std::min(uDynSymCount, (uImgSize - uSymOff) / 16u);
        for (size_t s = 1; s < uSafeCount; s++)
        {
            const uint8_t* pSym = pMem + uSymOff + s * 16u;
            uint32_t uStName = ZeusReadU32LE(pSym);
            uint32_t uStVal = ZeusReadU32LE(pSym + 4);
            uint8_t uStInfo = pSym[12];
            uint16_t uStShndx = ZeusReadU16LE(pSym + 14);
            if (uStShndx == 0 || uStVal == 0)
            {
                continue;
            }

            uint32_t uSymLive = uLoadBias + uStVal;
            if ((uStInfo & 0x0Fu) == 2u && uSymLive >= uMinAddr && (uSymLive - uMinAddr) < uImgSize)
            {
                mirror.vecSymbolFuncOffsets.push_back(static_cast<size_t>(uSymLive - uMinAddr));
            }

            if (uStrOff + uStName < uMaxStrEnd)
            {
                std::string strName = ZeusReadBoundedCString(pMem, uMaxStrEnd, uStrOff + uStName);
                if (!strName.empty())
                {
                    if (uSymLive >= uMinAddr && (uSymLive - uMinAddr) < uImgSize)
                    {
                        mirror.setExportedOffsets.insert(static_cast<size_t>(uSymLive - uMinAddr));
                    }
                    if ((strName == "g_engfuncs" || strName == "_g_engfuncs") && puOutSymEngfuncs != nullptr && *puOutSymEngfuncs == 0)
                    {
                        *puOutSymEngfuncs = uSymLive;
                    }
                    else if (strName == "GiveFnptrsToDll" && puOutSymGiveFnptrs != nullptr && *puOutSymGiveFnptrs == 0)
                    {
                        *puOutSymGiveFnptrs = uSymLive;
                    }
                    else if (strName == "_GLOBAL_OFFSET_TABLE_" && mirror.uGotBase == 0)
                    {
                        mirror.uGotBase = uSymLive;
                    }
                }
            }
        }
    }
}

static void ZeusParseElf32FileMetadata(
    ZeusMirror& mirror,
    const uint8_t* pRaw,
    size_t uRawSize,
    bool bApplyOfflineRelocs,
    uint32_t* puOutSymEngfuncs,
    uint32_t* puOutSymGiveFnptrs)
{
    if (pRaw == nullptr || uRawSize < 52 ||
        pRaw[0] != 0x7F || pRaw[1] != 'E' || pRaw[2] != 'L' || pRaw[3] != 'F' ||
        pRaw[4] != 1 || pRaw[5] != 1)
    {
        return;
    }

    mirror.bIsLinuxElf = true;
    uint32_t uMinAddr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mirror.pBaseAddress));
    uint32_t uLoadBias = static_cast<uint32_t>(mirror.uLoadBias);
    size_t uImgSize = mirror.vecMemory.size();

    // 1. Program headers: PT_GNU_EH_FRAME (.eh_frame_hdr)
    uint32_t uPhoff = ZeusReadU32LE(pRaw + 0x1C);
    uint16_t uPhentSize = ZeusReadU16LE(pRaw + 0x2A);
    uint16_t uPhnum = ZeusReadU16LE(pRaw + 0x2C);
    if (uPhoff != 0 && uPhentSize >= 32 &&
        static_cast<size_t>(uPhoff) + static_cast<size_t>(uPhnum) * uPhentSize <= uRawSize)
    {
        for (uint16_t i = 0; i < uPhnum; i++)
        {
            const uint8_t* pPh = pRaw + uPhoff + static_cast<size_t>(i) * uPhentSize;
            uint32_t uPType = ZeusReadU32LE(pPh);
            uint32_t uPOff = ZeusReadU32LE(pPh + 4);
            uint32_t uPVaddr = ZeusReadU32LE(pPh + 8);
            uint32_t uPFileSz = ZeusReadU32LE(pPh + 16);
            if (uPType == 0x6474e550u && uPFileSz >= 12 && static_cast<size_t>(uPOff) + 12 <= uRawSize)
            {
                size_t uClampLen = std::min<size_t>(uPFileSz, uRawSize - uPOff);
                ZeusParseElf32EhFrameHdr(pRaw + uPOff, uClampLen, uPVaddr, uMinAddr, uLoadBias, uImgSize, mirror.vecSymbolFuncOffsets);
                break;
            }
        }
    }

    // 2. Section headers: code_ranges (.init/.plt/.text/.fini), .got.plt, .symtab/.dynsym, and SHT_REL
    uint32_t uShoff = ZeusReadU32LE(pRaw + 0x20);
    uint16_t uShentSize = ZeusReadU16LE(pRaw + 0x2E);
    uint16_t uShnum = ZeusReadU16LE(pRaw + 0x30);
    uint16_t uShStrNdx = ZeusReadU16LE(pRaw + 0x32);
    if (uShoff == 0 || uShentSize < 40 || uShnum == 0 || uShnum > 512 ||
        static_cast<size_t>(uShoff) + static_cast<size_t>(uShnum) * uShentSize > uRawSize)
    {
        return;
    }

    struct ZeusElf32Sh
    {
        uint32_t sh_name;
        uint32_t sh_type;
        uint32_t sh_flags;
        uint32_t sh_addr;
        uint32_t sh_offset;
        uint32_t sh_size;
        uint32_t sh_link;
    };

    std::vector<ZeusElf32Sh> vecSh(uShnum);
    for (uint16_t i = 0; i < uShnum; i++)
    {
        const uint8_t* pS = pRaw + uShoff + static_cast<size_t>(i) * uShentSize;
        vecSh[i].sh_name = ZeusReadU32LE(pS);
        vecSh[i].sh_type = ZeusReadU32LE(pS + 4);
        vecSh[i].sh_flags = ZeusReadU32LE(pS + 8);
        vecSh[i].sh_addr = ZeusReadU32LE(pS + 12);
        vecSh[i].sh_offset = ZeusReadU32LE(pS + 16);
        vecSh[i].sh_size = ZeusReadU32LE(pS + 20);
        vecSh[i].sh_link = ZeusReadU32LE(pS + 24);
    }

    size_t uShStrOff = 0, uShStrEnd = 0;
    if (uShStrNdx < uShnum && static_cast<size_t>(vecSh[uShStrNdx].sh_offset) + vecSh[uShStrNdx].sh_size <= uRawSize)
    {
        uShStrOff = vecSh[uShStrNdx].sh_offset;
        uShStrEnd = uShStrOff + vecSh[uShStrNdx].sh_size;
    }

    mirror.vecCodeRanges.clear();
    for (uint16_t i = 0; i < uShnum; i++)
    {
        const ZeusElf32Sh& sh = vecSh[i];
        if (uShStrEnd > uShStrOff && (uShStrOff + sh.sh_name) < uShStrEnd)
        {
            std::string strSecName = ZeusReadBoundedCString(pRaw, uShStrEnd, uShStrOff + sh.sh_name, 64);
            if (strSecName == ".got.plt" && sh.sh_addr != 0)
            {
                mirror.uGotBase = static_cast<uintptr_t>(uLoadBias + sh.sh_addr);
            }
        }
        if (sh.sh_type == 1u && (sh.sh_flags & 0x6u) == 0x6u && sh.sh_size > 0)
        {
            uint32_t uSecLive = uLoadBias + sh.sh_addr;
            if (uSecLive >= uMinAddr && (uSecLive - uMinAddr) < uImgSize)
            {
                size_t uSOff = static_cast<size_t>(uSecLive - uMinAddr);
                size_t uEOff = std::min(uSOff + static_cast<size_t>(sh.sh_size), uImgSize);
                if (uSOff < uEOff)
                {
                    mirror.vecCodeRanges.push_back({ uSOff, uEOff });
                }
            }
        }
    }

    // Parse SHT_SYMTAB (2) and SHT_DYNSYM (11)
    for (uint16_t i = 0; i < uShnum; i++)
    {
        const ZeusElf32Sh& sh = vecSh[i];
        if ((sh.sh_type != 2u && sh.sh_type != 11u) ||
            sh.sh_size < 16u || sh.sh_size > (16u * 1024u * 1024u) ||
            static_cast<size_t>(sh.sh_offset) + sh.sh_size > uRawSize)
        {
            continue;
        }

        size_t uStrOff = 0, uStrEnd = 0;
        if (sh.sh_link < uShnum &&
            static_cast<size_t>(vecSh[sh.sh_link].sh_offset) + vecSh[sh.sh_link].sh_size <= uRawSize)
        {
            uStrOff = vecSh[sh.sh_link].sh_offset;
            uStrEnd = uStrOff + vecSh[sh.sh_link].sh_size;
        }

        size_t uSymCount = sh.sh_size / 16u;
        for (size_t s = 0; s < uSymCount; s++)
        {
            const uint8_t* pSym = pRaw + sh.sh_offset + s * 16u;
            uint32_t uStName = ZeusReadU32LE(pSym);
            uint32_t uStVal = ZeusReadU32LE(pSym + 4);
            uint8_t uStInfo = pSym[12];
            uint16_t uStShndx = ZeusReadU16LE(pSym + 14);
            if (uStShndx == 0 || uStVal == 0)
            {
                continue;
            }

            uint32_t uSymLive = uLoadBias + uStVal;
            if ((uStInfo & 0x0Fu) == 2u && uSymLive >= uMinAddr && (uSymLive - uMinAddr) < uImgSize)
            {
                mirror.vecSymbolFuncOffsets.push_back(static_cast<size_t>(uSymLive - uMinAddr));
            }

            if (uStrEnd > uStrOff && (uStrOff + uStName) < uStrEnd)
            {
                std::string strName = ZeusReadBoundedCString(pRaw, uStrEnd, uStrOff + uStName);
                if (!strName.empty())
                {
                    if (uSymLive >= uMinAddr && (uSymLive - uMinAddr) < uImgSize)
                    {
                        mirror.setExportedOffsets.insert(static_cast<size_t>(uSymLive - uMinAddr));
                    }
                    if ((strName == "g_engfuncs" || strName == "_g_engfuncs") && puOutSymEngfuncs != nullptr && *puOutSymEngfuncs == 0)
                    {
                        *puOutSymEngfuncs = uSymLive;
                    }
                    else if (strName == "GiveFnptrsToDll" && puOutSymGiveFnptrs != nullptr && *puOutSymGiveFnptrs == 0)
                    {
                        *puOutSymGiveFnptrs = uSymLive;
                    }
                    else if (strName == "_GLOBAL_OFFSET_TABLE_" && mirror.uGotBase == 0)
                    {
                        mirror.uGotBase = uSymLive;
                    }
                }
            }
        }
    }

    // Parse SHT_REL (9) sections (and apply relocations when loading an unlinked offline file)
    bool bNeedRelMeta = bApplyOfflineRelocs || mirror.setRelocOffsets.empty();
    if (bNeedRelMeta)
    {
        uint8_t* pMem = mirror.vecMemory.data();
        for (uint16_t i = 0; i < uShnum; i++)
        {
            const ZeusElf32Sh& sh = vecSh[i];
            if (sh.sh_type != 9u || sh.sh_link >= uShnum ||
                static_cast<size_t>(sh.sh_offset) + sh.sh_size > uRawSize)
            {
                continue;
            }

            const ZeusElf32Sh& stSymSh = vecSh[sh.sh_link];
            size_t uStrOff = 0, uStrEnd = 0;
            if (stSymSh.sh_link < uShnum &&
                static_cast<size_t>(vecSh[stSymSh.sh_link].sh_offset) + vecSh[stSymSh.sh_link].sh_size <= uRawSize)
            {
                uStrOff = vecSh[stSymSh.sh_link].sh_offset;
                uStrEnd = uStrOff + vecSh[stSymSh.sh_link].sh_size;
            }

            size_t uRelCnt = sh.sh_size / 8u;
            for (size_t r = 0; r < uRelCnt; r++)
            {
                const uint8_t* pRel = pRaw + sh.sh_offset + r * 8u;
                uint32_t uROffset = ZeusReadU32LE(pRel);
                uint32_t uRInfo = ZeusReadU32LE(pRel + 4);
                uint32_t uRType = uRInfo & 0xFFu;
                uint32_t uRSym = uRInfo >> 8;

                uint32_t uTargetLive = uLoadBias + uROffset;
                if (uTargetLive < uMinAddr || (uTargetLive - uMinAddr) + 4 > uImgSize)
                {
                    continue;
                }
                size_t uTargetOff = static_cast<size_t>(uTargetLive - uMinAddr);

                uint32_t uStVal = 0;
                uint16_t uStShndx = 0;
                std::string strSymName;
                if (uRSym != 0 && static_cast<size_t>(stSymSh.sh_offset) + static_cast<size_t>(uRSym + 1u) * 16u <= uRawSize)
                {
                    const uint8_t* pSym = pRaw + stSymSh.sh_offset + static_cast<size_t>(uRSym) * 16u;
                    uint32_t uStName = ZeusReadU32LE(pSym);
                    uStVal = ZeusReadU32LE(pSym + 4);
                    uStShndx = ZeusReadU16LE(pSym + 14);
                    if (uStrEnd > uStrOff && (uStrOff + uStName) < uStrEnd)
                    {
                        strSymName = ZeusReadBoundedCString(pRaw, uStrEnd, uStrOff + uStName);
                    }
                }

                bool bUndefined = (uRSym != 0 && uStShndx == 0);
                if (uRType == 1u || uRType == 6u || uRType == 7u || uRType == 8u)
                {
                    mirror.setRelocOffsets.insert(uTargetOff);
                }
                if (bUndefined && !strSymName.empty())
                {
                    if (uRType == 6u || uRType == 7u)
                    {
                        mirror.mapImportSlots[uTargetOff] = strSymName;
                    }
                    else if (uRType == 1u || uRType == 2u)
                    {
                        mirror.mapImportRefs[uTargetOff] = strSymName;
                    }
                }

                if (!bApplyOfflineRelocs)
                {
                    continue;
                }

                uint32_t uAddend = ZeusReadU32LE(pMem + uTargetOff);
                if (uRType == 8u) // R_386_RELATIVE
                {
                    ZeusWriteU32LE(pMem + uTargetOff, uLoadBias + uAddend);
                }
                else if ((uRType == 1u || uRType == 2u || uRType == 6u || uRType == 7u) &&
                    !bUndefined && uRSym != 0 && (uStVal != 0 || uStShndx != 0))
                {
                    uint32_t uSymAddr = uLoadBias + uStVal;
                    uint32_t uNewVal = uSymAddr;
                    if (uRType == 1u)
                    {
                        uNewVal = uSymAddr + uAddend;
                    }
                    else if (uRType == 2u) // R_386_PC32: S + A - P
                    {
                        uNewVal = uSymAddr + uAddend - (uLoadBias + uROffset);
                    }
                    ZeusWriteU32LE(pMem + uTargetOff, uNewVal);
                }
            }
        }
    }
}

static void ZeusParsePe32MirrorMetadata(ZeusMirror& mirror, size_t& uOutGiveFnOff)
{
    uOutGiveFnOff = static_cast<size_t>(-1);
    const uint8_t* pImg = mirror.vecMemory.data();
    size_t uImgSize = mirror.vecMemory.size();
    if (pImg == nullptr || uImgSize < 0x40 || pImg[0] != 'M' || pImg[1] != 'Z')
    {
        return;
    }

    uint32_t uLfanew = ZeusReadU32LE(pImg + 0x3C);
    if (uLfanew == 0 || static_cast<size_t>(uLfanew) + 24u + 96u + 16u * 8u > uImgSize ||
        pImg[uLfanew] != 'P' || pImg[uLfanew + 1] != 'E' || pImg[uLfanew + 2] != 0 || pImg[uLfanew + 3] != 0)
    {
        return;
    }

    uint16_t uMachine = ZeusReadU16LE(pImg + uLfanew + 4);
    uint16_t uNumSections = ZeusReadU16LE(pImg + uLfanew + 6);
    uint16_t uOptHdrSize = ZeusReadU16LE(pImg + uLfanew + 20);
    uint16_t uMagic = ZeusReadU16LE(pImg + uLfanew + 24);
    if (uMachine != 0x014Cu || uMagic != 0x010Bu)
    {
        return;
    }

    mirror.bIsLinuxElf = false;
    uint32_t uLiveBase = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mirror.pBaseAddress));
    size_t uDdBase = static_cast<size_t>(uLfanew) + 24u + 96u;
    uint32_t uExpRva = ZeusReadU32LE(pImg + uDdBase + 0u * 8u);
    uint32_t uExpSz = ZeusReadU32LE(pImg + uDdBase + 0u * 8u + 4u);
    uint32_t uImpRva = ZeusReadU32LE(pImg + uDdBase + 1u * 8u);
    uint32_t uRelRva = ZeusReadU32LE(pImg + uDdBase + 5u * 8u);
    uint32_t uRelSz = ZeusReadU32LE(pImg + uDdBase + 5u * 8u + 4u);

    struct ZeusPeSec
    {
        uint32_t va;
        uint32_t vsz;
        uint32_t raw_sz;
        uint32_t raw_ptr;
        uint32_t chars;
    };

    std::vector<ZeusPeSec> vecSecs;
    mirror.vecExecRanges.clear();
    mirror.vecCodeRanges.clear();
    mirror.vecDataRanges.clear();

    size_t uSecTable = static_cast<size_t>(uLfanew) + 24u + uOptHdrSize;
    for (uint16_t idx = 0; idx < uNumSections; idx++)
    {
        size_t uSBase = uSecTable + static_cast<size_t>(idx) * 40u;
        if (uSBase + 40u > uImgSize)
        {
            break;
        }
        ZeusPeSec stS;
        stS.vsz = ZeusReadU32LE(pImg + uSBase + 8);
        stS.va = ZeusReadU32LE(pImg + uSBase + 12);
        stS.raw_sz = ZeusReadU32LE(pImg + uSBase + 16);
        stS.raw_ptr = ZeusReadU32LE(pImg + uSBase + 20);
        stS.chars = ZeusReadU32LE(pImg + uSBase + 36);
        vecSecs.push_back(stS);

        size_t uSecLen = (stS.vsz != 0) ? stS.vsz : stS.raw_sz;
        size_t uSecEnd = std::min<size_t>(static_cast<size_t>(stS.va) + uSecLen, uImgSize);
        if ((stS.chars & 0x20000000u) != 0)
        {
            if (static_cast<size_t>(stS.va) + 16u < uSecEnd)
            {
                mirror.vecExecRanges.push_back({ stS.va, uSecEnd });
                mirror.vecCodeRanges.push_back({ stS.va, uSecEnd });
            }
        }
        else if ((stS.chars & 0x80000000u) != 0)
        {
            if (static_cast<size_t>(stS.va) + 4u <= uSecEnd)
            {
                mirror.vecDataRanges.push_back({ stS.va, uSecEnd });
            }
        }
    }

    // 1. IMAGE_DIRECTORY_ENTRY_EXPORT
    if (uExpRva != 0 && static_cast<size_t>(uExpRva) + 40u <= uImgSize)
    {
        uint32_t uNumFuncs = ZeusReadU32LE(pImg + uExpRva + 20);
        uint32_t uNumNames = ZeusReadU32LE(pImg + uExpRva + 24);
        uint32_t uFnTableRva = ZeusReadU32LE(pImg + uExpRva + 28);
        uint32_t uNameTableRva = ZeusReadU32LE(pImg + uExpRva + 32);
        uint32_t uOrdTableRva = ZeusReadU32LE(pImg + uExpRva + 36);

        if (uFnTableRva != 0 && uNumFuncs <= 16384u &&
            static_cast<size_t>(uFnTableRva) + static_cast<size_t>(uNumFuncs) * 4u <= uImgSize)
        {
            for (uint32_t f = 0; f < uNumFuncs; f++)
            {
                uint32_t uFnRva = ZeusReadU32LE(pImg + uFnTableRva + static_cast<size_t>(f) * 4u);
                if (uFnRva == 0 || (uFnRva >= uExpRva && uFnRva < uExpRva + uExpSz) || uFnRva >= uImgSize)
                {
                    continue;
                }
                mirror.vecSymbolFuncOffsets.push_back(uFnRva);
                mirror.setExportedOffsets.insert(uFnRva);
            }

            if (uNameTableRva != 0 && uOrdTableRva != 0 && uNumNames <= 16384u &&
                static_cast<size_t>(uNameTableRva) + static_cast<size_t>(uNumNames) * 4u <= uImgSize &&
                static_cast<size_t>(uOrdTableRva) + static_cast<size_t>(uNumNames) * 2u <= uImgSize)
            {
                for (uint32_t n = 0; n < uNumNames; n++)
                {
                    uint32_t uStrRva = ZeusReadU32LE(pImg + uNameTableRva + static_cast<size_t>(n) * 4u);
                    uint16_t uOrd = ZeusReadU16LE(pImg + uOrdTableRva + static_cast<size_t>(n) * 2u);
                    if (uStrRva == 0 || uStrRva >= uImgSize || uOrd >= uNumFuncs)
                    {
                        continue;
                    }
                    uint32_t uFnRva = ZeusReadU32LE(pImg + uFnTableRva + static_cast<size_t>(uOrd) * 4u);
                    if (uFnRva == 0 || (uFnRva >= uExpRva && uFnRva < uExpRva + uExpSz) || uFnRva >= uImgSize)
                    {
                        continue;
                    }
                    mirror.setExportedOffsets.insert(uFnRva);

                    if (uOutGiveFnOff == static_cast<size_t>(-1))
                    {
                        std::string strName = ZeusReadBoundedCString(pImg, uImgSize, uStrRva, 128);
                        for (char& ch : strName)
                        {
                            if (ch >= 'A' && ch <= 'Z')
                            {
                                ch = static_cast<char>(ch + ('a' - 'A'));
                            }
                        }
                        if (strName.find("givefnptrstodll") != std::string::npos)
                        {
                            uOutGiveFnOff = uFnRva;
                        }
                    }
                }
            }
        }
    }

    std::vector<uint8_t> vecDiskPe;
    bool bTriedDiskLoad = false;
    auto EnsureDiskPe = [&]() -> bool
        {
            if (!bTriedDiskLoad)
            {
                bTriedDiskLoad = true;
                ZeusReadBinaryFileBytes(mirror.strFilePath, vecDiskPe);
            }
            return !vecDiskPe.empty();
        };

    auto RvaToDiskOff = [&](uint32_t uRva, size_t& uOutDiskOff) -> bool
        {
            for (const ZeusPeSec& stS : vecSecs)
            {
                uint32_t uSpan = std::max(stS.vsz, stS.raw_sz);
                if (uRva >= stS.va && uRva < stS.va + uSpan)
                {
                    size_t uOff = static_cast<size_t>(stS.raw_ptr) + static_cast<size_t>(uRva - stS.va);
                    if (uOff < vecDiskPe.size())
                    {
                        uOutDiskOff = uOff;
                        return true;
                    }
                    return false;
                }
            }
            if (uRva < vecDiskPe.size())
            {
                uOutDiskOff = uRva;
                return true;
            }
            return false;
        };

    // 2. IMAGE_DIRECTORY_ENTRY_BASERELOC
    auto ParseRelocBlocks = [&](const uint8_t* pBuf, size_t uBufSize, size_t uStartPos, size_t uEndPos)
        {
            size_t uPos = uStartPos;
            size_t uEnd = std::min(uEndPos, uBufSize);
            while (uPos + 8u <= uEnd)
            {
                uint32_t uBlkVa = ZeusReadU32LE(pBuf + uPos);
                uint32_t uBlkSz = ZeusReadU32LE(pBuf + uPos + 4);
                if (uBlkSz < 8u || uPos + uBlkSz > uEnd)
                {
                    break;
                }
                size_t uEntCnt = (uBlkSz - 8u) / 2u;
                for (size_t k = 0; k < uEntCnt; k++)
                {
                    uint16_t uEnt = ZeusReadU16LE(pBuf + uPos + 8u + k * 2u);
                    if ((uEnt >> 12) == 3u) // IMAGE_REL_BASED_HIGHLOW
                    {
                        size_t uTargetRva = static_cast<size_t>(uBlkVa) + (uEnt & 0xFFFu);
                        if (uTargetRva + 4u <= uImgSize)
                        {
                            mirror.setRelocOffsets.insert(uTargetRva);
                        }
                    }
                }
                uPos += uBlkSz;
            }
        };

    if (uRelRva != 0 && uRelSz >= 8u)
    {
        if (static_cast<size_t>(uRelRva) + 8u <= uImgSize)
        {
            ParseRelocBlocks(pImg, uImgSize, uRelRva, static_cast<size_t>(uRelRva) + uRelSz);
        }
        if (mirror.setRelocOffsets.empty() && EnsureDiskPe())
        {
            size_t uDiskRelOff = 0;
            if (RvaToDiskOff(uRelRva, uDiskRelOff))
            {
                ParseRelocBlocks(vecDiskPe.data(), vecDiskPe.size(), uDiskRelOff, uDiskRelOff + uRelSz);
            }
        }
    }

    // 3. IMAGE_DIRECTORY_ENTRY_IMPORT
    if (uImpRva != 0 && static_cast<size_t>(uImpRva) + 20u <= uImgSize)
    {
        size_t uPos = uImpRva;
        for (size_t d = 0; d < 4096u && (uPos + 20u) <= uImgSize; d++, uPos += 20u)
        {
            uint32_t uOft = ZeusReadU32LE(pImg + uPos);
            uint32_t uNameRva = ZeusReadU32LE(pImg + uPos + 12);
            uint32_t uFt = ZeusReadU32LE(pImg + uPos + 16);
            if (uOft == 0 && uNameRva == 0 && uFt == 0)
            {
                break;
            }
            if (uFt == 0 || uFt >= uImgSize)
            {
                continue;
            }

            bool bUseDiskFt = false;
            if (uOft == 0 && static_cast<size_t>(uFt) + 4u <= uImgSize)
            {
                uint32_t uFirstVal = ZeusReadU32LE(pImg + uFt);
                // If FirstThunk was overwritten in live memory by LoadLibrary, read Hint/Name RVAs from disk
                if (uFirstVal != 0 && (uFirstVal & 0x80000000u) == 0 && uFirstVal >= uImgSize && EnsureDiskPe())
                {
                    bUseDiskFt = true;
                }
            }

            uint32_t uLookupBase = (uOft != 0) ? uOft : uFt;
            for (size_t k = 0; k < 16384u; k++)
            {
                size_t uIatOff = static_cast<size_t>(uFt) + k * 4u;
                if (uIatOff + 4u > uImgSize)
                {
                    break;
                }

                uint32_t uThunk = 0;
                if (bUseDiskFt)
                {
                    size_t uDiskThunkOff = 0;
                    if (!RvaToDiskOff(static_cast<uint32_t>(uLookupBase + k * 4u), uDiskThunkOff) ||
                        uDiskThunkOff + 4u > vecDiskPe.size())
                    {
                        break;
                    }
                    uThunk = ZeusReadU32LE(vecDiskPe.data() + uDiskThunkOff);
                }
                else
                {
                    size_t uThunkOff = static_cast<size_t>(uLookupBase) + k * 4u;
                    if (uThunkOff + 4u > uImgSize)
                    {
                        break;
                    }
                    uThunk = ZeusReadU32LE(pImg + uThunkOff);
                }

                if (uThunk == 0)
                {
                    break;
                }

                std::string strImpName;
                if ((uThunk & 0x80000000u) != 0)
                {
                    strImpName = "#" + std::to_string(uThunk & 0xFFFFu);
                }
                else if (bUseDiskFt)
                {
                    size_t uDiskHintName = 0;
                    if (RvaToDiskOff(uThunk + 2u, uDiskHintName))
                    {
                        strImpName = ZeusReadBoundedCString(vecDiskPe.data(), vecDiskPe.size(), uDiskHintName);
                    }
                }
                else if (static_cast<size_t>(uThunk) + 2u < uImgSize)
                {
                    strImpName = ZeusReadBoundedCString(pImg, uImgSize, static_cast<size_t>(uThunk) + 2u);
                }

                if (!strImpName.empty())
                {
                    mirror.mapImportSlots[uIatOff] = strImpName;
                    uint32_t uLiveSlotVal = ZeusReadU32LE(pImg + uIatOff);
                    if (uLiveSlotVal != 0 && (uLiveSlotVal < uLiveBase || (uLiveSlotVal - uLiveBase) >= uImgSize))
                    {
                        mirror.mapExternNames[uLiveSlotVal] = strImpName;
                    }
                }
            }
        }
    }
}

static void ZeusInvalidateSigilLibraryCache(const std::string& strLibrary);

void ZeusFunctionManager::CaptureLibraryMirror(const std::string& strLibrary)
{
    void* pBase = nullptr;
    size_t uSize = 0;

    if (!this->GetLibraryInfo(strLibrary, pBase, uSize) || pBase == nullptr || uSize == 0)
    {
        return;
    }

    auto itExisting = m_mapPristineMirrors.find(strLibrary);
    if (itExisting != m_mapPristineMirrors.end() &&
        itExisting->second.pBaseAddress == pBase &&
        itExisting->second.uSize == uSize &&
        !itExisting->second.vecMemory.empty())
    {
        return;
    }

    ZeusMirror mirror;
    mirror.pBaseAddress = pBase;
    mirror.uSize = uSize;
    mirror.uLoadBias = reinterpret_cast<uintptr_t>(pBase);
    mirror.vecMemory.resize(uSize, 0);

    size_t uGiveFnOff = static_cast<size_t>(-1);
    uint32_t uElfSymEngfuncs = 0;
    uint32_t uElfSymGiveFnptrs = 0;

    #ifdef ZEUS_IS_WINDOWS
    (void)uElfSymEngfuncs;
    (void)uElfSymGiveFnptrs;
    HMODULE hModule = nullptr;
    if (GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(pBase),
        &hModule))
    {
        char szFullPath[MAX_PATH];
        if (GetModuleFileNameA(hModule, szFullPath, sizeof(szFullPath)) > 0)
        {
            mirror.strFilePath = szFullPath;
        }
    }

    constexpr DWORD dwReadableMask =
        PAGE_READONLY |
        PAGE_READWRITE |
        PAGE_WRITECOPY |
        PAGE_EXECUTE |
        PAGE_EXECUTE_READ |
        PAGE_EXECUTE_READWRITE |
        PAGE_EXECUTE_WRITECOPY;

    MEMORY_BASIC_INFORMATION mbi;
    uint8_t* pCurrent = static_cast<uint8_t*>(pBase);
    uint8_t* pEnd = pCurrent + uSize;

    while (pCurrent < pEnd && VirtualQuery(pCurrent, &mbi, sizeof(mbi)) != 0)
    {
        uint8_t* pRegionEnd = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (pRegionEnd <= pCurrent)
        {
            break;
        }

        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect & dwReadableMask) != 0 &&
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0)
        {
            size_t uBytesToRead = (pRegionEnd > pEnd)
                ? static_cast<size_t>(pEnd - pCurrent)
                : static_cast<size_t>(pRegionEnd - pCurrent);
            size_t uOffset = static_cast<size_t>(pCurrent - static_cast<uint8_t*>(pBase));

            memcpy(mirror.vecMemory.data() + uOffset, pCurrent, uBytesToRead);
        }

        pCurrent = pRegionEnd;
    }

    ZeusParsePe32MirrorMetadata(mirror, uGiveFnOff);
    #else
    ZeusLinuxSearch stCopySearch;
    stCopySearch.uAnchor = reinterpret_cast<uintptr_t>(pBase);
    stCopySearch.bCopySegments = true;
    stCopySearch.pOutBuffer = mirror.vecMemory.data();

    if (dl_iterate_phdr(ZeusPhdrCallback, &stCopySearch) == 1)
    {
        mirror.bIsLinuxElf = true;
        mirror.uLoadBias = stCopySearch.uLoadBias;
        mirror.strFilePath = stCopySearch.strFilePath;
        mirror.vecExecRanges = std::move(stCopySearch.vecExecRanges);
        mirror.vecDataRanges = std::move(stCopySearch.vecDataRanges);

        uintptr_t uMinAddr = reinterpret_cast<uintptr_t>(pBase);
        if (stCopySearch.bHasEhFrameHdr)
        {
            uintptr_t uHdrLive = stCopySearch.uLoadBias + stCopySearch.uEhFrameHdrVaddr;
            if (uHdrLive >= uMinAddr && (uHdrLive - uMinAddr) + 12 <= uSize)
            {
                size_t uHdrOff = static_cast<size_t>(uHdrLive - uMinAddr);
                size_t uClampLen = std::min(stCopySearch.uEhFrameHdrSize, uSize - uHdrOff);
                ZeusParseElf32EhFrameHdr(
                    mirror.vecMemory.data() + uHdrOff,
                    uClampLen,
                    static_cast<uint32_t>(stCopySearch.uEhFrameHdrVaddr),
                    static_cast<uint32_t>(uMinAddr),
                    static_cast<uint32_t>(stCopySearch.uLoadBias),
                    uSize,
                    mirror.vecSymbolFuncOffsets);
            }
        }

        if (stCopySearch.bHasDynamic)
        {
            uintptr_t uDynLive = stCopySearch.uLoadBias + stCopySearch.uDynamicVaddr;
            if (uDynLive >= uMinAddr && (uDynLive - uMinAddr) + 8 <= uSize)
            {
                ZeusParseElf32DynamicInMemory(
                    mirror,
                    static_cast<size_t>(uDynLive - uMinAddr),
                    stCopySearch.uDynamicSize,
                    &uElfSymEngfuncs,
                    &uElfSymGiveFnptrs);
            }
        }

        if (!mirror.strFilePath.empty())
        {
            std::vector<uint8_t> vecRawElf;
            if (ZeusReadBinaryFileBytes(mirror.strFilePath, vecRawElf))
            {
                ZeusParseElf32FileMetadata(
                    mirror,
                    vecRawElf.data(),
                    vecRawElf.size(),
                    false,
                    &uElfSymEngfuncs,
                    &uElfSymGiveFnptrs);
            }
        }
    }
    #endif

    if (mirror.vecExecRanges.empty())
    {
        mirror.vecExecRanges.push_back({ 0, uSize });
    }

    // Locate this library's local copy of g_engfuncs so Sigils work in mod, metamod, and amxx binaries
    if (strLibrary != "engine" && uSize >= 12)
    {
        uintptr_t uPrecacheModel = reinterpret_cast<uintptr_t>(g_engfuncs.pfnPrecacheModel);
        uintptr_t uPrecacheSound = reinterpret_cast<uintptr_t>(g_engfuncs.pfnPrecacheSound);
        uintptr_t uSetModel = reinterpret_cast<uintptr_t>(g_engfuncs.pfnSetModel);
        const uint8_t* pMirrorBytes = mirror.vecMemory.data();

        if (uPrecacheModel != 0 && uPrecacheSound != 0 && uSetModel != 0)
        {
            for (size_t k = 0; k + 12 <= uSize; k += 4)
            {
                if (*reinterpret_cast<const uintptr_t*>(&pMirrorBytes[k]) == uPrecacheModel &&
                    *reinterpret_cast<const uintptr_t*>(&pMirrorBytes[k + 4]) == uPrecacheSound &&
                    *reinterpret_cast<const uintptr_t*>(&pMirrorBytes[k + 8]) == uSetModel)
                {
                    mirror.uEngfuncsBase = reinterpret_cast<uintptr_t>(pBase) + k;
                    break;
                }
            }
        }

        // Under Metamod, mod DLLs hold Metamod wrapper pointers instead of raw engine pointers.
        // Fall back to inspecting g_engfuncs symbol or GiveFnptrsToDll so g_engfuncs slots resolve identically.
        if (mirror.uEngfuncsBase == 0 && uSize > sizeof(enginefuncs_t))
        {
            uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);
            auto IsValidEngfuncsCand = [&](uintptr_t uCandAddr) -> bool
                {
                    if (uCandAddr < uLiveBase || (uCandAddr - uLiveBase) + sizeof(enginefuncs_t) > uSize)
                    {
                        return false;
                    }
                    size_t uCandOff = static_cast<size_t>(uCandAddr - uLiveBase);
                    if (mirror.IsExecOffset(uCandOff))
                    {
                        return false;
                    }
                    if (!mirror.vecDataRanges.empty())
                    {
                        for (const ZeusExecRange& stDa : mirror.vecDataRanges)
                        {
                            if (uCandOff >= stDa.uStart && (uCandOff + sizeof(enginefuncs_t)) <= stDa.uEnd)
                            {
                                return true;
                            }
                        }
                        return false;
                    }
                    return (uCandOff >= 0x400);
                };

            #ifndef ZEUS_IS_WINDOWS
            if (uElfSymEngfuncs != 0 && IsValidEngfuncsCand(uElfSymEngfuncs))
            {
                mirror.uEngfuncsBase = uElfSymEngfuncs;
            }
            else if (uElfSymGiveFnptrs >= uLiveBase && (uElfSymGiveFnptrs - uLiveBase) + 16 < uSize)
            {
                uGiveFnOff = static_cast<size_t>(uElfSymGiveFnptrs - uLiveBase);
            }
            else if (!mirror.strFilePath.empty())
            {
                void* pSymEng = this->FindSymbolInELF(mirror.strFilePath, pBase, "g_engfuncs");
                if (pSymEng != nullptr && IsValidEngfuncsCand(reinterpret_cast<uintptr_t>(pSymEng)))
                {
                    mirror.uEngfuncsBase = reinterpret_cast<uintptr_t>(pSymEng);
                }
                else
                {
                    void* pSymGive = this->FindSymbolInELF(mirror.strFilePath, pBase, "GiveFnptrsToDll");
                    if (pSymGive != nullptr)
                    {
                        uintptr_t uGiveAddr = reinterpret_cast<uintptr_t>(pSymGive);
                        if (uGiveAddr >= uLiveBase && (uGiveAddr - uLiveBase) + 16 < uSize)
                        {
                            uGiveFnOff = static_cast<size_t>(uGiveAddr - uLiveBase);
                        }
                    }
                }
            }
            #endif

            if (mirror.uEngfuncsBase == 0 && uGiveFnOff != static_cast<size_t>(-1))
            {
                for (int iHop = 0; iHop < 8 && uGiveFnOff + 5 <= uSize && pMirrorBytes[uGiveFnOff] == 0xE9; iHop++)
                {
                    int32_t iRel = ZeusReadI32LE(&pMirrorBytes[uGiveFnOff + 1]);
                    int64_t iNext = static_cast<int64_t>(uGiveFnOff) + 5 + static_cast<int64_t>(iRel);
                    if (iNext < 0 || static_cast<size_t>(iNext) + 8 >= uSize || static_cast<size_t>(iNext) == uGiveFnOff)
                    {
                        break;
                    }
                    uGiveFnOff = static_cast<size_t>(iNext);
                }

                uintptr_t rgPic[8] = { 0 };
                size_t uWalk = uGiveFnOff;
                for (int iStep = 0; iStep < 48 && uWalk + 6 <= uSize; iStep++)
                {
                    uint8_t uOp = pMirrorBytes[uWalk];
                    if (uOp == 0xCC || uOp == 0xC3 || uOp == 0xC2 || uOp == 0xCB)
                    {
                        break;
                    }
                    int iInstLen = this->GetInstructionLength(const_cast<uint8_t*>(&pMirrorBytes[uWalk]));
                    if (iInstLen <= 0 || uWalk + static_cast<size_t>(iInstLen) > uSize)
                    {
                        break;
                    }

                    // Track Linux -fPIC PC-thunk inside GiveFnptrsToDll
                    if (uOp == 0xE8 && iInstLen == 5)
                    {
                        int32_t iRel = ZeusReadI32LE(&pMirrorBytes[uWalk + 1]);
                        int64_t iCallee = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel);
                        int iReg = -1;
                        size_t uAfter = uWalk + 5;
                        if (iRel == 0 && uAfter < uSize &&
                            pMirrorBytes[uAfter] >= 0x58 && pMirrorBytes[uAfter] <= 0x5F && pMirrorBytes[uAfter] != 0x5C)
                        {
                            iReg = pMirrorBytes[uAfter] - 0x58;
                            uAfter++;
                        }
                        else if (iCallee >= 0 && static_cast<size_t>(iCallee) + 4 <= uSize &&
                            pMirrorBytes[iCallee] == 0x8B && (pMirrorBytes[iCallee + 1] & 0xC7) == 0x04 &&
                            pMirrorBytes[iCallee + 2] == 0x24 && pMirrorBytes[iCallee + 3] == 0xC3)
                        {
                            iReg = (pMirrorBytes[iCallee + 1] >> 3) & 7;
                        }
                        if (iReg >= 0)
                        {
                            if (uAfter + 6 <= uSize && pMirrorBytes[uAfter] == 0x81 &&
                                pMirrorBytes[uAfter + 1] == static_cast<uint8_t>(0xC0 + iReg))
                            {
                                uint32_t uAdd = ZeusReadU32LE(&pMirrorBytes[uAfter + 2]);
                                rgPic[iReg] = uLiveBase + uWalk + 5 + uAdd;
                            }
                            else if (iReg == 0 && uAfter + 5 <= uSize && pMirrorBytes[uAfter] == 0x05)
                            {
                                uint32_t uAdd = ZeusReadU32LE(&pMirrorBytes[uAfter + 1]);
                                rgPic[0] = uLiveBase + uWalk + 5 + uAdd;
                            }
                        }
                    }
                    // mov reg, imm32 (BF <g_engfuncs> for rep movsd, or B8..BE) / push imm32 (68 <g_engfuncs>)
                    else if ((uOp == 0x68 || (uOp >= 0xB8 && uOp <= 0xBF)) && iInstLen == 5)
                    {
                        uintptr_t uImm = ZeusReadU32LE(&pMirrorBytes[uWalk + 1]);
                        if (IsValidEngfuncsCand(uImm))
                        {
                            mirror.uEngfuncsBase = uImm;
                            break;
                        }
                    }
                    // mov dword ptr [esp], imm32 (C7 04 24 <g_engfuncs>)
                    else if (uOp == 0xC7 && iInstLen == 7 &&
                        pMirrorBytes[uWalk + 1] == 0x04 && pMirrorBytes[uWalk + 2] == 0x24)
                    {
                        uintptr_t uImm = ZeusReadU32LE(&pMirrorBytes[uWalk + 3]);
                        if (IsValidEngfuncsCand(uImm))
                        {
                            mirror.uEngfuncsBase = uImm;
                            break;
                        }
                    }
                    // PIC lea reg, [ebx + disp32] (8D /r) or GOT load mov reg, [ebx + disp32] (8B /r)
                    else if ((uOp == 0x8D || uOp == 0x8B) && iInstLen == 6)
                    {
                        uint8_t uModRM = pMirrorBytes[uWalk + 1];
                        int iM = (uModRM >> 6) & 3;
                        int iB = uModRM & 7;
                        if (iM == 2 && iB != 4 && rgPic[iB] != 0)
                        {
                            int32_t iDisp = ZeusReadI32LE(&pMirrorBytes[uWalk + 2]);
                            uintptr_t uEff = static_cast<uintptr_t>(static_cast<intptr_t>(rgPic[iB]) + iDisp);
                            if (uOp == 0x8D && IsValidEngfuncsCand(uEff))
                            {
                                mirror.uEngfuncsBase = uEff;
                                break;
                            }
                            if (uOp == 0x8B && uEff >= uLiveBase && (uEff - uLiveBase) + 4 <= uSize)
                            {
                                uintptr_t uGot = ZeusReadU32LE(&pMirrorBytes[uEff - uLiveBase]);
                                if (IsValidEngfuncsCand(uGot))
                                {
                                    mirror.uEngfuncsBase = uGot;
                                    break;
                                }
                            }
                        }
                    }

                    uWalk += static_cast<size_t>(iInstLen);
                }
            }
        }
    }

    m_mapPristineMirrors[strLibrary] = std::move(mirror);
    ZeusInvalidateSigilLibraryCache(strLibrary);

    #ifdef ZEUS_DEBUG
    Zeus::ConsoleLog("[Debug] Cached pristine memory mirror for dynamic library: '{}' ({} bytes)", strLibrary, uSize);
    #endif
}

std::vector<void*> ZeusFunctionManager::FindAllSignatures(const std::string& strLibrary, const std::string& strSignature)
{
    std::vector<void*> vecLiveResults;
    void* pBase = nullptr;
    size_t uSize = 0;

    // 1. Get the LIVE boundaries
    if (!this->GetLibraryInfo(strLibrary, pBase, uSize))
    {
        return vecLiveResults;
    }

    uint8_t* pScanBase = static_cast<uint8_t*>(pBase);
    uint8_t* pActiveMirror = nullptr;

    // 2. Dynamic Dictionary Lookup (Zero Hardcoding)
    auto itMirror = m_mapPristineMirrors.find(strLibrary);
    if (itMirror != m_mapPristineMirrors.end())
    {
        // We found a pristine mirror for this specific library
        pScanBase = itMirror->second.vecMemory.data();
        pActiveMirror = itMirror->second.vecMemory.data();
    }

    // 3. Perform the actual wildcard byte scan
    std::vector<void*> vecRawMatches = ZeusMemory::FindAllPatternMatches(pScanBase, uSize, strSignature);

    // 4. The Universal Pointer Translation
    for (void* pRawMatch : vecRawMatches)
    {
        if (pActiveMirror != nullptr)
        {
            // Calculate offset into the mirror and translate back to live game memory
            size_t uOffset = static_cast<uint8_t*>(pRawMatch) - pActiveMirror;
            void* pRealAddress = reinterpret_cast<void*>(static_cast<uint8_t*>(pBase) + uOffset);
            vecLiveResults.push_back(pRealAddress);
        }
        else
        {
            // Fallback for non-mirrored live scans
            vecLiveResults.push_back(pRawMatch);
        }
    }

    return vecLiveResults;
}

std::string ZeusFunctionManager::GenerateUniqueSignature(void* pAddress, void* pLibraryBase, size_t uLibrarySize, std::string& strOutJson)
{
    strOutJson = "";
    uintptr_t uTarget = reinterpret_cast<uintptr_t>(pAddress);
    uintptr_t uBase = reinterpret_cast<uintptr_t>(pLibraryBase);

    // 1. Metamod Proxy Protection
    if (uTarget < uBase || uTarget >= (uBase + uLibrarySize))
    {
        Zeus::ConsoleLog("FATAL: Target address {:p} is OUTSIDE the library!", pAddress);
        Zeus::ConsoleLog("Scan aborted. Address likely belongs to Metamod or another proxy.");
        return "FAILURE_METAMOD_PROXY";
    }

    size_t uRelativeOffset = uTarget - uBase;
    unsigned char* pCode = reinterpret_cast<unsigned char*>(pAddress);
    unsigned char* pValidationBase = reinterpret_cast<unsigned char*>(pLibraryBase);

    // 2. Dynamic Dictionary Lookup (Zero Hardcoding)
    for (const auto& pair : m_mapPristineMirrors)
    {
        if (pair.second.pBaseAddress == pLibraryBase && uRelativeOffset < pair.second.vecMemory.size())
        {
            // Route the byte reader and the validator to the untouched mirror
            pCode = const_cast<unsigned char*>(&pair.second.vecMemory[uRelativeOffset]);
            pValidationBase = const_cast<unsigned char*>(pair.second.vecMemory.data());
            break;
        }
    }

    if (uRelativeOffset + 4 <= uLibrarySize &&
        pCode[0] == 0x00 && pCode[1] == 0x00 && pCode[2] == 0x00 && pCode[3] == 0x00)
    {
        Zeus::ConsoleLog("FATAL: Target address {:p} points to zero-filled memory!", pAddress);
        return "FAILURE_ZERO_MEMORY";
    }

    std::string strIdaSig = "";
    int iOffset = 0;
    char szHex[16];

    #ifdef ZEUS_DEBUG
    if (pCode[0] == 0xE9)
    {
        Zeus::ConsoleLog("[Debug] CRITICAL WARNING: Mirror failed or function is already HOOKED!");
        Zeus::ConsoleLog("[Debug] The first 5 bytes are a JMP (E9). Signature will be corrupt.");
    }
    #endif

    // 3. Generate the pure IDA signature
    while (iOffset < 512 && (uRelativeOffset + static_cast<size_t>(iOffset)) < uLibrarySize)
    {
        int iLen = this->GetInstructionLength(&pCode[iOffset]);
        if (iLen <= 0)
        {
            break;
        }

        unsigned char iOpcode = pCode[iOffset];
        bool bWildcarded = false;

        // Wildcard Relative Calls and Jumps
        if (iOpcode == 0xE8 || iOpcode == 0xE9)
        {
            snprintf(szHex, sizeof(szHex), "%02X ", iOpcode);
            strIdaSig += szHex;
            snprintf(szHex, sizeof(szHex), "\\x%02X", iOpcode);
            strOutJson += szHex;

            strIdaSig += "? ? ? ? ";
            strOutJson += "\\x2A\\x2A\\x2A\\x2A";
            bWildcarded = true;
        }
        // Wildcard Conditional Jumps (0x0F prefix)
        else if (iOpcode == 0x0F && iLen >= 2)
        {
            unsigned char iSecondByte = pCode[iOffset + 1];

            if (iSecondByte >= 0x80 && iSecondByte <= 0x8F)
            {
                snprintf(szHex, sizeof(szHex), "0F %02X ", iSecondByte);
                strIdaSig += szHex;
                snprintf(szHex, sizeof(szHex), "\\x0F\\x%02X", iSecondByte);
                strOutJson += szHex;

                strIdaSig += "? ? ? ? ";
                strOutJson += "\\x2A\\x2A\\x2A\\x2A";
                bWildcarded = true;
            }
        }

        // Exact match for standard instructions
        if (!bWildcarded)
        {
            if (iLen >= 5)
            {
                int iOpBytes = (iOpcode == 0x0F) ? 2 : 1;

                for (int j = 0; j < iOpBytes; j++)
                {
                    snprintf(szHex, sizeof(szHex), "%02X ", pCode[iOffset + j]);
                    strIdaSig += szHex;
                    snprintf(szHex, sizeof(szHex), "\\x%02X", pCode[iOffset + j]);
                    strOutJson += szHex;
                }

                for (int j = 0; j < (iLen - iOpBytes); j++)
                {
                    strIdaSig += "? ";
                    strOutJson += "\\x2A";
                }
            }
            else
            {
                for (int j = 0; j < iLen; j++)
                {
                    snprintf(szHex, sizeof(szHex), "%02X ", pCode[iOffset + j]);
                    strIdaSig += szHex;
                    snprintf(szHex, sizeof(szHex), "\\x%02X", pCode[iOffset + j]);
                    strOutJson += szHex;
                }
            }
        }

        iOffset += iLen;

        std::string strCleanIda = strIdaSig;
        if (!strCleanIda.empty() && strCleanIda.back() == ' ')
        {
            strCleanIda.pop_back();
        }

        // Validate uniqueness against the SAFE buffer (Mirror or Live)
        std::vector<void*> vecMatches = ZeusMemory::FindAllPatternMatches(
            pValidationBase, uLibrarySize, strOutJson);

        if (vecMatches.size() == 1)
        {
            return strCleanIda;
        }

        unsigned char iLastByte = pCode[iOffset - iLen];
        if (iLastByte == 0xC2 || iLastByte == 0xC3 || iLastByte == 0xCB)
        {
            break;
        }
    }

    return "FAILURE_NOT_UNIQUE";
}

std::string ZeusFunctionManager::DescribeAddress(void* pAddress)
{
    if (pAddress == nullptr)
    {
        return "";
    }

    #ifdef ZEUS_IS_WINDOWS
    // Safety check to ensure we aren't scanning outside allocated process memory
    if (IsBadReadPtr(pAddress, 1))
    {
        return "";
    }
    #endif

    // The new BFS engine internally resolves both engine and mod boundaries, 
    // so we no longer need to pass the library string here.
    std::vector<int> vecDistances = this->GetSigilDistances(pAddress);

    if (vecDistances.empty())
    {
        return "";
    }

    // Convert the hop-count array into the compressed Okapi-style string
    return this->EncodeDistances(vecDistances);
}

std::string ZeusFunctionManager::GetSigilIdentifier(void* pAddress)
{
    // It's the exact same string now. No more fake conversions.
    return this->DescribeAddress(pAddress);
}

struct ZeusRawGlobalHit
{
    uintptr_t uGlobalAddr;
    size_t uInstOffsetInFunc;
    size_t uTriggerOffsetInFunc;
    size_t uNibbleInsertPos;
    size_t uTokenIdx;
    int iAccessKind;
    int iSlotOrdinal;
    bool bWithinCap;

    ZeusRawGlobalHit() :
        uGlobalAddr(0),
        uInstOffsetInFunc(0),
        uTriggerOffsetInFunc(0),
        uNibbleInsertPos(0),
        uTokenIdx(0),
        iAccessKind(GlobalAccess_None),
        iSlotOrdinal(0),
        bWithinCap(true)
    {}
};

static void AnalyzeMirrorFunction(
    ZeusFunctionManager* pMgr,
    const ZeusMirror& stMirror,
    size_t uFuncStartOff,
    size_t uEmitStartOff,
    bool bCollectGlobals,
    std::vector<int>& vecOutNibbles,
    std::vector<int>* pvecOutFullTokens,
    size_t* puOutCappedTokenCount,
    std::vector<ZeusRawGlobalHit>* pvecOutGlobals,
    std::vector<uint16_t>* pvecOutTokenInstOffsets = nullptr);

static std::vector<int> BuildGlobalVarSigilNibbles(
    const std::vector<int>& vecFullTokens,
    size_t uPrefixTokens,
    const ZeusRawGlobalHit& stHit)
{
    std::vector<int> vecResult;
    size_t uCap = std::min(uPrefixTokens, vecFullTokens.size());
    vecResult.reserve(uCap * 3 + 5);

    if (stHit.uTokenIdx <= uCap)
    {
        PackSigilTokensToNibbles(vecFullTokens, 0, stHit.uTokenIdx, vecResult);
        vecResult.push_back(10);
        vecResult.push_back(stHit.iAccessKind & 0x0F);
        vecResult.push_back(stHit.iSlotOrdinal & 0x0F);
        PackSigilTokensToNibbles(vecFullTokens, stHit.uTokenIdx, uCap, vecResult);
    }
    else
    {
        size_t uExtra = stHit.uTokenIdx - uCap;
        if (uExtra > 255)
        {
            uExtra = 255;
        }
        PackSigilTokensToNibbles(vecFullTokens, 0, uCap, vecResult);
        vecResult.push_back(11);
        vecResult.push_back(stHit.iAccessKind & 0x0F);
        vecResult.push_back(static_cast<int>(uExtra & 0x0Fu));
        vecResult.push_back(static_cast<int>((uExtra >> 4) & 0x0Fu));
        vecResult.push_back(stHit.iSlotOrdinal & 0x0F);
    }

    return vecResult;
}

static uintptr_t ExtractGlobalFromFunction(
    ZeusFunctionManager* pMgr,
    const ZeusMirror& stMirror,
    size_t uFuncStartOff,
    const ZeusDecodedSigil& stDesc)
{
    std::vector<int> vecCandNibbles;
    std::vector<int> vecCandFullTokens;
    size_t uCandCappedTokens = 0;
    std::vector<ZeusRawGlobalHit> vecCandGlobals;

    AnalyzeMirrorFunction(
        pMgr,
        stMirror,
        uFuncStartOff,
        uFuncStartOff,
        true,
        vecCandNibbles,
        &vecCandFullTokens,
        &uCandCappedTokens,
        &vecCandGlobals);

    if (vecCandGlobals.empty())
    {
        return 0;
    }

    // 1. Exact same-build prefix match: token index, access kind, and slot ordinal match identically
    if (!stDesc.vecTokens.empty() &&
        vecCandFullTokens.size() >= stDesc.vecTokens.size() &&
        std::memcmp(vecCandFullTokens.data(), stDesc.vecTokens.data(), stDesc.vecTokens.size() * sizeof(int)) == 0)
    {
        for (const ZeusRawGlobalHit& stHit : vecCandGlobals)
        {
            if (stHit.uTokenIdx == stDesc.uMarkerTokenIdx &&
                stHit.iAccessKind == stDesc.iTargetAccessKind &&
                stHit.iSlotOrdinal == stDesc.iTargetSlotOrdinal)
            {
                return stHit.uGlobalAddr;
            }
        }
    }

    // 2. Cross-OS / Cross-Build Hirschberg Split-Point Alignment (.dll <-> .so)
    const std::vector<int>& vecTargetTokens = stDesc.vecTokens;
    size_t uM = vecTargetTokens.size();
    size_t uAlignN = stDesc.bIsExtendedMarker
        ? std::min(vecCandFullTokens.size(), uM)
        : std::min(vecCandFullTokens.size(), uM + 8);

    size_t uTargetSplit = stDesc.bIsExtendedMarker ? uM : std::min(stDesc.uMarkerTokenIdx, uM);
    size_t uExtraAfterCap = (stDesc.bIsExtendedMarker && stDesc.uMarkerTokenIdx > uM)
        ? (stDesc.uMarkerTokenIdx - uM)
        : 0;

    std::vector<std::vector<int>> vecDpPrefix(uM + 1, std::vector<int>(uAlignN + 1, 0));
    for (size_t a = 1; a <= uM; a++)
    {
        int iWeightA = GetSigilTokenWeight(vecTargetTokens[a - 1]);
        for (size_t b = 1; b <= uAlignN; b++)
        {
            int iBest = std::max(vecDpPrefix[a - 1][b], vecDpPrefix[a][b - 1]);
            if (AreSigilTokensCompatible(vecTargetTokens[a - 1], vecCandFullTokens[b - 1]))
            {
                iBest = std::max(iBest, vecDpPrefix[a - 1][b - 1] + iWeightA);
            }
            vecDpPrefix[a][b] = iBest;
        }
    }

    std::vector<std::vector<int>> vecDpSuffix(uM + 1, std::vector<int>(uAlignN + 1, 0));
    for (size_t a = uM; a > 0; a--)
    {
        int iWeightA = GetSigilTokenWeight(vecTargetTokens[a - 1]);
        for (size_t b = uAlignN; b > 0; b--)
        {
            int iBest = std::max(vecDpSuffix[a][b - 1], vecDpSuffix[a - 1][b]);
            if (AreSigilTokensCompatible(vecTargetTokens[a - 1], vecCandFullTokens[b - 1]))
            {
                iBest = std::max(iBest, vecDpSuffix[a][b] + iWeightA);
            }
            vecDpSuffix[a - 1][b - 1] = iBest;
        }
    }

    int iMaxSplitWeight = 0;
    size_t uBestSplitB = 0;
    for (size_t b = 0; b <= uAlignN; b++)
    {
        int iSplitW = vecDpPrefix[uTargetSplit][b] + vecDpSuffix[uTargetSplit][b];
        if (iSplitW > iMaxSplitWeight)
        {
            iMaxSplitWeight = iSplitW;
            uBestSplitB = b;
        }
    }

    size_t uProjectedTokenIdx = uBestSplitB + uExtraAfterCap;
    float flBestScore = -1000.0f;
    uintptr_t uBestGlobalAddr = 0;

    auto IsWriteKind = [](int iKind) -> bool
        {
            return (iKind == GlobalAccess_WriteCallRet ||
                iKind == GlobalAccess_WriteImm ||
                iKind == GlobalAccess_Write);
        };

    for (const ZeusRawGlobalHit& stHit : vecCandGlobals)
    {
        size_t uClampedB = std::min(stHit.uTokenIdx, uAlignN);
        int iSplitW = vecDpPrefix[uTargetSplit][uClampedB] + vecDpSuffix[uTargetSplit][uClampedB];
        float flAlignRatio = (iMaxSplitWeight > 0)
            ? (static_cast<float>(iSplitW) / static_cast<float>(iMaxSplitWeight))
            : 1.0f;

        if (!stDesc.bIsExtendedMarker && iMaxSplitWeight >= 6 && flAlignRatio < 0.72f)
        {
            continue;
        }

        float flScore = flAlignRatio * 100.0f;
        int iTokenDist = std::abs(static_cast<int>(stHit.uTokenIdx) - static_cast<int>(uProjectedTokenIdx));
        flScore -= static_cast<float>(iTokenDist) * 3.0f;

        if (stHit.iAccessKind == stDesc.iTargetAccessKind)
        {
            flScore += 28.0f;
        }
        else if (IsWriteKind(stHit.iAccessKind) && IsWriteKind(stDesc.iTargetAccessKind))
        {
            flScore += 14.0f;
        }
        else if (IsWriteKind(stHit.iAccessKind) != IsWriteKind(stDesc.iTargetAccessKind))
        {
            flScore -= 18.0f;
        }

        // Immediate preceding token compatibility bonus (e.g. CALL -> WriteCallRet)
        if (uTargetSplit > 0 && stHit.uTokenIdx > 0 && stHit.uTokenIdx <= vecCandFullTokens.size())
        {
            int iPrevTargetTok = vecTargetTokens[uTargetSplit - 1];
            int iPrevCandTok = vecCandFullTokens[stHit.uTokenIdx - 1];
            if (AreSigilTokensCompatible(iPrevTargetTok, iPrevCandTok))
            {
                flScore += 12.0f;
            }
        }

        int iOrdDiff = std::abs(stHit.iSlotOrdinal - stDesc.iTargetSlotOrdinal);
        flScore += std::max(0.0f, 5.0f - static_cast<float>(iOrdDiff) * 2.0f);

        if (flScore > flBestScore)
        {
            flBestScore = flScore;
            uBestGlobalAddr = stHit.uGlobalAddr;
        }
    }

    return uBestGlobalAddr;
}

bool ZeusFunctionManager::IsGlobalVarSigil(const std::string& strSigil) const
{
    std::string strClean;
    intptr_t iInlineOff = 0;
    bool bHasInlineOff = false;
    ZeusMemory::SplitInlineSigilOffset(strSigil, strClean, iInlineOff, bHasInlineOff);

    ZeusDecodedSigil stDesc;
    return DecodeSigilDescriptor(strClean, stDesc) && stDesc.bExtractsGlobal;
}

#include "ZeusSigilV3.h"

struct ZeusCachedSigilEntry
{
    void* pLiveAddr;
    size_t uFuncStartOff;
    std::vector<int> vecTokens;
    std::vector<uint16_t> vecTokenInstOffsets;
    int iRetSlots;
};

struct ZeusLibraryCache
{
    void* pBase = nullptr;
    size_t uSize = 0;
    std::vector<ZeusExecRange> vecExecRanges;
    std::vector<ZeusCachedSigilEntry> vecEntries;
    std::unordered_map<int, std::vector<size_t>> mapByFirstToken;
    std::unordered_map<void*, size_t> mapByLiveAddr;

    mutable ZeusSigilV3::Extractor v3;
    std::vector<size_t> vecV3ActiveIndices;
    std::unordered_map<std::vector<uint32_t>, std::vector<size_t>, ZeusSigilV3::FeatureSetHash> rgV3ByTier[ZeusSigilV3::TIER_COUNT];
    std::unordered_map<uint32_t, std::vector<size_t>> mapV3Inv;
    std::unordered_map<uint32_t, double> mapV3IdfWeight;
};

static std::unordered_map<std::string, ZeusLibraryCache> s_mapSigilCaches;

static void ZeusInvalidateSigilLibraryCache(const std::string& strLibrary)
{
    s_mapSigilCaches.erase(strLibrary);
}

static const ZeusLibraryCache& EnsureSigilLibraryCache(
    ZeusFunctionManager* pMgr,
    const std::string& strLibrary,
    void* pBase,
    size_t uScanSize,
    unsigned char* pScanBase,
    const ZeusMirror* pMirrorOrNull)
{
    auto itCache = s_mapSigilCaches.find(strLibrary);
    if (itCache != s_mapSigilCaches.end() &&
        itCache->second.pBase == pBase &&
        itCache->second.uSize == uScanSize)
    {
        if (pMirrorOrNull != nullptr)
        {
            itCache->second.v3.SetMirror(pMirrorOrNull);
        }
        return itCache->second;
    }

    ZeusMirror stFallbackMirror;
    const ZeusMirror* pActiveMirror = pMirrorOrNull;
    if (pActiveMirror == nullptr || pActiveMirror->vecMemory.empty())
    {
        stFallbackMirror.pBaseAddress = pBase;
        stFallbackMirror.uSize = uScanSize;
        stFallbackMirror.uLoadBias = reinterpret_cast<uintptr_t>(pBase);
        stFallbackMirror.vecMemory.assign(pScanBase, pScanBase + uScanSize);
        size_t uDummyGive = static_cast<size_t>(-1);
        ZeusParsePe32MirrorMetadata(stFallbackMirror, uDummyGive);
        if (stFallbackMirror.vecExecRanges.empty())
        {
            stFallbackMirror.vecExecRanges.push_back({ 0, uScanSize });
        }
        pActiveMirror = &stFallbackMirror;
    }

    const std::vector<ZeusExecRange>& vecScanRanges = !pActiveMirror->vecCodeRanges.empty()
        ? pActiveMirror->vecCodeRanges
        : pActiveMirror->vecExecRanges;

    auto IsExecutableOffset = [&](size_t uOff) -> bool
        {
            for (const ZeusExecRange& stRange : vecScanRanges)
            {
                if (uOff >= stRange.uStart && (uOff + 16) < stRange.uEnd)
                {
                    return true;
                }
            }
            return false;
        };

    auto ResolveThunkSafe = [&](size_t uStartOff, size_t& uOutResolvedOff) -> void*
        {
            size_t uCurOff = uStartOff;
            for (int iHop = 0; iHop < 8; iHop++)
            {
                if (!IsExecutableOffset(uCurOff) || pScanBase[uCurOff] != 0xE9)
                {
                    break;
                }
                int32_t iRel = ZeusReadI32LE(&pScanBase[uCurOff + 1]);
                int64_t iNextOff = static_cast<int64_t>(uCurOff) + 5 + static_cast<int64_t>(iRel);
                if (iNextOff < 0 || static_cast<size_t>(iNextOff) == uCurOff)
                {
                    break;
                }
                size_t uNextOff = static_cast<size_t>(iNextOff);
                if (!IsExecutableOffset(uNextOff))
                {
                    break;
                }
                uCurOff = uNextOff;
            }
            uOutResolvedOff = uCurOff;
            return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(pBase) + uCurOff);
        };

    ZeusLibraryCache stNewCache;
    stNewCache.pBase = pBase;
    stNewCache.uSize = uScanSize;
    stNewCache.vecExecRanges = vecScanRanges;
    stNewCache.vecEntries.reserve(8192);

    std::unordered_set<size_t> setVisitedOffsets;
    std::unordered_set<void*> setResolvedAddrs;
    std::vector<size_t> vecDiscoveredCalls;
    std::vector<int> vecDummyNibbles;

    auto IndexOffset = [&](size_t uOff, bool bCollectCalls)
        {
            if (uOff >= 4 &&
                pScanBase[uOff - 4] == 0xF3 && pScanBase[uOff - 3] == 0x0F &&
                pScanBase[uOff - 2] == 0x1E && pScanBase[uOff - 1] == 0xFB)
            {
                uOff -= 4;
            }

            if (!IsExecutableOffset(uOff) ||
                IsMsvcEhUnwindStub(pScanBase, uOff, uScanSize) ||
                IsElfPltStub(pScanBase, uOff, uScanSize) ||
                !setVisitedOffsets.insert(uOff).second)
            {
                return;
            }

            if (bCollectCalls)
            {
                size_t uWalk = uOff;
                size_t uMaxBr = uOff;
                for (int iStep = 0; iStep < 256 && IsExecutableOffset(uWalk); iStep++)
                {
                    unsigned char uByte = pScanBase[uWalk];
                    if (uByte == 0xCC)
                    {
                        break;
                    }
                    if ((uByte == 0xC3 || uByte == 0xC2 || uByte == 0xCB) && uWalk >= uMaxBr)
                    {
                        break;
                    }

                    int iStepLen = pMgr->GetInstructionLength(&pScanBase[uWalk]);
                    if (uByte >= 0x70 && uByte <= 0x7F && iStepLen == 2)
                    {
                        int8_t iR8 = static_cast<int8_t>(pScanBase[uWalk + 1]);
                        if (iR8 > 0)
                        {
                            uMaxBr = std::max(uMaxBr, uWalk + 2 + static_cast<size_t>(iR8));
                        }
                    }
                    else if (uByte == 0xEB && iStepLen == 2)
                    {
                        int8_t iR8 = static_cast<int8_t>(pScanBase[uWalk + 1]);
                        if (iR8 > 0)
                        {
                            uMaxBr = std::max(uMaxBr, uWalk + 2 + static_cast<size_t>(iR8));
                        }
                        else if (uWalk >= uMaxBr)
                        {
                            break;
                        }
                    }
                    else if (uByte == 0x0F && iStepLen == 6 && pScanBase[uWalk + 1] >= 0x80 && pScanBase[uWalk + 1] <= 0x8F)
                    {
                        int32_t iR32 = ZeusReadI32LE(&pScanBase[uWalk + 2]);
                        if (iR32 > 0 && iR32 <= 2048)
                        {
                            uMaxBr = std::max(uMaxBr, uWalk + 6 + static_cast<size_t>(iR32));
                        }
                    }
                    else if (uByte == 0xE8 && iStepLen == 5)
                    {
                        if (pActiveMirror->mapImportRefs.find(uWalk + 1) == pActiveMirror->mapImportRefs.end())
                        {
                            int32_t iRel = ZeusReadI32LE(&pScanBase[uWalk + 1]);
                            int64_t iDest = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel);
                            if (iRel != 0 && iRel != -4 && iDest >= 0 && IsExecutableOffset(static_cast<size_t>(iDest)))
                            {
                                vecDiscoveredCalls.push_back(static_cast<size_t>(iDest));
                            }
                        }
                    }

                    uWalk += static_cast<size_t>(iStepLen);
                }
            }

            size_t uResolvedOff = uOff;
            void* pResolved = ResolveThunkSafe(uOff, uResolvedOff);
            if (IsMsvcEhUnwindStub(pScanBase, uResolvedOff, uScanSize) ||
                IsElfPltStub(pScanBase, uResolvedOff, uScanSize) ||
                setResolvedAddrs.find(pResolved) != setResolvedAddrs.end())
            {
                return;
            }

            ZeusCachedSigilEntry stEntry;
            stEntry.pLiveAddr = pResolved;
            stEntry.uFuncStartOff = uResolvedOff;
            AnalyzeMirrorFunction(
                pMgr,
                *pActiveMirror,
                uResolvedOff,
                uResolvedOff,
                false,
                vecDummyNibbles,
                &stEntry.vecTokens,
                nullptr,
                nullptr,
                &stEntry.vecTokenInstOffsets);

            if (stEntry.vecTokens.empty())
            {
                return;
            }

            setResolvedAddrs.insert(pResolved);
            stEntry.iRetSlots = ((stEntry.vecTokens.back() >> 8) == 9)
                ? (stEntry.vecTokens.back() & 0x0F)
                : -1;

            size_t uEntryIdx = stNewCache.vecEntries.size();
            int iFirstTok = stEntry.vecTokens[0];
            stNewCache.mapByLiveAddr[pResolved] = uEntryIdx;
            stNewCache.vecEntries.push_back(std::move(stEntry));
            stNewCache.mapByFirstToken[iFirstTok].push_back(uEntryIdx);
        };

    auto IsInsideActiveStream = [&](size_t uFuncStartOff, size_t uCandOff) -> bool
        {
            if (uCandOff <= uFuncStartOff || (uCandOff - uFuncStartOff) > 2048)
            {
                return false;
            }

            size_t uWalk = uFuncStartOff;
            size_t uMaxBranch = uFuncStartOff;
            uint8_t uLastNonNopOp = 0;

            while (uWalk < uCandOff)
            {
                uint8_t uOp = pScanBase[uWalk];
                if (uOp == 0xCC)
                {
                    return false;
                }

                // Multi-byte 0x90 alignment padding after a noreturn call on a 16-byte function boundary
                if (uOp == 0x90 && (uWalk + 1) == uCandOff && (uCandOff % 16) == 0 &&
                    uWalk > uFuncStartOff && pScanBase[uWalk - 1] == 0x90 && uLastNonNopOp == 0xE8)
                {
                    return false;
                }

                int iStepLen = pMgr->GetInstructionLength(&pScanBase[uWalk]);
                if (iStepLen <= 0)
                {
                    return false;
                }

                if (uWalk + static_cast<size_t>(iStepLen) > uCandOff)
                {
                    return true;
                }

                if (uOp != 0x90)
                {
                    uLastNonNopOp = uOp;
                }

                if (uOp >= 0x70 && uOp <= 0x7F && iStepLen == 2)
                {
                    int8_t iRel8 = static_cast<int8_t>(pScanBase[uWalk + 1]);
                    if (iRel8 > 0)
                    {
                        uMaxBranch = std::max(uMaxBranch, uWalk + 2 + static_cast<size_t>(iRel8));
                    }
                }
                else if (uOp == 0xEB && iStepLen == 2)
                {
                    int8_t iRel8 = static_cast<int8_t>(pScanBase[uWalk + 1]);
                    if (iRel8 > 0)
                    {
                        uMaxBranch = std::max(uMaxBranch, uWalk + 2 + static_cast<size_t>(iRel8));
                    }
                    else if (uWalk >= uMaxBranch)
                    {
                        return false;
                    }
                }
                else if (uOp == 0x0F && iStepLen == 6 && pScanBase[uWalk + 1] >= 0x80 && pScanBase[uWalk + 1] <= 0x8F)
                {
                    int32_t iRel32 = ZeusReadI32LE(&pScanBase[uWalk + 2]);
                    int32_t iJccCap = IsTopFramePrologue(pScanBase, uScanSize, uCandOff) ? 1024 : 2048;
                    if (iRel32 > 0 && iRel32 <= iJccCap)
                    {
                        uMaxBranch = std::max(uMaxBranch, uWalk + 6 + static_cast<size_t>(iRel32));
                    }
                }
                else if (uOp == 0xE9 && iStepLen == 5)
                {
                    int32_t iRel32 = ZeusReadI32LE(&pScanBase[uWalk + 1]);
                    int64_t iDest = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel32);
                    if (iRel32 > 0 && iRel32 <= 1024 && iDest >= 0 &&
                        (static_cast<size_t>(iDest) % 16) != 0 &&
                        !IsTopFramePrologue(pScanBase, uScanSize, static_cast<size_t>(iDest)))
                    {
                        uMaxBranch = std::max(uMaxBranch, static_cast<size_t>(iDest));
                    }
                    else if (uWalk >= uMaxBranch)
                    {
                        return false;
                    }
                }
                else if (uOp == 0xFF && iStepLen >= 2 && ((pScanBase[uWalk + 1] >> 3) & 7) == 4)
                {
                    if (uWalk >= uMaxBranch)
                    {
                        return false;
                    }
                }
                else if ((uOp == 0xCD && iStepLen == 2 && pScanBase[uWalk + 1] == 0x29) ||
                    (uOp == 0x0F && iStepLen == 2 && pScanBase[uWalk + 1] == 0x0B))
                {
                    if (uWalk >= uMaxBranch)
                    {
                        return false;
                    }
                }
                else if ((uOp == 0xC3 || uOp == 0xCB) ||
                    (uOp == 0xC2 && iStepLen == 3 && pScanBase[uWalk + 2] == 0x00 && (pScanBase[uWalk + 1] % 4 == 0)))
                {
                    if (uWalk >= uMaxBranch)
                    {
                        return false;
                    }
                }

                uWalk += static_cast<size_t>(iStepLen);
            }

            return (uWalk == uCandOff);
        };

    // Pass 1: Standard prologues strictly inside executable code sections
    for (const ZeusExecRange& stRange : vecScanRanges)
    {
        size_t uLastAcceptedOff = static_cast<size_t>(-1);
        for (size_t i = stRange.uStart; i + 16 < stRange.uEnd; i++)
        {
            bool bIsEntry = pMgr->IsFunctionEntryPoint(pScanBase, stRange.uEnd, i);
            if (!bIsEntry && pActiveMirror->bIsLinuxElf && (i % 16) == 0 && i >= 4 &&
                pScanBase[i] != 0x00 && pScanBase[i] != 0xCC &&
                pScanBase[i] != 0x90 && pScanBase[i] != 0xE9 &&
                GetAlignmentNopLength(pMgr, pScanBase, uScanSize, i) == 0 &&
                pScanBase[i - 1] == 0x00 &&
                (pScanBase[i - 2] == 0x26 || pScanBase[i - 2] == 0x27 || pScanBase[i - 2] == 0x00))
            {
                bIsEntry = true;
            }

            if (bIsEntry)
            {
                if (uLastAcceptedOff != static_cast<size_t>(-1) && IsInsideActiveStream(uLastAcceptedOff, i))
                {
                    continue;
                }
                uLastAcceptedOff = i;
                IndexOffset(i, true);
            }
        }
    }

    // Pass 2: Unpadded FPO functions reached via verified E8 calls
    std::vector<size_t> vecInitialCalls = std::move(vecDiscoveredCalls);
    vecDiscoveredCalls.clear();
    for (size_t uCallOff : vecInitialCalls)
    {
        IndexOffset(uCallOff, false);
    }

    // Pass 3: Exported PE functions, ELF .dynsym/.symtab/.eh_frame_hdr functions, and relocated C++ vtable methods
    for (size_t uSymOff : pActiveMirror->vecSymbolFuncOffsets)
    {
        if (IsExecutableOffset(uSymOff))
        {
            IndexOffset(uSymOff, true);
        }
    }

    if (!pActiveMirror->setRelocOffsets.empty())
    {
        uint32_t uLiveBase32 = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(pBase));
        std::unordered_set<size_t> setJumpTableSlots;
        for (const ZeusExecRange& stRange : vecScanRanges)
        {
            for (size_t uPos = stRange.uStart; uPos + 7 < stRange.uEnd; uPos++)
            {
                if (pScanBase[uPos] == 0xFF && pScanBase[uPos + 1] == 0x24 && (pScanBase[uPos + 2] & 0xC7) == 0x85)
                {
                    uint32_t uJtAddr = ZeusReadU32LE(&pScanBase[uPos + 3]);
                    if (uJtAddr >= uLiveBase32 && (uJtAddr - uLiveBase32) < uScanSize)
                    {
                        size_t uJtOff = static_cast<size_t>(uJtAddr - uLiveBase32);
                        for (size_t k = 0; k < 512; k++)
                        {
                            size_t uSlotOff = uJtOff + k * 4;
                            if (pActiveMirror->setRelocOffsets.find(uSlotOff) == pActiveMirror->setRelocOffsets.end())
                            {
                                break;
                            }
                            setJumpTableSlots.insert(uSlotOff);
                        }
                    }
                }
            }
        }

        std::vector<size_t> vecSortedRelocs(
            pActiveMirror->setRelocOffsets.begin(),
            pActiveMirror->setRelocOffsets.end());
        std::sort(vecSortedRelocs.begin(), vecSortedRelocs.end());

        for (size_t uRoff : vecSortedRelocs)
        {
            if (pActiveMirror->IsCodeOffset(uRoff) ||
                setJumpTableSlots.find(uRoff) != setJumpTableSlots.end() ||
                uRoff + 4 > uScanSize)
            {
                continue;
            }
            uint32_t uTargetAddr = ZeusReadU32LE(&pScanBase[uRoff]);
            if (uTargetAddr < uLiveBase32 || (uTargetAddr - uLiveBase32) >= uScanSize)
            {
                continue;
            }
            size_t uTargetOff = static_cast<size_t>(uTargetAddr - uLiveBase32);
            if (IsExecutableOffset(uTargetOff) &&
                ((uTargetOff & 0x0Fu) == 0 || IsTopFramePrologue(pScanBase, uScanSize, uTargetOff)) &&
                GetAlignmentNopLength(pMgr, pScanBase, uScanSize, uTargetOff) == 0)
            {
                IndexOffset(uTargetOff, true);
            }
        }
    }

    while (!vecDiscoveredCalls.empty())
    {
        std::vector<size_t> vecBatch = std::move(vecDiscoveredCalls);
        vecDiscoveredCalls.clear();
        for (size_t uCallOff : vecBatch)
        {
            IndexOffset(uCallOff, false);
        }
    }

    // Build Sigil v3 compiler-invariant feature-set index
    stNewCache.v3.SetMirror(pActiveMirror);
    std::unordered_set<size_t> setResolvedExports;
    for (size_t uExpOff : pActiveMirror->setExportedOffsets)
    {
        if (uExpOff < uScanSize)
        {
            size_t uResOff = uExpOff;
            ResolveThunkSafe(uExpOff, uResOff);
            setResolvedExports.insert(uResOff);
        }
    }

    std::vector<size_t> vecEntryOffs;
    vecEntryOffs.reserve(stNewCache.vecEntries.size());
    for (const ZeusCachedSigilEntry& stEnt : stNewCache.vecEntries)
    {
        stNewCache.v3.Own(pMgr, stEnt.uFuncStartOff);
        vecEntryOffs.push_back(stEnt.uFuncStartOff);
    }
    stNewCache.v3.BindEntries(pMgr, vecEntryOffs, setResolvedExports);

    stNewCache.vecV3ActiveIndices.reserve(stNewCache.vecEntries.size());
    for (size_t uIdx = 0; uIdx < stNewCache.vecEntries.size(); uIdx++)
    {
        if (!stNewCache.v3.IsSubchunk(stNewCache.vecEntries[uIdx].uFuncStartOff))
        {
            stNewCache.vecV3ActiveIndices.push_back(uIdx);
        }
    }

    for (size_t uIdx : stNewCache.vecV3ActiveIndices)
    {
        const ZeusCachedSigilEntry& stEnt = stNewCache.vecEntries[uIdx];
        const std::vector<uint32_t>& vecCf = stNewCache.v3.Canonical(pMgr, stEnt.uFuncStartOff);
        if (vecCf.empty())
        {
            continue;
        }
        for (int iTier = 0; iTier < ZeusSigilV3::TIER_COUNT; iTier++)
        {
            std::vector<uint32_t> vecTs = ZeusSigilV3::TierSet(vecCf, iTier);
            if (!vecTs.empty())
            {
                stNewCache.rgV3ByTier[iTier][vecTs].push_back(uIdx);
            }
        }
        for (uint32_t uFeat : vecCf)
        {
            stNewCache.mapV3Inv[uFeat].push_back(uIdx);
        }
    }

    double dNActive = static_cast<double>(std::max<size_t>(1u, stNewCache.vecV3ActiveIndices.size()));
    for (const auto& kvInv : stNewCache.mapV3Inv)
    {
        double dDf = static_cast<double>(std::max<size_t>(1u, kvInv.second.size()));
        double dBaseW = static_cast<double>(ZeusSigilV3::KindWeight(static_cast<int>(kvInv.first >> 16)));
        stNewCache.mapV3IdfWeight[kvInv.first] = dBaseW * (1.0 + 0.35 * std::log(dNActive / dDf));
    }

    auto pairInserted = s_mapSigilCaches.insert_or_assign(strLibrary, std::move(stNewCache));
    if (pMirrorOrNull != nullptr)
    {
        pairInserted.first->second.v3.SetMirror(pMirrorOrNull);
    }
    return pairInserted.first->second;
}

static std::string MakeV3FunctionSigil(
    ZeusFunctionManager* pMgr,
    const std::string& strLibrary,
    const ZeusMirror& stMirror,
    void* pExpectedFuncAddr,
    std::vector<int>& vecOutNibbles)
{
    vecOutNibbles.clear();
    if (pMgr == nullptr || pExpectedFuncAddr == nullptr || stMirror.vecMemory.empty())
    {
        return "";
    }

    const ZeusLibraryCache& stCache = EnsureSigilLibraryCache(
        pMgr,
        strLibrary,
        stMirror.pBaseAddress,
        stMirror.vecMemory.size(),
        const_cast<unsigned char*>(stMirror.vecMemory.data()),
        &stMirror);

    auto itByAddr = stCache.mapByLiveAddr.find(pExpectedFuncAddr);
    if (itByAddr == stCache.mapByLiveAddr.end())
    {
        return "";
    }

    size_t uFuncOff = stCache.vecEntries[itByAddr->second].uFuncStartOff;
    if (stCache.v3.IsSubchunk(uFuncOff))
    {
        return "";
    }

    const std::vector<uint32_t>& vecCf = stCache.v3.Canonical(pMgr, uFuncOff);
    if (vecCf.empty())
    {
        return "";
    }

    for (int iTier = 0; iTier < ZeusSigilV3::TIER_COUNT; iTier++)
    {
        std::vector<uint32_t> vecTs = ZeusSigilV3::TierSet(vecCf, iTier);
        if (vecTs.empty() || ZeusSigilV3::FeaturesWeight(vecTs) < ZeusSigilV3::MIN_WEIGHT[iTier])
        {
            continue;
        }
        auto itHits = stCache.rgV3ByTier[iTier].find(vecTs);
        if (itHits == stCache.rgV3ByTier[iTier].end() || itHits->second.size() != 1)
        {
            continue;
        }

        std::vector<int> vecCandNibbles;
        ZeusSigilV3::BuildNibbles(iTier, vecTs, {}, vecCandNibbles);
        std::string strCand = pMgr->EncodeDistances(vecCandNibbles);
        std::vector<void*> vecCheck = pMgr->FindAllSigils(strLibrary, strCand, false);
        if (vecCheck.size() == 1 && vecCheck[0] == pExpectedFuncAddr)
        {
            vecOutNibbles = std::move(vecCandNibbles);
            return strCand;
        }
    }

    // Caller-context tier for small helper functions whose own features collide
    std::vector<uint32_t> vecTsLast = ZeusSigilV3::TierSet(vecCf, ZeusSigilV3::TIER_COUNT - 1);
    if (!vecTsLast.empty())
    {
        std::vector<uint16_t> vecCtx = stCache.v3.CallerIdentitiesSet(pMgr, uFuncOff);
        if (vecCtx.size() > 4)
        {
            vecCtx.resize(4);
        }
        int iCtxW = ZeusSigilV3::FeaturesWeight(vecTsLast) + 3 * static_cast<int>(vecCtx.size());
        if (!vecCtx.empty() && iCtxW >= 6)
        {
            std::vector<int> vecCandNibbles;
            ZeusSigilV3::BuildNibbles(ZeusSigilV3::CTX_TIER, vecTsLast, vecCtx, vecCandNibbles);
            std::string strCand = pMgr->EncodeDistances(vecCandNibbles);
            std::vector<void*> vecCheck = pMgr->FindAllSigils(strLibrary, strCand, false);
            if (vecCheck.size() == 1 && vecCheck[0] == pExpectedFuncAddr)
            {
                vecOutNibbles = std::move(vecCandNibbles);
                return strCand;
            }
        }
    }

    return "";
}

std::vector<void*> ZeusFunctionManager::FindAllSigils(const std::string& strLibrary, const std::string& strSigil, bool bAllowFuzzy)
{
    std::vector<void*> vecLiveResults;
    void* pBase = nullptr;
    size_t uSize = 0;

    if (strSigil.empty() || !this->GetLibraryInfo(strLibrary, pBase, uSize) || pBase == nullptr || uSize <= 32)
    {
        return vecLiveResults;
    }

    this->CaptureLibraryMirror(strLibrary);

    std::string strCleanSigil;
    intptr_t iInlineOffset = 0;
    bool bHasInlineOffset = false;
    ZeusMemory::SplitInlineSigilOffset(strSigil, strCleanSigil, iInlineOffset, bHasInlineOffset);

    if (strCleanSigil.empty())
    {
        return vecLiveResults;
    }

    // '@symbol' lookup matching ResolveSigilTarget Step 1
    if (strCleanSigil.front() == '@')
    {
        void* pSymAddr = this->FindSignature(strLibrary, strSigil);
        if (pSymAddr != nullptr)
        {
            auto itMir = m_mapPristineMirrors.find(strLibrary);
            uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);
            uintptr_t uSym = reinterpret_cast<uintptr_t>(pSymAddr);
            bool bInExec = (uSym >= uLiveBase && (uSym - uLiveBase) < uSize &&
                (itMir == m_mapPristineMirrors.end() || itMir->second.IsExecOffset(uSym - uLiveBase)));
            vecLiveResults.push_back(bInExec ? this->ResolveThunk(pSymAddr) : pSymAddr);
        }
        return vecLiveResults;
    }

    // Support raw byte signatures (\x... or IDA hex) passed directly into Sigil lookups
    if (ZeusMemory::IsByteSignatureString(strCleanSigil))
    {
        std::vector<void*> vecRawSigMatches = this->FindAllSignatures(strLibrary, strCleanSigil);
        if (bHasInlineOffset)
        {
            for (void* pMatch : vecRawSigMatches)
            {
                void* pShifted = reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pMatch) + iInlineOffset);
                vecLiveResults.push_back(this->ResolveThunk(pShifted));
            }
        }
        else
        {
            std::vector<unsigned char> vecDummyBytes;
            std::vector<bool> vecWildcards;
            ZeusMemory::ParseByteSignaturePattern(strCleanSigil, vecDummyBytes, vecWildcards);

            std::unordered_set<void*> setUniqueResolved;
            for (void* pMatch : vecRawSigMatches)
            {
                void* pResolved = this->ResolveSmartSignature(strLibrary, pMatch, vecWildcards);
                if (pResolved != nullptr && setUniqueResolved.insert(pResolved).second)
                {
                    vecLiveResults.push_back(pResolved);
                }
            }
        }
        return vecLiveResults;
    }

    unsigned char* pScanBase = reinterpret_cast<unsigned char*>(pBase);
    size_t uScanSize = uSize;
    const ZeusMirror* pMirrorPtr = nullptr;

    auto itMirror = m_mapPristineMirrors.find(strLibrary);
    if (itMirror != m_mapPristineMirrors.end() && !itMirror->second.vecMemory.empty())
    {
        pMirrorPtr = &itMirror->second;
        pScanBase = itMirror->second.vecMemory.data();
        if (itMirror->second.vecMemory.size() < uScanSize)
        {
            uScanSize = itMirror->second.vecMemory.size();
        }
    }

    const ZeusLibraryCache& stCache = EnsureSigilLibraryCache(
        this,
        strLibrary,
        pBase,
        uScanSize,
        pScanBase,
        pMirrorPtr);
    const std::vector<ZeusCachedSigilEntry>& vecEntries = stCache.vecEntries;

    auto ApplyResultOffset = [&](void* pAddr, bool bIsGlobal) -> void*
        {
            if (pAddr == nullptr)
            {
                return nullptr;
            }
            if (bHasInlineOffset)
            {
                pAddr = reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pAddr) + iInlineOffset);
            }
            return bIsGlobal ? pAddr : this->ResolveThunk(pAddr);
        };

    // =========================================================================
    // SIGIL V3: COMPILER-INVARIANT CANONICAL FEATURE-SET RESOLUTION
    // =========================================================================
    ZeusSigilV3::DecodedSigil stV3Desc;
    if (ZeusSigilV3::Decode(strCleanSigil, stV3Desc))
    {
        if (stV3Desc.vecFeatures.empty())
        {
            return vecLiveResults;
        }

        int iTierIdx = std::min(stV3Desc.iTier, ZeusSigilV3::TIER_COUNT - 1);
        auto EmitEntryIndices = [&](const std::vector<size_t>& vecIndices)
            {
                std::unordered_set<void*> setSeen;
                for (size_t uIdx : vecIndices)
                {
                    void* pHit = ApplyResultOffset(vecEntries[uIdx].pLiveAddr, false);
                    if (pHit != nullptr && setSeen.insert(pHit).second)
                    {
                        vecLiveResults.push_back(pHit);
                    }
                }
            };

        // 1. Exact tier feature-set match (plus caller-context disambiguation when present)
        auto itExact = stCache.rgV3ByTier[iTierIdx].find(stV3Desc.vecFeatures);
        if (itExact != stCache.rgV3ByTier[iTierIdx].end() && !itExact->second.empty())
        {
            if (!stV3Desc.vecCtx.empty())
            {
                std::vector<size_t> vecCtxHits;
                for (size_t uIdx : itExact->second)
                {
                    std::vector<uint16_t> vecCallers = stCache.v3.CallerIdentitiesSet(this, vecEntries[uIdx].uFuncStartOff);
                    if (std::includes(vecCallers.begin(), vecCallers.end(), stV3Desc.vecCtx.begin(), stV3Desc.vecCtx.end()))
                    {
                        vecCtxHits.push_back(uIdx);
                    }
                }
                if (!vecCtxHits.empty())
                {
                    EmitEntryIndices(vecCtxHits);
                    return vecLiveResults;
                }
                if (!bAllowFuzzy)
                {
                    return vecLiveResults;
                }
            }
            else
            {
                EmitEntryIndices(itExact->second);
                return vecLiveResults;
            }
        }

        if (!bAllowFuzzy)
        {
            return vecLiveResults;
        }

        // 2. Lower-tier core-anchor exact match (survives struct offset shifts & helper changes)
        if (stV3Desc.vecCtx.empty())
        {
            for (int iLowT = 0; iLowT < iTierIdx; iLowT++)
            {
                std::vector<uint32_t> vecSub = ZeusSigilV3::TierSet(stV3Desc.vecFeatures, iLowT);
                if (ZeusSigilV3::FeaturesWeight(vecSub) >= 8)
                {
                    auto itLow = stCache.rgV3ByTier[iLowT].find(vecSub);
                    if (itLow != stCache.rgV3ByTier[iLowT].end() && itLow->second.size() == 1)
                    {
                        EmitEntryIndices(itLow->second);
                        return vecLiveResults;
                    }
                }
            }
        }

        // 3. Cross-build IDF-weighted canonical & expanded set similarity
        std::vector<size_t> vecCandIndices;
        for (uint32_t uFeat : stV3Desc.vecFeatures)
        {
            auto itInv = stCache.mapV3Inv.find(uFeat);
            if (itInv != stCache.mapV3Inv.end())
            {
                vecCandIndices.insert(vecCandIndices.end(), itInv->second.begin(), itInv->second.end());
            }
        }
        if (vecCandIndices.empty())
        {
            return vecLiveResults;
        }
        ZeusSigilV3::SortAndUnique(vecCandIndices);

        auto FeatIdfWeight = [&](uint32_t uFeat) -> double
            {
                auto itW = stCache.mapV3IdfWeight.find(uFeat);
                if (itW != stCache.mapV3IdfWeight.end())
                {
                    return itW->second;
                }
                return static_cast<double>(ZeusSigilV3::KindWeight(static_cast<int>(uFeat >> 16)));
            };

        auto ScoreSortedSets = [&](const std::vector<uint32_t>& vecA, const std::vector<uint32_t>& vecB, double dWeightA, int& iOutRawShared) -> double
            {
                iOutRawShared = 0;
                double dWeightB = 0.0;
                for (uint32_t uF : vecB)
                {
                    dWeightB += FeatIdfWeight(uF);
                }
                if (dWeightA + dWeightB <= 0.0)
                {
                    return 0.0;
                }

                double dInterIdf = 0.0;
                size_t a = 0, b = 0;
                while (a < vecA.size() && b < vecB.size())
                {
                    if (vecA[a] == vecB[b])
                    {
                        dInterIdf += FeatIdfWeight(vecA[a]);
                        iOutRawShared += ZeusSigilV3::KindWeight(static_cast<int>(vecA[a] >> 16));
                        a++;
                        b++;
                    }
                    else if (vecA[a] < vecB[b])
                    {
                        a++;
                    }
                    else
                    {
                        b++;
                    }
                }
                return (2.0 * dInterIdf) / (dWeightA + dWeightB);
            };

        double dWq = 0.0;
        for (uint32_t uF : stV3Desc.vecFeatures)
        {
            dWq += FeatIdfWeight(uF);
        }
        if (dWq <= 0.0)
        {
            return vecLiveResults;
        }

        struct ZeusV3ScoredHit
        {
            double dScore;
            int iRawShared;
            size_t uEntryIdx;
        };
        std::vector<ZeusV3ScoredHit> vecScored;

        for (size_t uIdx : vecCandIndices)
        {
            size_t uFOff = vecEntries[uIdx].uFuncStartOff;
            std::vector<uint32_t> vecCf = ZeusSigilV3::TierSet(stCache.v3.Canonical(this, uFOff), iTierIdx);
            if (vecCf.empty())
            {
                continue;
            }

            int iRawShared = 0;
            double dScore = ScoreSortedSets(stV3Desc.vecFeatures, vecCf, dWq, iRawShared);

            std::vector<uint32_t> vecEf = ZeusSigilV3::TierSet(stCache.v3.Expanded(this, uFOff), iTierIdx);
            if (vecEf.size() != vecCf.size())
            {
                int iRawShared2 = 0;
                double dScore2 = 0.95 * ScoreSortedSets(stV3Desc.vecFeatures, vecEf, dWq, iRawShared2);
                iRawShared = std::max(iRawShared, iRawShared2);
                if (dScore2 > dScore)
                {
                    dScore = dScore2;
                }
            }

            if (!stV3Desc.vecCtx.empty())
            {
                std::vector<uint16_t> vecCallers = stCache.v3.CallerIdentitiesSet(this, uFOff);
                bool bAnyCallerOverlap = false;
                size_t ca = 0, cb = 0;
                while (ca < stV3Desc.vecCtx.size() && cb < vecCallers.size())
                {
                    if (stV3Desc.vecCtx[ca] == vecCallers[cb])
                    {
                        bAnyCallerOverlap = true;
                        break;
                    }
                    else if (stV3Desc.vecCtx[ca] < vecCallers[cb]) ca++;
                    else cb++;
                }
                if (!bAnyCallerOverlap)
                {
                    continue;
                }
                dScore += 0.08;
            }

            if (dScore >= ZeusSigilV3::FUZZY_MIN_SCORE && iRawShared >= ZeusSigilV3::FUZZY_MIN_SHARED_WEIGHT)
            {
                vecScored.push_back({ dScore, iRawShared, uIdx });
            }
        }

        if (vecScored.empty())
        {
            return vecLiveResults;
        }

        std::sort(
            vecScored.begin(),
            vecScored.end(),
            [](const ZeusV3ScoredHit& a, const ZeusV3ScoredHit& b)
            {
                if (a.dScore != b.dScore) return a.dScore > b.dScore;
                if (a.iRawShared != b.iRawShared) return a.iRawShared > b.iRawShared;
                return a.uEntryIdx < b.uEntryIdx;
            });

        double dBestSc = vecScored[0].dScore;
        double dSecondSc = (vecScored.size() > 1) ? vecScored[1].dScore : 0.0;
        if ((dBestSc - dSecondSc) >= ZeusSigilV3::FUZZY_MIN_MARGIN)
        {
            EmitEntryIndices({ vecScored[0].uEntryIdx });
            return vecLiveResults;
        }

        std::vector<size_t> vecAmbiguous;
        vecAmbiguous.reserve(vecScored.size());
        for (const ZeusV3ScoredHit& stH : vecScored)
        {
            vecAmbiguous.push_back(stH.uEntryIdx);
        }
        EmitEntryIndices(vecAmbiguous);
        return vecLiveResults;
    }

    ZeusDecodedSigil stDesc;
    if (!DecodeSigilDescriptor(strCleanSigil, stDesc))
    {
        return vecLiveResults;
    }

    // =========================================================================
    // MODE A: GLOBAL VARIABLE EXTRACTION SIGIL (Embedded Tag 10 / 11)
    // =========================================================================
    if (stDesc.bExtractsGlobal && itMirror != m_mapPristineMirrors.end())
    {
        std::vector<const ZeusCachedSigilEntry*> vecMatchedFuncs;

        // 1. Exact enclosing function token-prefix match
        if (!stDesc.vecTokens.empty())
        {
            auto itBucket = stCache.mapByFirstToken.find(stDesc.vecTokens[0]);
            if (itBucket != stCache.mapByFirstToken.end())
            {
                size_t uTargetLen = stDesc.vecTokens.size();
                for (size_t uIdx : itBucket->second)
                {
                    const ZeusCachedSigilEntry& stEntry = vecEntries[uIdx];
                    if (stEntry.vecTokens.size() >= uTargetLen &&
                        std::memcmp(stEntry.vecTokens.data(), stDesc.vecTokens.data(), uTargetLen * sizeof(int)) == 0)
                    {
                        vecMatchedFuncs.push_back(&stEntry);
                    }
                }
            }
        }

        // 2. Cross-OS / Cross-Build Weighted Fuzzy Enclosing Function Match (.dll <-> .so)
        if (vecMatchedFuncs.empty() && bAllowFuzzy && !stDesc.vecTokens.empty())
        {
            size_t uTargetLen = stDesc.vecTokens.size();
            bool bCompleteFunc = ((stDesc.vecTokens.back() >> 8) == 9);
            int iTargetWeight = 0;
            for (int iTok : stDesc.vecTokens)
            {
                iTargetWeight += GetSigilTokenWeight(iTok);
            }

            if (iTargetWeight >= 8)
            {
                int iTargetAnchorW = GetSigilAnchorWeight(stDesc.vecTokens);
                int iReqAnchorW = (iTargetAnchorW >= 4) ? std::max(4, iTargetAnchorW / 2) : iTargetAnchorW;
                size_t uExtra = bCompleteFunc
                    ? std::max<size_t>(12u, uTargetLen / 2u)
                    : std::max<size_t>(10u, (uTargetLen * 2u) / 3u);

                float flBestScore = 0.0f;
                float flSecondScore = 0.0f;
                int iBestAnchorW = 0;
                const ZeusCachedSigilEntry* pBestEntry = nullptr;
                std::vector<const ZeusCachedSigilEntry*> vecFuzzyEntries;

                for (const ZeusCachedSigilEntry& stEntry : vecEntries)
                {
                    if (stEntry.vecTokens.empty())
                    {
                        continue;
                    }

                    if (!itMirror->second.bIsLinuxElf)
                    {
                        if (stDesc.iRetSlots >= 0 && stEntry.iRetSlots > 0 && stDesc.iRetSlots != stEntry.iRetSlots)
                        {
                            continue;
                        }
                    }
                    else
                    {
                        if (stDesc.iRetSlots > 0 && stEntry.iRetSlots > 0 && stDesc.iRetSlots != stEntry.iRetSlots)
                        {
                            continue;
                        }
                    }

                    size_t uWinLen = std::min(stEntry.vecTokens.size(), uTargetLen + uExtra);
                    size_t uNormLen = bCompleteFunc ? uWinLen : std::min(stEntry.vecTokens.size(), uTargetLen + (uExtra / 4u));

                    int iCandWeight = 0;
                    for (size_t k = 0; k < uNormLen; k++)
                    {
                        iCandWeight += GetSigilTokenWeight(stEntry.vecTokens[k]);
                    }
                    if (iCandWeight * 5 < iTargetWeight * 2)
                    {
                        continue;
                    }

                    int iWinWeight = iCandWeight;
                    for (size_t k = uNormLen; k < uWinLen; k++)
                    {
                        iWinWeight += GetSigilTokenWeight(stEntry.vecTokens[k]);
                    }
                    int iMaxPossibleDp = (iTargetWeight < iWinWeight) ? iTargetWeight : iWinWeight;
                    float flUpperBound = 0.60f * (static_cast<float>(iMaxPossibleDp) / static_cast<float>(iTargetWeight)) +
                        0.40f * ((2.0f * static_cast<float>(iMaxPossibleDp)) / static_cast<float>(iTargetWeight + iCandWeight));
                    if (flUpperBound <= flSecondScore && flUpperBound < 0.60f)
                    {
                        continue;
                    }

                    int iMatchedAnchorW = 0;
                    int iMatchedW = ComputeWeightedSigilLcs(stDesc.vecTokens, stEntry.vecTokens.data(), uWinLen, iMatchedAnchorW);
                    float flRecall = static_cast<float>(iMatchedW) / static_cast<float>(iTargetWeight);
                    float flDice = (2.0f * static_cast<float>(iMatchedW)) / static_cast<float>(iTargetWeight + iCandWeight);
                    float flScore = 0.60f * flRecall + 0.40f * flDice;

                    if (flScore > flBestScore)
                    {
                        flSecondScore = flBestScore;
                        flBestScore = flScore;
                        pBestEntry = &stEntry;
                        iBestAnchorW = iMatchedAnchorW;
                    }
                    else if (flScore > flSecondScore)
                    {
                        flSecondScore = flScore;
                    }

                    if (flScore >= 0.60f && iMatchedAnchorW >= iReqAnchorW)
                    {
                        vecFuzzyEntries.push_back(&stEntry);
                    }
                }

                if (pBestEntry != nullptr &&
                    flBestScore >= 0.60f &&
                    (flBestScore - flSecondScore) >= 0.08f &&
                    iBestAnchorW >= iReqAnchorW)
                {
                    vecMatchedFuncs.push_back(pBestEntry);
                }
                else if (vecFuzzyEntries.size() >= 2)
                {
                    vecMatchedFuncs = std::move(vecFuzzyEntries);
                }
            }
        }

        std::unordered_set<void*> setUniqueGlobals;
        for (const ZeusCachedSigilEntry* pFuncEntry : vecMatchedFuncs)
        {
            uintptr_t uGlobalAddr = ExtractGlobalFromFunction(
                this,
                itMirror->second,
                pFuncEntry->uFuncStartOff,
                stDesc);

            if (uGlobalAddr != 0)
            {
                void* pFinalGlobal = ApplyResultOffset(reinterpret_cast<void*>(uGlobalAddr), true);
                if (pFinalGlobal != nullptr && setUniqueGlobals.insert(pFinalGlobal).second)
                {
                    vecLiveResults.push_back(pFinalGlobal);
                }
            }
        }

        return vecLiveResults;
    }

    // =========================================================================
    // MODE B: FUNCTION & MID-FUNCTION SIGIL RESOLUTION
    // =========================================================================
    const std::vector<int>& vecTargetTokens = stDesc.vecTokens;
    size_t uTargetLen = vecTargetTokens.size();
    if (uTargetLen == 0)
    {
        return vecLiveResults;
    }

    bool bEndsInRet = ((vecTargetTokens.back() >> 8) == 9);
    bool bHasFwdBranch = false;
    for (int iTok : vecTargetTokens)
    {
        int iTg = iTok >> 8;
        if (iTg == 4 || iTg == 15)
        {
            bHasFwdBranch = true;
            break;
        }
    }
    bool bRequireExactStubLen = (uTargetLen <= 4 && bEndsInRet && !bHasFwdBranch);

    // 1. Exact Function Entry Token-Prefix Match Pass (same build)
    {
        auto itBucket = stCache.mapByFirstToken.find(vecTargetTokens[0]);
        if (itBucket != stCache.mapByFirstToken.end())
        {
            std::unordered_set<void*> setUniqueEntry;
            for (size_t uIdx : itBucket->second)
            {
                const ZeusCachedSigilEntry& stEntry = vecEntries[uIdx];
                if (stEntry.vecTokens.size() < uTargetLen)
                {
                    continue;
                }
                if (bRequireExactStubLen && stEntry.vecTokens.size() != uTargetLen)
                {
                    continue;
                }
                if (std::memcmp(stEntry.vecTokens.data(), vecTargetTokens.data(), uTargetLen * sizeof(int)) == 0)
                {
                    void* pHit = ApplyResultOffset(stEntry.pLiveAddr, false);
                    if (pHit != nullptr && setUniqueEntry.insert(pHit).second)
                    {
                        vecLiveResults.push_back(pHit);
                    }
                }
            }
        }
    }

    if (!vecLiveResults.empty())
    {
        return vecLiveResults;
    }

    // 2. Exact Mid-Function Contiguous Token-Slice Pass (fast O(N) scan across full function token streams)
    {
        int iFirstTok = vecTargetTokens[0];
        uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);
        std::unordered_set<void*> setUniqueMid;

        for (const ZeusCachedSigilEntry& stEntry : vecEntries)
        {
            size_t uCandSize = stEntry.vecTokens.size();
            if (uCandSize <= uTargetLen)
            {
                continue;
            }
            if (bEndsInRet && stDesc.iRetSlots >= 0 && stEntry.iRetSlots >= 0 && stDesc.iRetSlots != stEntry.iRetSlots)
            {
                continue;
            }

            size_t uMaxPos = uCandSize - uTargetLen;
            for (size_t uPos = 1; uPos <= uMaxPos; uPos++)
            {
                if (stEntry.vecTokens[uPos] != iFirstTok)
                {
                    continue;
                }
                if (uPos < stEntry.vecTokenInstOffsets.size() &&
                    stEntry.vecTokenInstOffsets[uPos] == stEntry.vecTokenInstOffsets[uPos - 1])
                {
                    continue; // Mid-instruction sub-token, not an instruction boundary
                }
                if (std::memcmp(&stEntry.vecTokens[uPos], vecTargetTokens.data(), uTargetLen * sizeof(int)) == 0)
                {
                    size_t uMidOff = stEntry.uFuncStartOff +
                        ((uPos < stEntry.vecTokenInstOffsets.size()) ? stEntry.vecTokenInstOffsets[uPos] : 0u);
                    void* pResolved = bHasInlineOffset
                        ? ApplyResultOffset(reinterpret_cast<void*>(uLiveBase + uMidOff), false)
                        : this->ResolveThunk(reinterpret_cast<void*>(uLiveBase + stEntry.uFuncStartOff));

                    if (pResolved != nullptr && setUniqueMid.insert(pResolved).second)
                    {
                        vecLiveResults.push_back(pResolved);
                    }
                    if (!bHasInlineOffset)
                    {
                        break;
                    }
                }
            }
        }

        if (!vecLiveResults.empty())
        {
            return vecLiveResults;
        }
    }

    if (!bAllowFuzzy)
    {
        return vecLiveResults;
    }

    // 3. Cross-Build Weighted Fuzzy Pass (prefix-windowed weighted LCS across game updates & OS builds)
    int iTargetRetSlots = stDesc.iRetSlots;
    int iTargetWeight = 0;
    for (int iTok : vecTargetTokens)
    {
        iTargetWeight += GetSigilTokenWeight(iTok);
    }

    if (iTargetWeight < 10)
    {
        return vecLiveResults;
    }

    int iTargetAnchorW = GetSigilAnchorWeight(vecTargetTokens);
    int iReqAnchorW = (iTargetAnchorW >= 4) ? std::max(4, iTargetAnchorW / 2) : iTargetAnchorW;
    size_t uExtra = bEndsInRet
        ? std::max<size_t>(12u, uTargetLen / 2u)
        : std::max<size_t>(10u, (uTargetLen * 2u) / 3u);

    float flBestScore = 0.0f;
    float flSecondScore = 0.0f;
    int iBestAnchorW = 0;
    void* pBestAddress = nullptr;
    std::vector<void*> vecFuzzyResults;

    for (const ZeusCachedSigilEntry& stEntry : vecEntries)
    {
        if (stEntry.vecTokens.empty())
        {
            continue;
        }

        // Hard ABI stack-cleanup filter (allows tail-call -1 and Linux cdecl 0 through)
        bool bIsLinuxFormat = (pMirrorPtr != nullptr) ? pMirrorPtr->bIsLinuxElf :
            #ifdef ZEUS_IS_WINDOWS
            false;
            #else
            true;
            #endif
        if (!bIsLinuxFormat)
        {
            if (iTargetRetSlots >= 0 && stEntry.iRetSlots > 0 && iTargetRetSlots != stEntry.iRetSlots)
            {
                continue;
            }
        }
        else
        {
            if (iTargetRetSlots > 0 && stEntry.iRetSlots > 0 && iTargetRetSlots != stEntry.iRetSlots)
            {
                continue;
            }
        }

        size_t uWinLen = std::min(stEntry.vecTokens.size(), uTargetLen + uExtra);
        size_t uNormLen = bEndsInRet ? uWinLen : std::min(stEntry.vecTokens.size(), uTargetLen + (uExtra / 4u));

        int iCandWeight = 0;
        for (size_t k = 0; k < uNormLen; k++)
        {
            iCandWeight += GetSigilTokenWeight(stEntry.vecTokens[k]);
        }
        if (iCandWeight * 5 < iTargetWeight * 2)
        {
            continue;
        }

        int iWinWeight = iCandWeight;
        for (size_t k = uNormLen; k < uWinLen; k++)
        {
            iWinWeight += GetSigilTokenWeight(stEntry.vecTokens[k]);
        }
        int iMaxPossibleDp = (iTargetWeight < iWinWeight) ? iTargetWeight : iWinWeight;
        float flUpperBound = 0.60f * (static_cast<float>(iMaxPossibleDp) / static_cast<float>(iTargetWeight)) +
            0.40f * ((2.0f * static_cast<float>(iMaxPossibleDp)) / static_cast<float>(iTargetWeight + iCandWeight));
        if (flUpperBound <= flSecondScore && flUpperBound < 0.62f)
        {
            continue;
        }

        int iMatchedAnchorW = 0;
        int iMatchedW = ComputeWeightedSigilLcs(vecTargetTokens, stEntry.vecTokens.data(), uWinLen, iMatchedAnchorW);
        float flRecall = static_cast<float>(iMatchedW) / static_cast<float>(iTargetWeight);
        float flDice = (2.0f * static_cast<float>(iMatchedW)) / static_cast<float>(iTargetWeight + iCandWeight);
        float flScore = 0.60f * flRecall + 0.40f * flDice;

        if (flScore > flBestScore)
        {
            flSecondScore = flBestScore;
            flBestScore = flScore;
            pBestAddress = ApplyResultOffset(stEntry.pLiveAddr, false);
            iBestAnchorW = iMatchedAnchorW;
        }
        else if (flScore > flSecondScore)
        {
            flSecondScore = flScore;
        }

        if (flScore >= 0.62f && iMatchedAnchorW >= iReqAnchorW)
        {
            vecFuzzyResults.push_back(ApplyResultOffset(stEntry.pLiveAddr, false));
        }
    }

    if (pBestAddress != nullptr &&
        flBestScore >= 0.62f &&
        (flBestScore - flSecondScore) >= 0.10f &&
        iBestAnchorW >= iReqAnchorW)
    {
        vecLiveResults.push_back(pBestAddress);
        return vecLiveResults;
    }

    if (vecFuzzyResults.size() >= 2)
    {
        return vecFuzzyResults;
    }

    return vecLiveResults;
}

void* ZeusFunctionManager::FindSigil(const std::string& strLibrary, const std::string& strSigil)
{
    return this->ResolveSigilTarget(strLibrary, strSigil, false, 0, false, nullptr);
}

void* ZeusFunctionManager::ExtractGlobalOperandAt(const std::string& strLibrary, void* pCodeAddress, size_t uScanSpan)
{
    if (pCodeAddress == nullptr)
    {
        return nullptr;
    }

    this->CaptureLibraryMirror(strLibrary);
    auto itMirror = m_mapPristineMirrors.find(strLibrary);
    if (itMirror == m_mapPristineMirrors.end() || itMirror->second.vecMemory.empty())
    {
        return nullptr;
    }

    const ZeusMirror& stMirror = itMirror->second;
    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(stMirror.pBaseAddress);
    uintptr_t uTarget = reinterpret_cast<uintptr_t>(pCodeAddress);

    if (uTarget < uLiveBase || uTarget >= (uLiveBase + stMirror.uSize))
    {
        return nullptr;
    }

    size_t uRelTarget = static_cast<size_t>(uTarget - uLiveBase);
    bool bTargetInExec = false;
    for (const ZeusExecRange& stR : stMirror.vecExecRanges)
    {
        if (uRelTarget >= stR.uStart && uRelTarget < stR.uEnd)
        {
            bTargetInExec = true;
            break;
        }
    }
    if (!bTargetInExec)
    {
        return nullptr;
    }

    size_t uFuncStartOff = uRelTarget;
    if (!this->IsFunctionEntryPoint(stMirror.vecMemory.data(), stMirror.uSize, uRelTarget))
    {
        void* pFuncEntry = this->BacktrackToFunctionStart(
            stMirror.vecMemory.data(),
            reinterpret_cast<uint8_t*>(stMirror.pBaseAddress),
            stMirror.uSize,
            uRelTarget);

        uintptr_t uFuncEntryAddr = reinterpret_cast<uintptr_t>(pFuncEntry);
        if (uFuncEntryAddr >= uLiveBase && uFuncEntryAddr < (uLiveBase + stMirror.uSize))
        {
            size_t uCandOff = static_cast<size_t>(uFuncEntryAddr - uLiveBase);
            if (uCandOff <= uRelTarget && this->VerifyInstructionStream(stMirror.vecMemory.data(), uCandOff, uRelTarget))
            {
                uFuncStartOff = uCandOff;
            }
        }
    }

    auto TryExtractFromStart = [&](size_t uStartOff) -> void*
        {
            std::vector<int> vecDummyNibbles;
            std::vector<ZeusRawGlobalHit> vecGlobals;
            AnalyzeMirrorFunction(this, stMirror, uStartOff, uStartOff, true, vecDummyNibbles, nullptr, nullptr, &vecGlobals);

            size_t uOffsetInFunc = uRelTarget - uStartOff;
            for (const ZeusRawGlobalHit& stHit : vecGlobals)
            {
                if ((stHit.uInstOffsetInFunc >= uOffsetInFunc && stHit.uInstOffsetInFunc < (uOffsetInFunc + uScanSpan)) ||
                    (stHit.uTriggerOffsetInFunc >= uOffsetInFunc && stHit.uTriggerOffsetInFunc < (uOffsetInFunc + uScanSpan)))
                {
                    return reinterpret_cast<void*>(stHit.uGlobalAddr);
                }
            }
            return nullptr;
        };

    void* pExtracted = TryExtractFromStart(uFuncStartOff);
    if (pExtracted == nullptr && uFuncStartOff != uRelTarget)
    {
        pExtracted = TryExtractFromStart(uRelTarget);
    }

    return pExtracted;
}

void* ZeusFunctionManager::ResolveSigilTarget(
    const std::string& strLibrary,
    const std::string& strSigil,
    bool bHasOffset,
    intptr_t iOffset,
    bool bExtractGlobal,
    bool* pbOutIsGlobal)
{
    if (pbOutIsGlobal != nullptr)
    {
        *pbOutIsGlobal = false;
    }

    std::string strClean;
    intptr_t iInlineOffset = 0;
    bool bHasInlineOffset = false;
    ZeusMemory::SplitInlineSigilOffset(strSigil, strClean, iInlineOffset, bHasInlineOffset);

    if (strClean.empty())
    {
        return nullptr;
    }

    bool bEffectiveHasOffset = bHasOffset || bHasInlineOffset;
    intptr_t iEffectiveOffset = (bHasOffset ? iOffset : 0) + (bHasInlineOffset ? iInlineOffset : 0);

    this->CaptureLibraryMirror(strLibrary);

    // 1. Check ELF/exported symbol ('@symbol') before Base-86 Sigil decoding (since '@' is also in g_szSigilAlphabet)
    if (strClean.front() == '@')
    {
        void* pSymAddr = this->FindSignature(strLibrary, strClean);
        if (pSymAddr != nullptr)
        {
            if (bEffectiveHasOffset)
            {
                pSymAddr = reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pSymAddr) + iEffectiveOffset);
            }
            if (bExtractGlobal)
            {
                if (pbOutIsGlobal != nullptr)
                {
                    *pbOutIsGlobal = true;
                }
                void* pOperand = this->ExtractGlobalOperandAt(strLibrary, pSymAddr, 32);
                return (pOperand != nullptr) ? pOperand : pSymAddr;
            }

            // Detect if the symbol itself lies in a non-executable data section (e.g. @g_pGameRules on Linux)
            auto itMirror = m_mapPristineMirrors.find(strLibrary);
            if (itMirror != m_mapPristineMirrors.end())
            {
                uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(itMirror->second.pBaseAddress);
                uintptr_t uSym = reinterpret_cast<uintptr_t>(pSymAddr);
                if (uSym >= uLiveBase && uSym < (uLiveBase + itMirror->second.uSize))
                {
                    size_t uRel = static_cast<size_t>(uSym - uLiveBase);
                    bool bInExec = false;
                    for (const ZeusExecRange& stR : itMirror->second.vecExecRanges)
                    {
                        if (uRel >= stR.uStart && uRel < stR.uEnd)
                        {
                            bInExec = true;
                            break;
                        }
                    }
                    if (!bInExec && pbOutIsGlobal != nullptr)
                    {
                        *pbOutIsGlobal = true;
                    }
                }
            }
            return pSymAddr;
        }
    }

    // 2. Byte Signature ('\x...' or IDA '55 8B EC ? ?') anywhere inside a function body
    if (ZeusMemory::IsByteSignatureString(strClean))
    {
        std::vector<void*> vecMatches = this->FindAllSignatures(strLibrary, strClean);
        if (vecMatches.size() != 1)
        {
            #ifdef ZEUS_DEBUG
            Zeus::ConsoleLog("[JIT] Error: Byte signature matched {} times in '{}'.", vecMatches.size(), strLibrary);
            #endif
            return nullptr;
        }

        void* pRawMatch = vecMatches[0];
        std::vector<unsigned char> vecPatBytes;
        std::vector<bool> vecWildcards;
        ZeusMemory::ParseByteSignaturePattern(strClean, vecPatBytes, vecWildcards);

        if (bExtractGlobal)
        {
            if (pbOutIsGlobal != nullptr)
            {
                *pbOutIsGlobal = true;
            }
            void* pScanAt = bEffectiveHasOffset
                ? reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pRawMatch) + iEffectiveOffset)
                : pRawMatch;
            size_t uSpan = bEffectiveHasOffset ? 16 : std::max<size_t>(16, vecPatBytes.size());
            return this->ExtractGlobalOperandAt(strLibrary, pScanAt, uSpan);
        }

        if (bEffectiveHasOffset)
        {
            void* pTarget = reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pRawMatch) + iEffectiveOffset);
            return this->ResolveThunk(pTarget);
        }

        return this->ResolveSmartSignature(strLibrary, pRawMatch, vecWildcards);
    }

    // 3. Base-86 Sigil (Function, Mid-Function, or Global Variable Sigil)
    bool bSigilHasEmbeddedGlobal = this->IsGlobalVarSigil(strClean);
    std::string strBaseSigil = strClean;

    // When resolving a function (bExtractGlobal == false), strip any embedded Tag 10/11 global marker
    // so Zeus_GetFunction always resolves the enclosing function even if given a global-tagged Sigil
    if (bSigilHasEmbeddedGlobal && !bExtractGlobal)
    {
        ZeusDecodedSigil stDesc;
        if (DecodeSigilDescriptor(strClean, stDesc) && !stDesc.vecPureFuncNibbles.empty())
        {
            strBaseSigil = this->EncodeDistances(stDesc.vecPureFuncNibbles);
            bSigilHasEmbeddedGlobal = false;
        }
    }

    std::string strQuery = strBaseSigil;
    if (bEffectiveHasOffset)
    {
        strQuery += "/" + std::to_string(iEffectiveOffset);
    }

    std::vector<void*> vecResults = this->FindAllSigils(strLibrary, strQuery);
    if (vecResults.empty())
    {
        #ifdef ZEUS_DEBUG
        Zeus::ConsoleLog("[JIT] Error: No matches found for sigil in library '{}'.", strLibrary);
        #endif
        return nullptr;
    }

    if (vecResults.size() > 1)
    {
        #ifdef ZEUS_DEBUG
        Zeus::ConsoleLog("[JIT] Error: Found {} matches for sigil. The sigil must be unique!", vecResults.size());
        #endif
        return nullptr;
    }

    void* pResolved = vecResults[0];
    if (bSigilHasEmbeddedGlobal)
    {
        if (pbOutIsGlobal != nullptr)
        {
            *pbOutIsGlobal = true;
        }
        return pResolved;
    }

    if (bExtractGlobal)
    {
        if (pbOutIsGlobal != nullptr)
        {
            *pbOutIsGlobal = true;
        }
        return this->ExtractGlobalOperandAt(strLibrary, pResolved, 32);
    }

    return pResolved;
}

void ZeusFunctionManager::CopyToClipboard(const std::string& strContent)
{
    #ifdef ZEUS_IS_WINDOWS
    if (OpenClipboard(NULL))
    {
        EmptyClipboard();
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, strContent.size() + 1);

        if (hMem)
        {
            void* pLock = GlobalLock(hMem);

            if (pLock)
            {
                memcpy(pLock, strContent.c_str(), strContent.size() + 1);
                GlobalUnlock(hMem);
                SetClipboardData(CF_TEXT, hMem);
            }
        }

        CloseClipboard();
    }
    #else
    FILE* pPipe = popen("xclip -selection clipboard", "w");

    if (!pPipe)
    {
        pPipe = popen("xsel --clipboard --input", "w");
    }

    if (pPipe)
    {
        fputs(strContent.c_str(), pPipe);
        pclose(pPipe);
    }
    #endif
}

/**
 * Trims surrounding whitespace and trailing '*' pointer markers from a type name.
 */
std::string ZeusFunctionManager::StripTypePointerSuffix(const std::string& strType)
{
    if (strType.empty())
    {
        return "";
    }

    const size_t uFirst = strType.find_first_not_of(" \t\r\n");
    if (uFirst == std::string::npos)
    {
        return "";
    }

    const size_t uLast = strType.find_last_not_of(" \t\r\n");
    std::string strClean = strType.substr(uFirst, uLast - uFirst + 1);
    while (!strClean.empty() && strClean.back() == '*')
    {
        strClean.pop_back();
    }

    while (!strClean.empty() && (strClean.back() == ' ' || strClean.back() == '\t'))
    {
        strClean.pop_back();
    }

    return strClean;
}

/**
 * Resolves the registered base class from m_mapClassInheritance for a class or
 * derivative name (with or without '*'). Returns the stripped class name if unmapped.
 */
std::string ZeusFunctionManager::ResolveInheritanceClass(const std::string& strClassName) const
{
    const std::string strClean = StripTypePointerSuffix(strClassName);
    if (strClean.empty())
    {
        return strClassName;
    }

    auto it = m_mapClassInheritance.find(strClean);
    if (it != m_mapClassInheritance.end() && !it->second.empty())
    {
        return it->second;
    }

    it = m_mapClassInheritance.find(strClean + "*");
    if (it != m_mapClassInheritance.end() && !it->second.empty())
    {
        return it->second;
    }

    return strClean;
}

bool ZeusFunctionManager::IsEntityClass(const std::string& strType)
{
    const std::string strClean = StripTypePointerSuffix(strType);
    if (strClean.empty())
    {
        return false;
    }

    const std::string strPointerForm = strClean + "*";

    return (m_setEntityPointers.count(strClean) > 0 || m_setEntityPointers.count(strPointerForm) > 0 ||
            m_setEdictPointers.count(strClean) > 0 || m_setEdictPointers.count(strPointerForm) > 0 ||
            m_setEntvarsPointers.count(strClean) > 0 || m_setEntvarsPointers.count(strPointerForm) > 0);
}

/**
 * Resolves the canonical entity base class ("edict", "entvars", or "cbase")
 * for an entity/derivative type name, handling optional whitespace and '*'.
 */
std::string ZeusFunctionManager::ResolveEntityBaseClass(const std::string& strType) const
{
    const std::string strClean = StripTypePointerSuffix(strType);
    if (strClean.empty())
    {
        return "cbase";
    }

    const std::string strPointerForm = strClean + "*";

    if (m_setEdictPointers.count(strClean) > 0 || m_setEdictPointers.count(strPointerForm) > 0 || strClean == "edict")
    {
        return "edict";
    }

    if (m_setEntvarsPointers.count(strClean) > 0 || m_setEntvarsPointers.count(strPointerForm) > 0 || strClean == "entvars")
    {
        return "entvars";
    }

    const std::string strResolved = this->ResolveInheritanceClass(strClean);
    if (!strResolved.empty() && strResolved != strClean)
    {
        return strResolved;
    }

    return "cbase";
}

/**
 * Converts a native engine entity pointer (edict_t*, entvars_t*, or CBaseEntity*)
 * to an AMXX entity index based on the registered class type.
 */
cell ZeusFunctionManager::ConvertEntityPointerToId(void* pPtr, const std::string& strType)
{
    if (pPtr == nullptr)
    {
        return static_cast<cell>(ZeusInvalidEntity);
    }

    const std::string strBaseClass = this->ResolveEntityBaseClass(strType);
    if (strBaseClass == "edict")
    {
        return static_cast<cell>(this->m_TypeConversion.EdictToId(reinterpret_cast<edict_t*>(pPtr)));
    }

    if (strBaseClass == "entvars")
    {
        return static_cast<cell>(this->m_TypeConversion.EntvarsToId(reinterpret_cast<entvars_t*>(pPtr)));
    }

    return static_cast<cell>(this->m_TypeConversion.CbaseToId(pPtr));
}

/**
 * Converts an AMXX entity index to the corresponding native engine pointer
 * (edict_t*, entvars_t*, or CBaseEntity*) based on the registered class type.
 */
void* ZeusFunctionManager::ConvertEntityIdToPointer(int iEntityId, const std::string& strType)
{
    if (iEntityId < 0)
    {
        return nullptr;
    }

    const std::string strBaseClass = this->ResolveEntityBaseClass(strType);
    if (strBaseClass == "edict")
    {
        return this->m_TypeConversion.IdToEdict(iEntityId);
    }

    if (strBaseClass == "entvars")
    {
        return this->m_TypeConversion.IdToEntvars(iEntityId);
    }

    return this->m_TypeConversion.IdToCbase(iEntityId);
}

bool ZeusFunctionManager::HasInlineArraySyntax(const std::string& strType)
{
    return (strType.find('[') != std::string::npos || strType.find(']') != std::string::npos);
}

bool ZeusFunctionManager::IsStructPointerType(const std::string& strType, std::string* pOutBaseStruct) const
{
    if (g_pStructManager == nullptr || strType.empty() || HasInlineArraySyntax(strType))
    {
        return false;
    }

    if (strType.back() != '*' && strType.back() != '&')
    {
        return false;
    }

    std::string strBase = strType.substr(0, strType.size() - 1);
    while (!strBase.empty() && (strBase.back() == ' ' || strBase.back() == '\t'))
    {
        strBase.pop_back();
    }

    if (!strBase.empty() && g_pStructManager->HasStruct(strBase))
    {
        if (pOutBaseStruct != nullptr)
        {
            *pOutBaseStruct = strBase;
        }
        return true;
    }

    return false;
}

bool ZeusFunctionManager::IsStructValueType(const std::string& strType, int* pOutStructSize) const
{
    if (g_pStructManager == nullptr || strType.empty() || HasInlineArraySyntax(strType))
    {
        return false;
    }

    if (!g_pStructManager->HasStruct(strType))
    {
        return false;
    }

    if (pOutStructSize != nullptr)
    {
        *pOutStructSize = g_pStructManager->GetStructSize(strType);
    }

    return true;
}

bool ZeusFunctionManager::UsesHiddenStructReturn(const ZeusFunction* pFunc, int* pOutStructSize) const
{
    if (pFunc == nullptr || pFunc->stReturnArray.IsArray())
    {
        return false;
    }

    if (this->m_pTypeParser != nullptr && this->m_pTypeParser->GetType(pFunc->strReturnType) != nullptr)
    {
        return false;
    }

    int iStructSize = 0;
    if (!this->IsStructValueType(pFunc->strReturnType, &iStructSize) || iStructSize <= 0)
    {
        return false;
    }

    if (pOutStructSize != nullptr)
    {
        *pOutStructSize = iStructSize;
    }

    #ifdef ZEUS_IS_WINDOWS
    return (iStructSize != 1 && iStructSize != 2 && iStructSize != 4 && iStructSize != 8);
    #else
    return true;
    #endif
}

bool ZeusFunctionManager::UsesHiddenComplexTypeReturn(const ZeusFunction* pFunc) const
{
    if (pFunc == nullptr || pFunc->stReturnArray.IsArray() || this->m_pTypeParser == nullptr)
    {
        return false;
    }

    ZeusTypeConfig* pRetCfg = this->m_pTypeParser->GetType(pFunc->strReturnType);
    return (pRetCfg != nullptr && pRetCfg->bIsComplexStruct && pRetCfg->iSize > 8);
}

bool ZeusFunctionManager::HasHiddenReturnPointer(const ZeusFunction* pFunc, int* pOutStructSize) const
{
    return (this->UsesHiddenStructReturn(pFunc, pOutStructSize) || this->UsesHiddenComplexTypeReturn(pFunc));
}

void* ZeusFunctionManager::AllocateTempStructReturnBuffer(size_t uByteSize)
{
    size_t uAllocBytes = (uByteSize > 0) ? uByteSize : sizeof(uint32_t);
    int iSlot = this->m_iTempStructReturnIndex;
    this->m_iTempStructReturnIndex = (this->m_iTempStructReturnIndex + 1) % MAX_TEMP_STRUCT_RETURNS;

    std::vector<uint8_t>& vecBuf = this->m_rgTempStructReturnPool[iSlot];
    vecBuf.assign(uAllocBytes, 0);
    return vecBuf.data();
}

bool ZeusFunctionManager::LoadDerivatives(const std::string& strBaseDir)
{
    std::string strDirs[] = {
        strBaseDir + "/class_derivatives/all",
        strBaseDir + "/class_derivatives/" + g_strZeusModName
    };

    for (const auto& strDir : strDirs)
    {
        if (!fs::exists(strDir))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(strDir))
        {
            if (stEntry.path().extension() == ".json")
            {
                this->ParseDerivativeFile(stEntry.path().string());
            }
        }
    }

    return (!m_setEntityPointers.empty() || !m_setEdictPointers.empty() || !m_setEntvarsPointers.empty());
}

void ZeusFunctionManager::ParseDerivativeFile(const std::string& strPath)
{
    ZeusJson jData;
    if (!jData.Open(strPath))
    {
        Zeus::AmxxLogEx("FATAL: JSON Parse Error or file could not be opened in {}", strPath);
        jData.Close();
        return;
    }

    if (jData.IsDiscarded() || !jData.IsObject())
    {
        Zeus::AmxxLogEx("FATAL: JSON is discarded/invalid in {}", strPath);
        jData.Close();
        return;
    }

    std::string strBaseClassName = jData.value("base_class", fs::path(strPath).stem().string());

    if (strBaseClassName == "edict")
    {
        this->m_setEdictPointers.insert(strBaseClassName);
    }
    else if (strBaseClassName == "entvars")
    {
        this->m_setEntvarsPointers.insert(strBaseClassName);
    }
    else
    {
        this->m_setEntityPointers.insert(strBaseClassName);
    }

    if (jData.Contains("derivatives") && jData["derivatives"].IsArray())
    {
        for (auto& it : jData["derivatives"])
        {
            std::string strDerivative = it.GetString();
            if (strDerivative.empty())
            {
                continue;
            }

            std::string strClean = strDerivative;
            while (!strClean.empty() && strClean.back() == '*')
            {
                strClean.pop_back();
            }

            auto registerDerivativeKey = [&](const std::string& strKey)
            {
                if (strKey.empty())
                {
                    return;
                }

                if (strBaseClassName == "edict")
                {
                    this->m_setEdictPointers.insert(strKey);
                }
                else if (strBaseClassName == "entvars")
                {
                    this->m_setEntvarsPointers.insert(strKey);
                }
                else
                {
                    this->m_setEntityPointers.insert(strKey);
                }

                if (strKey != strBaseClassName)
                {
                    this->m_mapClassInheritance[strKey] = strBaseClassName;
                }
            };

            registerDerivativeKey(strDerivative);
            if (strClean != strDerivative)
            {
                registerDerivativeKey(strClean);
            }
        }
    }

    std::string strOSKey = ZEUS_PLATFORM_KEY;
    int iBaseOffset = 0;

    if (jData.Contains("base") && jData["base"].Contains(strOSKey))
    {
        iBaseOffset = jData["base"][strOSKey].GetInt();
    }

    if (jData.Contains("pev") && jData["pev"].Contains(strOSKey))
    {
        g_iPevOffset = jData["pev"][strOSKey].GetInt();
    }

    this->m_mapBaseOffsets[strBaseClassName] = iBaseOffset;
    this->m_mapPevOffsets[strBaseClassName] = g_iPevOffset;

    jData.Close();
}

bool ZeusFunctionManager::LoadFunctions(const std::string& strBaseDir, bool bReloadUpdate)
{
    fs::path stRootPath(strBaseDir);
    std::unordered_set<std::string> setVisitedKeys;

    struct ScanTarget
    {
        std::string strSubPath;
        std::string strLibrary;
        bool bVirt;
    };

    // Mod- and engine-specific directories are scanned first so specific overrides win over 'all'
    std::vector<ScanTarget> vecTargets =
    {
        { "functions/mod/" + g_strZeusModName, "mod", false },
        { "vfuncs/mod/" + g_strZeusModName, "mod", true },
        { "functions/mod/all", "mod", false },
        { "vfuncs/mod/all", "mod", true },
        { "functions/engine/" + g_strEngineName, "engine", false },
        { "vfuncs/engine/" + g_strEngineName, "engine", true },
        { "functions/engine/all", "engine", false },
        { "vfuncs/engine/all", "engine", true }
    };

    for (const auto& stTarget : vecTargets)
    {
        fs::path stSearchPath = stRootPath / stTarget.strSubPath;
        stSearchPath.make_preferred();

        if (!fs::exists(stSearchPath))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(stSearchPath))
        {
            if (stEntry.path().extension() == ".json")
            {
                std::string strClass = "";
                fs::path stParent = stEntry.path().parent_path();
                std::string strParentStem = stParent.stem().string();

                if (strParentStem != g_strZeusModName &&
                    strParentStem != g_strEngineName &&
                    strParentStem != "all")
                {
                    strClass = strParentStem;
                }

                this->ParseFunctionFileImpl(
                    stEntry.path().string(),
                    strClass,
                    stTarget.bVirt,
                    stTarget.strLibrary,
                    bReloadUpdate,
                    &setVisitedKeys);
            }
        }
    }

    return !m_mapFunctions.empty();
}

bool ZeusFunctionManager::LoadExtraFunctions(const std::string& strBaseDir, bool bReloadUpdate)
{
    fs::path stRootPath(strBaseDir);
    size_t uBeforeCount = m_mapFunctions.size();
    std::unordered_set<std::string> setVisitedKeys;

    struct ExtraCategory
    {
        std::string strSubPath;
        std::string strBaseLib;
        std::string strSuffix;
        bool bVirt;
    };

    std::vector<ExtraCategory> vecCategories =
    {
        { "functions/metamod", "metamod", "_metamod", false },
        { "vfuncs/metamod", "metamod", "_metamod", true },
        { "functions/amxx", "amxx", "_amxx", false },
        { "vfuncs/amxx", "amxx", "_amxx", true }
    };

    for (const auto& stCategory : vecCategories)
    {
        fs::path stCategoryPath = stRootPath / stCategory.strSubPath;
        stCategoryPath.make_preferred();

        if (!fs::exists(stCategoryPath))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(stCategoryPath))
        {
            if (stEntry.path().extension() != ".json")
            {
                continue;
            }

            fs::path stRelDir = fs::relative(stEntry.path().parent_path(), stCategoryPath);
            std::vector<std::string> vecParts;

            for (const auto& stPart : stRelDir)
            {
                std::string strComp = stPart.string();
                if (!strComp.empty() && strComp != ".")
                {
                    vecParts.push_back(strComp);
                }
            }

            std::string strLibrary = stCategory.strBaseLib;
            std::string strClass = "";

            if (vecParts.size() == 1)
            {
                if (vecParts[0] != "all")
                {
                    strLibrary = vecParts[0] + stCategory.strSuffix;
                }
            }
            else if (vecParts.size() >= 2)
            {
                if (vecParts[0] != "all")
                {
                    strLibrary = vecParts[0] + stCategory.strSuffix;
                }
                strClass = vecParts.back();
            }

            this->ParseFunctionFileImpl(
                stEntry.path().string(),
                strClass,
                stCategory.bVirt,
                strLibrary,
                bReloadUpdate,
                &setVisitedKeys);
        }
    }

    return (m_mapFunctions.size() > uBeforeCount);
}

void ZeusFunctionManager::ParseFunctionFile(const std::string& strPath, const std::string& strClass, bool bVirt, const std::string& strLib)
{
    this->ParseFunctionFileImpl(strPath, strClass, bVirt, strLib, false, nullptr);
}

void ZeusFunctionManager::ParseFunctionFileImpl(
    const std::string& strPath,
    const std::string& strClass,
    bool bVirt,
    const std::string& strLib,
    bool bReloadUpdate,
    std::unordered_set<std::string>* psetVisitedKeys)
{
    ZeusJson jData;
    if (!jData.Open(strPath))
    {
        Zeus::AmxxLogEx("Fatal: JSON parsing failed in '{}'. Registration skipped.", strPath);
        jData.Close();
        return;
    }

    if (jData.IsDiscarded() || !jData.IsObject())
    {
        Zeus::AmxxLogEx("Fatal: JSON parsing failed in '{}'. Registration skipped.", strPath);
        jData.Close();
        return;
    }

    std::string strRawStem = fs::path(strPath).stem().string();
    std::string strFileName = strRawStem;
    while (strFileName.size() > 5)
    {
        std::string strTail = strFileName.substr(strFileName.size() - 5);
        for (char& ch : strTail)
        {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
        }
        if (strTail == ".json")
        {
            strFileName.erase(strFileName.size() - 5);
        }
        else
        {
            break;
        }
    }
    while (!strFileName.empty() && strFileName.back() == '.')
    {
        strFileName.pop_back();
    }
    if (strFileName.empty())
    {
        jData.Close();
        return;
    }
    if (strFileName != strRawStem)
    {
        Zeus::AmxxLogEx("Warning: Normalized malformed JSON filename '{}' to function '{}'.", strPath, strFileName);
    }
    std::string strReturnType = "void";
    ZeusArraySpec stReturnArray;

    if (jData.Contains("return_type"))
    {
        const ZeusJson& jRet = jData["return_type"];
        if (jRet.IsString())
        {
            strReturnType = jRet.GetString();
        }
        else if (jRet.IsObject())
        {
            strReturnType = jRet.value("type", "void");
            ZeusTypeParser::ParseArraySpecFromObject(jRet, stReturnArray);
        }
    }

    if (!stReturnArray.IsArray())
    {
        ZeusTypeParser::ParseArraySpecFromObject(jData, stReturnArray);
    }

    if (ZeusFunctionManager::HasInlineArraySyntax(strReturnType))
    {
        Zeus::AmxxLogEx("Fatal: Function '{}' uses invalid inline array syntax '{}' in return_type. Use base type with \"array_size\" key instead.", strFileName, strReturnType);
        jData.Close();
        return;
    }

    if (this->m_pTypeParser->GetType(strReturnType) == nullptr &&
        !this->IsEntityClass(strReturnType) &&
        !this->IsStructPointerType(strReturnType) &&
        !this->IsStructValueType(strReturnType))
    {
        Zeus::AmxxLogEx("Fatal: Function '{}' uses unknown return type '{}'. Registration skipped.", strFileName, strReturnType);
        jData.Close();
        return;
    }

    this->NormalizeTypeArraySpec(strReturnType, stReturnArray);

    ZeusFunction* pFn = new ZeusFunction();
    pFn->strName = strFileName;
    pFn->strClassName = jData.value("class", strClass);
    pFn->strReturnType = strReturnType;
    pFn->stReturnArray = stReturnArray;
    pFn->bIsVirtual = bVirt;
    pFn->strLibrary = strLib;
    pFn->pOriginalAddress = nullptr;

    this->CaptureLibraryMirror(pFn->strLibrary);

    std::string strOSKey = ZEUS_PLATFORM_KEY;
    std::string strConvKey = jData.Contains("callconv_" + strOSKey) ? "callconv_" + strOSKey : "callconv";

    if (jData.Contains(strConvKey))
    {
        std::string strCallConv = jData[strConvKey].GetString();
        if (strCallConv == "thiscall")
        {
            pFn->eCallConv = ZeusCall_Thiscall;
        }
        else if (strCallConv == "stdcall")
        {
            pFn->eCallConv = ZeusCall_Stdcall;
        }
        else if (strCallConv == "fastcall")
        {
            pFn->eCallConv = ZeusCall_Fastcall;
        }
        else if (strCallConv.empty() || strCallConv == "cdecl")
        {
            pFn->eCallConv = ZeusCall_Cdecl;
        }
    }
    else
    {
        #ifdef ZEUS_IS_WINDOWS
        pFn->eCallConv = pFn->strClassName.empty() ? ZeusCall_Cdecl : ZeusCall_Thiscall;
        #else
        pFn->eCallConv = ZeusCall_Cdecl;
        #endif
    }

    std::string strMapKey = pFn->strClassName.empty() ? pFn->strName : pFn->strClassName + "::" + pFn->strName;
    if (psetVisitedKeys != nullptr && psetVisitedKeys->count(strMapKey) > 0)
    {
        delete pFn;
        jData.Close();
        return;
    }

    auto itExistingFunc = this->m_mapFunctions.find(strMapKey);
    ZeusFunction* pExistingFunc = (itExistingFunc != this->m_mapFunctions.end()) ? itExistingFunc->second : nullptr;
    if (pExistingFunc != nullptr)
    {
        bool bHasActiveHook = pExistingFunc->bIsHooked;
        if (!bHasActiveHook)
        {
            for (const auto& stHookPair : this->m_mapHooks)
            {
                if (stHookPair.second != nullptr && stHookPair.second->pFunc == pExistingFunc)
                {
                    bHasActiveHook = true;
                    break;
                }
            }
        }

        if (!bReloadUpdate || bHasActiveHook)
        {
            if (psetVisitedKeys != nullptr)
            {
                psetVisitedKeys->insert(strMapKey);
            }
            delete pFn;
            jData.Close();
            return;
        }
    }

    std::string strArgK = jData.Contains("arguments_" + strOSKey) ? "arguments_" + strOSKey : "arguments";

    if (jData.Contains(strArgK) && jData[strArgK].IsArray())
    {
        int iCurrentPhysicalSlot = 0;
        for (auto& it : jData[strArgK])
        {
            std::string strArgType = it.IsString() ? it.GetString() : it.value("type", "");
            if (ZeusFunctionManager::HasInlineArraySyntax(strArgType))
            {
                Zeus::AmxxLogEx("Fatal: Function '{}' uses invalid inline array syntax '{}'. Use base type with \"array_size\" key instead.", strFileName, strArgType);
                delete pFn;
                jData.Close();
                return;
            }

            ZeusArraySpec stArgArray;
            if (it.IsObject())
            {
                ZeusTypeParser::ParseArraySpecFromObject(it, stArgArray);
            }

            ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(strArgType);
            bool bIsPtrToEntity = (!strArgType.empty() && strArgType.back() == '*' &&
                this->IsEntityClass(strArgType.substr(0, strArgType.size() - 1)));

            if (pCfg == nullptr &&
                !this->IsEntityClass(strArgType) &&
                !bIsPtrToEntity &&
                !this->IsStructPointerType(strArgType))
            {
                Zeus::AmxxLogEx("Fatal: Function '{}' uses unknown argument type '{}'.", strFileName, strArgType);
                delete pFn;
                jData.Close();
                return;
            }

            this->NormalizeTypeArraySpec(strArgType, stArgArray);

            pFn->vecArgumentTypes.push_back(strArgType);
            pFn->vecArgumentArrays.push_back(stArgArray);
            pFn->vecStackOffsets.push_back(iCurrentPhysicalSlot);

            if (!stArgArray.IsArray() && pCfg && pCfg->bIsComplexStruct && pCfg->ePassMechanism == Pass_Value)
            {
                iCurrentPhysicalSlot += (pCfg->iSize / 4);
            }
            else if (!stArgArray.IsArray() && pCfg && pCfg->szHandler == "EhandleHandler")
            {
                iCurrentPhysicalSlot += 2;
            }
            else if (!stArgArray.IsArray() && pCfg && pCfg->szBaseType == "float" && pCfg->iSize == 8 && pCfg->ePassMechanism == Pass_Value)
            {
                iCurrentPhysicalSlot += 2;
            }
            else
            {
                iCurrentPhysicalSlot += 1;
            }
        }
    }

    if (psetVisitedKeys != nullptr)
    {
        psetVisitedKeys->insert(strMapKey);
    }

    // --- RAW METAL PARADIGM ---
    // Extract static tables, sigils, and signatures for ALL functions, even virtual ones!
    auto ParseJsonOffsetNode = [&](const ZeusJson& jNode, intptr_t& iOutOff) -> bool
        {
            if (jNode.IsInteger())
            {
                iOutOff = static_cast<intptr_t>(jNode.GetInt64());
                return true;
            }
            if (jNode.IsString())
            {
                return ZeusMemory::ParseSignedOffsetString(jNode.GetString(), iOutOff);
            }
            return false;
        };

    for (const char* szOffKey : { "offset", "sigil_offset" })
    {
        if (jData.Contains(szOffKey))
        {
            const ZeusJson& jOff = jData[szOffKey];
            const ZeusJson& jTargetOff = (jOff.IsObject() && jOff.Contains(strOSKey)) ? jOff[strOSKey] : jOff;
            intptr_t iParsedOff = 0;
            if (ParseJsonOffsetNode(jTargetOff, iParsedOff))
            {
                pFn->iSigilOffset = iParsedOff;
                pFn->bHasSigilOffset = true;
                break;
            }
        }
    }

    pFn->bExtractGlobal = jData.value("global", false) || jData.value("extract_global", false);

    pFn->pOriginalAddress = this->ResolveFromTables(pFn->strName, pFn->strLibrary);

    if (!pFn->pOriginalAddress && jData.Contains("sigil"))
    {
        const ZeusJson& jSigilRoot = jData["sigil"];
        const ZeusJson* pTargetSigilNode = &jSigilRoot;

        if (jSigilRoot.IsObject() && jSigilRoot.Contains(strOSKey))
        {
            pTargetSigilNode = &jSigilRoot[strOSKey];
        }

        if (pTargetSigilNode->IsString())
        {
            pFn->strSigil = pTargetSigilNode->GetString();
        }
        else if (pTargetSigilNode->IsObject())
        {
            for (const char* szValKey : { "value", "sigil", "signature", "pattern" })
            {
                if (pTargetSigilNode->Contains(szValKey) && (*pTargetSigilNode)[szValKey].IsString())
                {
                    pFn->strSigil = (*pTargetSigilNode)[szValKey].GetString();
                    break;
                }
            }

            if (pTargetSigilNode->Contains("offset"))
            {
                intptr_t iNodeOff = 0;
                if (ParseJsonOffsetNode((*pTargetSigilNode)["offset"], iNodeOff))
                {
                    pFn->iSigilOffset = iNodeOff;
                    pFn->bHasSigilOffset = true;
                }
            }

            if (pTargetSigilNode->Contains("global") || pTargetSigilNode->Contains("extract_global"))
            {
                pFn->bExtractGlobal = pTargetSigilNode->value("global", false) || pTargetSigilNode->value("extract_global", false);
            }
        }

        if (!pFn->strSigil.empty())
        {
            pFn->pOriginalAddress = this->ResolveSigilTarget(
                pFn->strLibrary,
                pFn->strSigil,
                pFn->bHasSigilOffset,
                pFn->iSigilOffset,
                pFn->bExtractGlobal,
                &pFn->bIsGlobalVar);
        }
    }

    if (!pFn->pOriginalAddress && jData.Contains("identifiers"))
    {
        const ZeusJson& jIdNode = jData["identifiers"];
        const ZeusJson& jTargetId = (jIdNode.IsObject() && jIdNode.Contains(strOSKey)) ? jIdNode[strOSKey] : jIdNode;

        // 2. Handle Unquoted Numbers (Base-10 Offsets)
        if (jTargetId.IsInteger())
        {
            uintptr_t uOffset = jTargetId.GetUIntPtr();
            void* pBase = nullptr;
            size_t uSize = 0;

            if (this->GetLibraryInfo(pFn->strLibrary, pBase, uSize))
            {
                if (uOffset >= 0x10000000u && (uOffset - 0x10000000u) < uSize)
                {
                    uOffset -= 0x10000000u;
                }
                else if (uOffset >= uSize)
                {
                    uOffset = uOffset & 0xFFFFFF;
                }

                pFn->pOriginalAddress = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(pBase) + uOffset);
                if (pFn->bExtractGlobal)
                {
                    pFn->bIsGlobalVar = true;
                    void* pGlobalOp = this->ExtractGlobalOperandAt(pFn->strLibrary, pFn->pOriginalAddress, 16);
                    if (pGlobalOp != nullptr)
                    {
                        pFn->pOriginalAddress = pGlobalOp;
                    }
                }
            }
        }
        // 3. Handle Strings (Quoted Hex Offsets OR '@' Symbols OR Byte Signatures)
        else if (jTargetId.IsString())
        {
            std::string strId = jTargetId.GetString();

            if (!strId.empty())
            {
                // Scenario A: Is it a quoted Hex Address?
                if (strId.find("0x") == 0 || strId.find("0X") == 0)
                {
                    char* pEnd = nullptr;
                    errno = 0;
                    uintptr_t uOffset = static_cast<uintptr_t>(std::strtoull(strId.c_str(), &pEnd, 16));
                    void* pBase = nullptr;
                    size_t uSize = 0;

                    if (errno != ERANGE && pEnd != strId.c_str() && this->GetLibraryInfo(pFn->strLibrary, pBase, uSize))
                    {
                        if (uOffset >= 0x10000000u && (uOffset - 0x10000000u) < uSize)
                        {
                            uOffset -= 0x10000000u;
                        }
                        else if (uOffset >= uSize)
                        {
                            uOffset = uOffset & 0xFFFFFF;
                        }

                        pFn->pOriginalAddress = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(pBase) + uOffset);
                        if (pFn->bExtractGlobal)
                        {
                            pFn->bIsGlobalVar = true;
                            void* pGlobalOp = this->ExtractGlobalOperandAt(pFn->strLibrary, pFn->pOriginalAddress, 16);
                            if (pGlobalOp != nullptr)
                            {
                                pFn->pOriginalAddress = pGlobalOp;
                            }
                        }
                    }
                }
                // Scenario B & C: '@' Symbols OR SourceMod '\x' / IDA Hex Byte Signatures
                else if (strId.front() == '@' || ZeusMemory::IsByteSignatureString(strId))
                {
                    pFn->pOriginalAddress = this->ResolveSigilTarget(
                        pFn->strLibrary,
                        strId,
                        pFn->bHasSigilOffset,
                        pFn->iSigilOffset,
                        pFn->bExtractGlobal,
                        &pFn->bIsGlobalVar);
                }
                // Scenario D: Invalid Format
                else
                {
                    // If it doesn't start with 0x or @, and isn't a byte signature, it violates Zeus standards!
                    #ifdef ZEUS_DEBUG
                    Zeus::AmxxLogEx("Warning: Identifier '{}' for '{}' is an invalid format. Skipping.", strId, pFn->strName);
                    #endif
                }
            }
        }
    }

    // Capture the VTable index as a fallback mechanism ONLY
    if (bVirt)
    {
        pFn->iVtableIndex = -1;
        if (jData.Contains("indexes"))
        {
            const ZeusJson& jIdx = jData["indexes"];
            if (jIdx.IsObject() && jIdx.Contains(strOSKey))
            {
                pFn->iVtableIndex = jIdx[strOSKey].GetInt();
            }
            else if (jIdx.IsNumber())
            {
                pFn->iVtableIndex = jIdx.GetInt();
            }
        }
    }

    jData.Close();

    if (pExistingFunc != nullptr)
    {
        *pExistingFunc = *pFn;
        delete pFn;
        pFn = pExistingFunc;
    }
    else
    {
        this->m_mapFunctions[strMapKey] = pFn;
    }

    if (pFn && pFn->pOriginalAddress)
    {
        void* pBase = nullptr;
        size_t uSize = 0;
        this->GetLibraryInfo(pFn->strLibrary, pBase, uSize);

        #ifdef ZEUS_DEBUG
        Zeus::AmxxLogEx("[Debug] '{}' targeted at True Metal Address: {} | Live Base: {}", pFn->strName, pFn->pOriginalAddress, pBase);
        #endif
    }
}

bool ZeusFunctionManager::LoadVariables(const std::string& strBaseDir, bool bReloadUpdate)
{
    fs::path stRootPath(strBaseDir);
    size_t uBeforeCount = m_mapVariables.size();
    std::unordered_set<std::string> setVisitedKeys;

    struct VarScanTarget
    {
        std::string strSubPath;
        std::string strLibrary;
    };

    // Mod- and engine-specific directories are scanned first so specific overrides win over 'all'
    std::vector<VarScanTarget> vecTargets =
    {
        { "memory/mod/" + g_strZeusModName, "mod" },
        { "memory/mod/all", "mod" },
        { "memory/engine/" + g_strEngineName, "engine" },
        { "memory/engine/all", "engine" }
    };

    for (const auto& stTarget : vecTargets)
    {
        fs::path stSearchPath = stRootPath / stTarget.strSubPath;
        stSearchPath.make_preferred();

        if (!fs::exists(stSearchPath))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(stSearchPath))
        {
            if (stEntry.path().extension() == ".json")
            {
                this->ParseVariableFileImpl(stEntry.path().string(), stTarget.strLibrary, bReloadUpdate, &setVisitedKeys);
            }
        }
    }

    return (m_mapVariables.size() > uBeforeCount || !m_mapVariables.empty());
}

bool ZeusFunctionManager::LoadExtraVariables(const std::string& strBaseDir, bool bReloadUpdate)
{
    fs::path stRootPath(strBaseDir);
    size_t uBeforeCount = m_mapVariables.size();
    std::unordered_set<std::string> setVisitedKeys;

    struct ExtraVarCategory
    {
        std::string strSubPath;
        std::string strBaseLib;
        std::string strSuffix;
    };

    std::vector<ExtraVarCategory> vecCategories =
    {
        { "memory/metamod", "metamod", "_metamod" },
        { "memory/amxx", "amxx", "_amxx" }
    };

    for (const auto& stCategory : vecCategories)
    {
        fs::path stCategoryPath = stRootPath / stCategory.strSubPath;
        stCategoryPath.make_preferred();

        if (!fs::exists(stCategoryPath))
        {
            continue;
        }

        for (const auto& stEntry : fs::recursive_directory_iterator(stCategoryPath))
        {
            if (stEntry.path().extension() != ".json")
            {
                continue;
            }

            fs::path stRelDir = fs::relative(stEntry.path().parent_path(), stCategoryPath);
            std::vector<std::string> vecParts;

            for (const auto& stPart : stRelDir)
            {
                std::string strComp = stPart.string();
                if (!strComp.empty() && strComp != ".")
                {
                    vecParts.push_back(strComp);
                }
            }

            std::string strLibrary = stCategory.strBaseLib;
            if (!vecParts.empty() && vecParts[0] != "all")
            {
                strLibrary = vecParts[0] + stCategory.strSuffix;
            }

            this->ParseVariableFileImpl(stEntry.path().string(), strLibrary, bReloadUpdate, &setVisitedKeys);
        }
    }

    return (m_mapVariables.size() > uBeforeCount);
}

void ZeusFunctionManager::ParseVariableFile(const std::string& strPath, const std::string& strLib)
{
    this->ParseVariableFileImpl(strPath, strLib, false, nullptr);
}

void ZeusFunctionManager::ParseVariableFileImpl(
    const std::string& strPath,
    const std::string& strLib,
    bool bReloadUpdate,
    std::unordered_set<std::string>* psetVisitedKeys)
{
    ZeusJson jData;
    if (!jData.Open(strPath))
    {
        Zeus::AmxxLogEx("Fatal: JSON parsing failed in '{}'. Registration skipped.", strPath);
        jData.Close();
        return;
    }

    if (jData.IsDiscarded() || !jData.IsObject())
    {
        Zeus::AmxxLogEx("Fatal: JSON parsing failed in '{}'. Registration skipped.", strPath);
        jData.Close();
        return;
    }

    std::string strRawStem = fs::path(strPath).stem().string();
    std::string strFileName = strRawStem;
    while (strFileName.size() > 5)
    {
        std::string strTail = strFileName.substr(strFileName.size() - 5);
        for (char& ch : strTail)
        {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
        }
        if (strTail == ".json")
        {
            strFileName.erase(strFileName.size() - 5);
        }
        else
        {
            break;
        }
    }
    while (!strFileName.empty() && strFileName.back() == '.')
    {
        strFileName.pop_back();
    }
    if (strFileName.empty())
    {
        jData.Close();
        return;
    }
    if (strFileName != strRawStem)
    {
        Zeus::AmxxLogEx("Warning: Normalized malformed JSON filename '{}' to variable '{}'.", strPath, strFileName);
    }
    std::string strOSKey = ZEUS_PLATFORM_KEY;

    // Variables do not accept function arguments
    if (jData.Contains("arguments") || jData.Contains("arguments_windows") || jData.Contains("arguments_linux"))
    {
        Zeus::AmxxLogEx("Fatal: Variable '{}' in memory/ cannot define 'arguments'. Registration skipped.", strFileName);
        jData.Close();
        return;
    }

    // return_type defaults to 'int' if unspecified; arrays must use the "array_size" key (e.g. 64 or [10, 2])
    std::string strReturnType = "int";
    ZeusArraySpec stVarArray;

    if (jData.Contains("return_type"))
    {
        const ZeusJson& jRet = jData["return_type"];
        if (jRet.IsString())
        {
            strReturnType = jRet.GetString();
        }
        else if (jRet.IsObject())
        {
            strReturnType = jRet.value("type", "int");
            ZeusTypeParser::ParseArraySpecFromObject(jRet, stVarArray);
        }
    }

    if (!stVarArray.IsArray())
    {
        ZeusTypeParser::ParseArraySpecFromObject(jData, stVarArray);
    }

    if (ZeusFunctionManager::HasInlineArraySyntax(strReturnType))
    {
        Zeus::AmxxLogEx("Fatal: Variable '{}' uses invalid inline array syntax '{}'. Use base type with \"array_size\" key instead.", strFileName, strReturnType);
        jData.Close();
        return;
    }

    bool bVarIsPtrToEntity = (!strReturnType.empty() && strReturnType.back() == '*' &&
        this->IsEntityClass(strReturnType.substr(0, strReturnType.size() - 1)));
    bool bVarIsStruct = (g_pStructManager != nullptr && g_pStructManager->HasStruct(strReturnType));

    if (this->m_pTypeParser->GetType(strReturnType) == nullptr &&
        !this->IsEntityClass(strReturnType) &&
        !bVarIsPtrToEntity &&
        !this->IsStructPointerType(strReturnType) &&
        !bVarIsStruct)
    {
        Zeus::AmxxLogEx("Fatal: Variable '{}' uses unknown return_type '{}'. Registration skipped.", strFileName, strReturnType);
        jData.Close();
        return;
    }

    this->NormalizeTypeArraySpec(strReturnType, stVarArray);

    // Variables have no class; keyed strictly by variable name (filename stem)
    if (psetVisitedKeys != nullptr && psetVisitedKeys->count(strFileName) > 0)
    {
        jData.Close();
        return;
    }

    auto itExistingVar = this->m_mapVariables.find(strFileName);
    ZeusVariable* pExistingVar = (itExistingVar != this->m_mapVariables.end()) ? itExistingVar->second : nullptr;
    if (pExistingVar != nullptr && !bReloadUpdate)
    {
        if (psetVisitedKeys != nullptr)
        {
            psetVisitedKeys->insert(strFileName);
        }
        jData.Close();
        return;
    }

    if (psetVisitedKeys != nullptr)
    {
        psetVisitedKeys->insert(strFileName);
    }

    ZeusVariable* pVar = new ZeusVariable();
    pVar->strName = strFileName;
    pVar->strLibrary = strLib;
    pVar->strReturnType = strReturnType;
    pVar->stArray = stVarArray;
    pVar->pAddress = nullptr;

    this->CaptureLibraryMirror(pVar->strLibrary);

    auto ParseJsonOffsetNode = [&](const ZeusJson& jNode, intptr_t& iOutOff) -> bool
        {
            if (jNode.IsInteger())
            {
                iOutOff = static_cast<intptr_t>(jNode.GetInt64());
                return true;
            }
            if (jNode.IsString())
            {
                return ZeusMemory::ParseSignedOffsetString(jNode.GetString(), iOutOff);
            }
            return false;
        };

    for (const char* szOffKey : { "offset", "sigil_offset" })
    {
        if (jData.Contains(szOffKey))
        {
            const ZeusJson& jOff = jData[szOffKey];
            const ZeusJson& jTargetOff = (jOff.IsObject() && jOff.Contains(strOSKey)) ? jOff[strOSKey] : jOff;
            intptr_t iParsedOff = 0;
            if (ParseJsonOffsetNode(jTargetOff, iParsedOff))
            {
                pVar->iSigilOffset = iParsedOff;
                pVar->bHasSigilOffset = true;
                break;
            }
        }
    }

    // 1. Resolve via Sigil (Global Variable Sigil, Mid-Function Sigil, or Byte Signature)
    if (jData.Contains("sigil"))
    {
        const ZeusJson& jSigilRoot = jData["sigil"];
        const ZeusJson* pTargetSigilNode = &jSigilRoot;

        if (jSigilRoot.IsObject() && jSigilRoot.Contains(strOSKey))
        {
            pTargetSigilNode = &jSigilRoot[strOSKey];
        }

        if (pTargetSigilNode->IsString())
        {
            pVar->strSigil = pTargetSigilNode->GetString();
        }
        else if (pTargetSigilNode->IsObject())
        {
            for (const char* szValKey : { "value", "sigil", "signature", "pattern" })
            {
                if (pTargetSigilNode->Contains(szValKey) && (*pTargetSigilNode)[szValKey].IsString())
                {
                    pVar->strSigil = (*pTargetSigilNode)[szValKey].GetString();
                    break;
                }
            }

            if (pTargetSigilNode->Contains("offset"))
            {
                intptr_t iNodeOff = 0;
                if (ParseJsonOffsetNode((*pTargetSigilNode)["offset"], iNodeOff))
                {
                    pVar->iSigilOffset = iNodeOff;
                    pVar->bHasSigilOffset = true;
                }
            }
        }

        if (!pVar->strSigil.empty())
        {
            pVar->pAddress = this->ResolveSigilTarget(
                pVar->strLibrary,
                pVar->strSigil,
                pVar->bHasSigilOffset,
                pVar->iSigilOffset,
                true,
                nullptr);
        }
    }

    // 2. Resolve via Identifiers (Hex/Int Offsets, Linux '@symbol', or '\x' / IDA Byte Signatures)
    if (!pVar->pAddress && jData.Contains("identifiers"))
    {
        const ZeusJson& jIdNode = jData["identifiers"];
        const ZeusJson& jTargetId = (jIdNode.IsObject() && jIdNode.Contains(strOSKey)) ? jIdNode[strOSKey] : jIdNode;

        auto ResolveOffsetCandidate = [&](uintptr_t uOffset) -> void*
            {
                void* pBase = nullptr;
                size_t uSize = 0;
                if (!this->GetLibraryInfo(pVar->strLibrary, pBase, uSize) || pBase == nullptr || uSize == 0)
                {
                    return nullptr;
                }

                if (uOffset >= 0x10000000u && (uOffset - 0x10000000u) < uSize)
                {
                    uOffset -= 0x10000000u;
                }
                else if (uOffset >= uSize)
                {
                    uOffset &= 0xFFFFFFu;
                }

                if (uOffset >= uSize)
                {
                    return nullptr;
                }

                uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);
                intptr_t iFinalRel = static_cast<intptr_t>(uOffset) + (pVar->bHasSigilOffset ? pVar->iSigilOffset : 0);
                if (iFinalRel < 0 || static_cast<size_t>(iFinalRel) >= uSize)
                {
                    return nullptr;
                }

                size_t uRel = static_cast<size_t>(iFinalRel);
                void* pCandAddr = reinterpret_cast<void*>(uLiveBase + uRel);

                // If the offset points into executable code, extract the global operand; if in .data/.bss, use directly
                auto itMirror = m_mapPristineMirrors.find(pVar->strLibrary);
                if (itMirror != m_mapPristineMirrors.end())
                {
                    for (const ZeusExecRange& stR : itMirror->second.vecExecRanges)
                    {
                        if (uRel >= stR.uStart && uRel < stR.uEnd)
                        {
                            void* pExtracted = this->ExtractGlobalOperandAt(pVar->strLibrary, pCandAddr, 32);
                            return (pExtracted != nullptr) ? pExtracted : pCandAddr;
                        }
                    }
                }

                return pCandAddr;
            };

        if (jTargetId.IsInteger())
        {
            pVar->pAddress = ResolveOffsetCandidate(jTargetId.GetUIntPtr());
        }
        else if (jTargetId.IsString())
        {
            std::string strId = jTargetId.GetString();
            if (!strId.empty())
            {
                if (strId.find("0x") == 0 || strId.find("0X") == 0)
                {
                    char* pEnd = nullptr;
                    errno = 0;
                    uintptr_t uOffset = static_cast<uintptr_t>(std::strtoull(strId.c_str(), &pEnd, 16));
                    if (errno != ERANGE && pEnd != strId.c_str())
                    {
                        pVar->pAddress = ResolveOffsetCandidate(uOffset);
                    }
                }
                else if (strId.front() == '@' || ZeusMemory::IsByteSignatureString(strId))
                {
                    pVar->pAddress = this->ResolveSigilTarget(
                        pVar->strLibrary,
                        strId,
                        pVar->bHasSigilOffset,
                        pVar->iSigilOffset,
                        true,
                        nullptr);
                }
                else
                {
                    #ifdef ZEUS_DEBUG
                    Zeus::AmxxLogEx("Warning: Identifier '{}' for variable '{}' is an invalid format. Skipping.", strId, pVar->strName);
                    #endif
                }
            }
        }
    }

    jData.Close();

    if (pExistingVar != nullptr)
    {
        *pExistingVar = *pVar;
        delete pVar;
        pVar = pExistingVar;
    }
    else
    {
        this->m_mapVariables[strFileName] = pVar;
    }

    #ifdef ZEUS_DEBUG
    if (pVar->pAddress != nullptr)
    {
        Zeus::AmxxLogEx("[Debug] Variable '{}' ({}) resolved at: {:p}", pVar->strName, pVar->strReturnType, pVar->pAddress);
    }
    #endif
}

void* ZeusFunctionManager::ResolveVirtualAddressByEntity(ZeusFunction* pFunc, const std::string& strClassName, edict_t* pEdict)
{
    if (!pFunc || !pFunc->bIsVirtual || pFunc->iVtableIndex < 0)
    {
        return nullptr;
    }

    // RAW METAL OVERRIDE: If the function was already resolved via signature/treemap, use it!
    if (pFunc->pOriginalAddress != nullptr)
    {
        this->m_pLatestPointer = pFunc->pOriginalAddress;
        return pFunc->pOriginalAddress;
    }

    const std::string strLookupClass = this->ResolveInheritanceClass(strClassName);

    // Fallback: Read directly from the provided live entity
    if (!this->m_mapVTableCache.count(strLookupClass) && pEdict != nullptr && pEdict->pvPrivateData != nullptr)
    {
        int iBaseOffset = this->m_mapBaseOffsets.count(strLookupClass) ? this->m_mapBaseOffsets[strLookupClass] : 0;
        uintptr_t uVptrAddress = reinterpret_cast<uintptr_t>(pEdict->pvPrivateData) + iBaseOffset;
        void** pVTable = *reinterpret_cast<void***>(uVptrAddress);

        if (pVTable != nullptr)
        {
            this->m_mapVTableCache[strLookupClass] = pVTable;
        }
    }

    if (this->m_mapVTableCache.count(strLookupClass))
    {
        void* pTargetFunc = this->m_mapVTableCache[strLookupClass][pFunc->iVtableIndex];

        if (pTargetFunc != nullptr)
        {
            this->m_pLatestPointer = pTargetFunc;
            pFunc->pOriginalAddress = pTargetFunc;

            return pTargetFunc;
        }
    }

    return nullptr;
}

void* ZeusFunctionManager::ResolveVirtualAddressByObject(ZeusFunction* pFunc, const std::string& strClassName, void* pObject)
{
    if (!pFunc || !pFunc->bIsVirtual || pFunc->iVtableIndex < 0)
    {
        return nullptr;
    }

    if (pFunc->pOriginalAddress != nullptr)
    {
        this->m_pLatestPointer = pFunc->pOriginalAddress;
        return pFunc->pOriginalAddress;
    }

    const std::string strLookupClass = this->ResolveInheritanceClass(strClassName);

    if (!this->m_mapVTableCache.count(strLookupClass) && pObject != nullptr)
    {
        int iBaseOffset = this->m_mapBaseOffsets.count(strLookupClass) ? this->m_mapBaseOffsets[strLookupClass] : 0;
        uintptr_t uVptrAddress = reinterpret_cast<uintptr_t>(pObject) + iBaseOffset;
        void** pVTable = *reinterpret_cast<void***>(uVptrAddress);

        if (pVTable != nullptr)
        {
            this->m_mapVTableCache[strLookupClass] = pVTable;
        }
    }

    if (this->m_mapVTableCache.count(strLookupClass))
    {
        void* pTargetFunc = this->m_mapVTableCache[strLookupClass][pFunc->iVtableIndex];

        if (pTargetFunc != nullptr)
        {
            this->m_pLatestPointer = pTargetFunc;
            pFunc->pOriginalAddress = pTargetFunc;

            return pTargetFunc;
        }
    }

    return nullptr;
}

void* ZeusFunctionManager::ResolveVirtualAddress(ZeusFunction* pFunc, const std::string& strClassName, const std::string& strEntClass)
{
    if (!pFunc || !pFunc->bIsVirtual || pFunc->iVtableIndex < 0)
    {
        return nullptr;
    }

    // RAW METAL OVERRIDE: If the function was already resolved via signature/treemap, use it!
    if (pFunc->pOriginalAddress != nullptr)
    {
        this->m_pLatestPointer = pFunc->pOriginalAddress;
        return pFunc->pOriginalAddress;
    }

    const std::string strLookupClass = this->ResolveInheritanceClass(strClassName);

    // Fallback: Use Dummy Entity
    if (!this->m_mapVTableCache.count(strLookupClass) && !strEntClass.empty())
    {
        edict_t* pEdict = CREATE_ENTITY();

        if (pEdict != nullptr)
        {
            CALL_GAME_ENTITY(PLID, strEntClass.c_str(), &pEdict->v);

            if (pEdict->pvPrivateData != nullptr)
            {
                int iBaseOffset = this->m_mapBaseOffsets.count(strLookupClass) ? this->m_mapBaseOffsets[strLookupClass] : 0;
                uintptr_t uVptrAddress = reinterpret_cast<uintptr_t>(pEdict->pvPrivateData) + iBaseOffset;
                void** pVTable = *reinterpret_cast<void***>(uVptrAddress);

                if (pVTable != nullptr)
                {
                    this->m_mapVTableCache[strLookupClass] = pVTable;
                }
            }

            SAFE_REMOVE_EDICT(pEdict);
        }
    }

    if (this->m_mapVTableCache.count(strLookupClass))
    {
        void* pTargetFunc = this->m_mapVTableCache[strLookupClass][pFunc->iVtableIndex];

        if (pTargetFunc != nullptr)
        {
            this->m_pLatestPointer = pTargetFunc;
            pFunc->pOriginalAddress = pTargetFunc;

            return pTargetFunc;
        }
    }

    return nullptr;
}

ZeusFunction* ZeusFunctionManager::GetFunctionHandle(const std::string& strName, const std::string& strClass)
{
    std::string strKey = strClass.empty() ? strName : strClass + "::" + strName;
    auto it = m_mapFunctions.find(strKey);

    if (it == m_mapFunctions.end() || it->second == nullptr)
    {
        m_pLatestPointer = nullptr;
        return nullptr;
    }

    ZeusFunction* pFunc = it->second;

    if (pFunc->pOriginalAddress == nullptr && !pFunc->strSigil.empty())
    {
        pFunc->pOriginalAddress = this->ResolveSigilTarget(
            pFunc->strLibrary,
            pFunc->strSigil,
            pFunc->bHasSigilOffset,
            pFunc->iSigilOffset,
            pFunc->bExtractGlobal,
            &pFunc->bIsGlobalVar);

        #ifdef ZEUS_DEBUG
        if (pFunc->pOriginalAddress == nullptr)
        {
            Zeus::AmxxLogEx("[Debug] -> FAILURE: Runtime sigil scan failed to match sigil for: {}", strKey);
        }
        #endif
    }

    m_pLatestPointer = pFunc->pOriginalAddress;
    return pFunc;
}

ZeusFunction* ZeusFunctionManager::ResolveFunctionFromStruct(
    void* pStructAddress,
    const std::string& strStructName,
    const std::string& strMemberName,
    const std::string& strFuncName,
    std::string* pOutError)
{
    this->m_pLatestPointer = nullptr;

    if (pStructAddress == nullptr)
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Invalid null struct address provided.";
        }
        return nullptr;
    }

    if (g_pStructManager == nullptr || !g_pStructManager->HasStruct(strStructName))
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Struct definition '" + strStructName + "' was not found in gamedata.";
        }
        return nullptr;
    }

    ZeusStructMember* pMember = g_pStructManager->GetStructMember(strStructName, strMemberName);
    if (pMember == nullptr)
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Member '" + strMemberName + "' was not found in struct '" + strStructName + "'.";
        }
        return nullptr;
    }

    if (pMember->m_stArray.IsArray() || pMember->m_iByteSize != static_cast<int>(sizeof(void*)))
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Member '" + strStructName + "::" + strMemberName + "' is not a function pointer slot.";
        }
        return nullptr;
    }

    uint8_t* pFieldAddr = reinterpret_cast<uint8_t*>(pStructAddress) + pMember->m_iOffset;
    if (!this->IsAddressMapped(pFieldAddr, sizeof(void*)))
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Struct address for '" + strStructName + "::" + strMemberName + "' points to unmapped memory.";
        }
        return nullptr;
    }

    void* pRawTarget = nullptr;
    std::memcpy(&pRawTarget, pFieldAddr, sizeof(void*));
    if (pRawTarget == nullptr)
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Function pointer '" + strStructName + "::" + strMemberName + "' is null.";
        }
        return nullptr;
    }

    void* pResolvedTarget = this->ResolveThunk(pRawTarget);
    if (!this->IsAddressMapped(pResolvedTarget, 5))
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Function pointer '" + strStructName + "::" + strMemberName + "' points to unmapped executable memory.";
        }
        return nullptr;
    }

    std::string strTargetFunc = strFuncName.empty() ? strMemberName : strFuncName;
    std::string strClass = "";
    std::string strCleanName = strTargetFunc;
    size_t uScopePos = strTargetFunc.find("::");
    if (uScopePos != std::string::npos)
    {
        strClass = strTargetFunc.substr(0, uScopePos);
        strCleanName = strTargetFunc.substr(uScopePos + 2);
    }

    std::string strLookupKey = strClass.empty() ? strCleanName : (strClass + "::" + strCleanName);
    auto itBase = this->m_mapFunctions.find(strLookupKey);
    if (itBase == this->m_mapFunctions.end() || itBase->second == nullptr)
    {
        if (pOutError != nullptr)
        {
            *pOutError = "Function definition '" + strLookupKey + "' was not found in gamedata.";
        }
        return nullptr;
    }

    ZeusFunction* pBaseFunc = itBase->second;
    if (pBaseFunc->pOriginalAddress == nullptr || this->ResolveThunk(pBaseFunc->pOriginalAddress) == pResolvedTarget)
    {
        pBaseFunc->pOriginalAddress = pResolvedTarget;
        this->m_pLatestPointer = pResolvedTarget;
        return pBaseFunc;
    }

    std::string strCloneKey = strLookupKey + "@" + std::to_string(reinterpret_cast<uintptr_t>(pResolvedTarget));

    auto itClone = this->m_mapStructFunctions.find(strCloneKey);
    if (itClone != this->m_mapStructFunctions.end() && itClone->second != nullptr)
    {
        this->m_pLatestPointer = pResolvedTarget;
        return itClone->second;
    }

    ZeusFunction* pClone = new ZeusFunction(*pBaseFunc);
    pClone->pOriginalAddress = pResolvedTarget;
    pClone->bIsHooked = false;
    pClone->bIsGlobalVar = false;
    this->m_mapStructFunctions[strCloneKey] = pClone;
    this->m_pLatestPointer = pResolvedTarget;
    return pClone;
}

ZeusVariable* ZeusFunctionManager::GetVariableHandle(const std::string& strName)
{
    auto it = m_mapVariables.find(strName);
    if (it == m_mapVariables.end() || it->second == nullptr)
    {
        return nullptr;
    }

    ZeusVariable* pVar = it->second;
    if (pVar->pAddress == nullptr && !pVar->strSigil.empty())
    {
        pVar->pAddress = this->ResolveSigilTarget(
            pVar->strLibrary,
            pVar->strSigil,
            pVar->bHasSigilOffset,
            pVar->iSigilOffset,
            true,
            nullptr);
    }

    m_pLatestPointer = pVar->pAddress;
    return pVar;
}

void* ZeusFunctionManager::GetTargetAddress(const std::string& strName, bool bIsSuper)
{
    auto it = this->m_mapFunctions.find(strName);

    if (it == this->m_mapFunctions.end())
    {
        return (void*)ZeusInvalidFunction;
    }

    ZeusFunction* pFunc = it->second;
    this->m_pLatestPointer = pFunc->pOriginalAddress;

    // Because we use the "ToggleHook Bypass" maneuver for clean calls,
    // the physical target address is ALWAYS the original address.
    // The execution logic (Internal_DispatchCall) handles the bypass, not a separate memory address.
    return pFunc->pOriginalAddress;
}

int ZeusFunctionManager::GetArrayElementByteSize(const std::string& strType)
{
    if (this->IsEntityClass(strType) ||
        (!strType.empty() && strType.back() == '*' && this->IsEntityClass(strType.substr(0, strType.size() - 1))))
    {
        return 4;
    }

    ZeusTypeConfig* pCfg = (this->m_pTypeParser != nullptr) ? this->m_pTypeParser->GetType(strType) : nullptr;
    if (pCfg != nullptr)
    {
        if (pCfg->szHandler == "EhandleHandler")
        {
            return 8;
        }
        if (pCfg->iElementByteSize > 0)
        {
            return pCfg->iElementByteSize;
        }
        if (pCfg->iSize > 0)
        {
            return pCfg->iSize;
        }
    }

    return 4;
}

void ZeusFunctionManager::NormalizeTypeArraySpec(const std::string& strType, ZeusArraySpec& stInOutSpec)
{
    if (!stInOutSpec.IsArray() || this->m_pTypeParser == nullptr)
    {
        return;
    }

    ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(strType);
    if (pCfg != nullptr && pCfg->iElementCount > 1)
    {
        stInOutSpec.vecDims.push_back(pCfg->iElementCount);
        stInOutSpec.RecalculateTotal();
    }
}

bool ZeusFunctionManager::ReadNativeArrayToCells(
    const void* pNativeBase,
    const std::string& strType,
    const ZeusArraySpec& stArray,
    std::vector<cell>& vecOutCells)
{
    vecOutCells.clear();
    if (!stArray.IsArray())
    {
        return false;
    }

    size_t uTotal = static_cast<size_t>(stArray.iTotalElements);
    vecOutCells.assign(uTotal, 0);

    if (pNativeBase == nullptr || reinterpret_cast<uintptr_t>(pNativeBase) < 0x10000u)
    {
        return true;
    }

    ZeusTypeConfig* pCfg = (this->m_pTypeParser != nullptr) ? this->m_pTypeParser->GetType(strType) : nullptr;

    // 1. EHANDLE Array
    if (pCfg != nullptr && pCfg->szHandler == "EhandleHandler")
    {
        const EHANDLE* pEh = reinterpret_cast<const EHANDLE*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            edict_t* pEdict = const_cast<EHANDLE&>(pEh[i]).Get();
            vecOutCells[i] = static_cast<cell>(this->m_TypeConversion.EdictToId(pEdict));
        }
        return true;
    }

    // 2. Entity Pointer Array (e.g. edict_t*[32] or CBaseEntity**)
    std::string strEntCandidate = strType;
    if (!this->IsEntityClass(strEntCandidate) && !strEntCandidate.empty() && strEntCandidate.back() == '*')
    {
        strEntCandidate.pop_back();
    }

    if (this->IsEntityClass(strEntCandidate))
    {
        void* const* ppEnts = reinterpret_cast<void* const*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            vecOutCells[i] = this->ConvertEntityPointerToId(ppEnts[i], strEntCandidate);
        }
        return true;
    }

    // 3. Floating-Point Array (float / double / float* / Vector)
    if (pCfg != nullptr && pCfg->szBaseType == "float")
    {
        if (this->GetArrayElementByteSize(strType) == 8)
        {
            const double* pDb = reinterpret_cast<const double*>(pNativeBase);
            for (size_t i = 0; i < uTotal; i++)
            {
                float flConv = static_cast<float>(pDb[i]);
                vecOutCells[i] = amx_ftoc(flConv);
            }
        }
        else
        {
            const float* pFl = reinterpret_cast<const float*>(pNativeBase);
            for (size_t i = 0; i < uTotal; i++)
            {
                vecOutCells[i] = amx_ftoc(pFl[i]);
            }
        }
        return true;
    }

    // 4. Integer / Boolean / Byte / Short / Pointer Array
    int iElemBytes = this->GetArrayElementByteSize(strType);
    bool bIsUnsigned = (pCfg != nullptr) ? pCfg->bIsUnsigned : false;
    bool bIsBool = (pCfg != nullptr) ? pCfg->bIsBoolean : false;

    if (iElemBytes == 1)
    {
        const uint8_t* pU8 = reinterpret_cast<const uint8_t*>(pNativeBase);
        const int8_t* pI8 = reinterpret_cast<const int8_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsUnsigned ? static_cast<cell>(pU8[i]) : static_cast<cell>(pI8[i]);
            vecOutCells[i] = bIsBool ? ((cVal != 0) ? 1 : 0) : cVal;
        }
    }
    else if (iElemBytes == 2)
    {
        const uint16_t* pU16 = reinterpret_cast<const uint16_t*>(pNativeBase);
        const int16_t* pI16 = reinterpret_cast<const int16_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsUnsigned ? static_cast<cell>(pU16[i]) : static_cast<cell>(pI16[i]);
            vecOutCells[i] = bIsBool ? ((cVal != 0) ? 1 : 0) : cVal;
        }
    }
    else
    {
        const uint32_t* pU32 = reinterpret_cast<const uint32_t*>(pNativeBase);
        const int32_t* pI32 = reinterpret_cast<const int32_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsUnsigned ? static_cast<cell>(pU32[i]) : static_cast<cell>(pI32[i]);
            vecOutCells[i] = bIsBool ? ((cVal != 0) ? 1 : 0) : cVal;
        }
    }

    return true;
}

bool ZeusFunctionManager::WriteCellsToNativeArray(
    void* pNativeBase,
    const std::string& strType,
    const ZeusArraySpec& stArray,
    const std::vector<cell>& vecInCells)
{
    if (pNativeBase == nullptr || !stArray.IsArray())
    {
        return false;
    }

    size_t uTotal = std::min(static_cast<size_t>(stArray.iTotalElements), vecInCells.size());
    ZeusTypeConfig* pCfg = (this->m_pTypeParser != nullptr) ? this->m_pTypeParser->GetType(strType) : nullptr;

    // 1. EHANDLE Array
    if (pCfg != nullptr && pCfg->szHandler == "EhandleHandler")
    {
        EHANDLE* pEh = reinterpret_cast<EHANDLE*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            pEh[i].Set(this->m_TypeConversion.IdToEdict(static_cast<int>(vecInCells[i])));
        }
        return true;
    }

    // 2. Entity Pointer Array
    std::string strEntCandidate = strType;
    if (!this->IsEntityClass(strEntCandidate) && !strEntCandidate.empty() && strEntCandidate.back() == '*')
    {
        strEntCandidate.pop_back();
    }

    if (this->IsEntityClass(strEntCandidate))
    {
        void** ppEnts = reinterpret_cast<void**>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            ppEnts[i] = this->ConvertEntityIdToPointer(static_cast<int>(vecInCells[i]), strEntCandidate);
        }
        return true;
    }

    // 3. Floating-Point Array
    if (pCfg != nullptr && pCfg->szBaseType == "float")
    {
        if (this->GetArrayElementByteSize(strType) == 8)
        {
            double* pDb = reinterpret_cast<double*>(pNativeBase);
            for (size_t i = 0; i < uTotal; i++)
            {
                pDb[i] = static_cast<double>(amx_ctof(vecInCells[i]));
            }
        }
        else
        {
            float* pFl = reinterpret_cast<float*>(pNativeBase);
            for (size_t i = 0; i < uTotal; i++)
            {
                pFl[i] = amx_ctof(vecInCells[i]);
            }
        }
        return true;
    }

    // 4. Integer / Boolean / Byte / Short / Pointer Array
    int iElemBytes = this->GetArrayElementByteSize(strType);
    bool bIsBool = (pCfg != nullptr) ? pCfg->bIsBoolean : false;

    if (iElemBytes == 1)
    {
        uint8_t* pU8 = reinterpret_cast<uint8_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsBool ? ((vecInCells[i] != 0) ? 1 : 0) : vecInCells[i];
            pU8[i] = static_cast<uint8_t>(cVal);
        }
    }
    else if (iElemBytes == 2)
    {
        uint16_t* pU16 = reinterpret_cast<uint16_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsBool ? ((vecInCells[i] != 0) ? 1 : 0) : vecInCells[i];
            pU16[i] = static_cast<uint16_t>(cVal);
        }
    }
    else
    {
        uint32_t* pU32 = reinterpret_cast<uint32_t*>(pNativeBase);
        for (size_t i = 0; i < uTotal; i++)
        {
            cell cVal = bIsBool ? ((vecInCells[i] != 0) ? 1 : 0) : vecInCells[i];
            pU32[i] = static_cast<uint32_t>(cVal);
        }
    }

    return true;
}

// Pawn 2D+ arrays prepend a tree of relative byte-offset cells before each
// row/subarray. Walk the indirection headers and validate every span inside AMX data+stack.
bool ZeusFunctionManager::FlattenPawnArrayToCells(
    AMX* pAmx,
    cell* pAmxBase,
    const ZeusArraySpec& stArray,
    std::vector<cell>& vecOutCells)
{
    vecOutCells.clear();
    if (pAmxBase == nullptr || !stArray.IsArray())
    {
        return false;
    }

    uintptr_t uDataStart = 0;
    uintptr_t uDataEnd = 0;
    if (pAmx != nullptr)
    {
        cell* pZero = MF_GetAmxAddr(pAmx, 0);
        if (pZero != nullptr && pAmx->stp > 0)
        {
            uDataStart = reinterpret_cast<uintptr_t>(pZero);
            uDataEnd = uDataStart + static_cast<uintptr_t>(pAmx->stp);
        }
    }

    auto IsCellRangeValid = [&](const cell* pPtr, size_t uCount) -> bool
        {
            if (pPtr == nullptr)
            {
                return false;
            }
            if (uDataEnd == 0)
            {
                return true;
            }
            uintptr_t uBeg = reinterpret_cast<uintptr_t>(pPtr);
            uintptr_t uEnd = uBeg + uCount * sizeof(cell);
            return (uBeg >= uDataStart && uEnd >= uBeg && uEnd <= uDataEnd);
        };

    if (!stArray.IsMultiDim())
    {
        size_t uTotal = static_cast<size_t>(stArray.iTotalElements);
        if (!IsCellRangeValid(pAmxBase, uTotal))
        {
            return false;
        }
        vecOutCells.assign(pAmxBase, pAmxBase + uTotal);
        return true;
    }

    vecOutCells.reserve(static_cast<size_t>(stArray.iTotalElements));

    auto WalkRead = [&](auto& self, const cell* pLevel, size_t uDepth) -> bool
        {
            size_t uDim = static_cast<size_t>(stArray.vecDims[uDepth]);
            if (!IsCellRangeValid(pLevel, uDim))
            {
                return false;
            }

            if (uDepth + 1 == stArray.vecDims.size())
            {
                vecOutCells.insert(vecOutCells.end(), pLevel, pLevel + uDim);
                return true;
            }

            for (size_t idx = 0; idx < uDim; idx++)
            {
                cell cRelBytes = pLevel[idx];
                cell cMinBytes = static_cast<cell>((uDim - idx) * sizeof(cell));
                if (cRelBytes < cMinBytes || (cRelBytes % static_cast<cell>(sizeof(cell))) != 0)
                {
                    return false;
                }

                uintptr_t uChildAddr = reinterpret_cast<uintptr_t>(&pLevel[idx]) + static_cast<uintptr_t>(cRelBytes);
                if (!self(self, reinterpret_cast<const cell*>(uChildAddr), uDepth + 1))
                {
                    return false;
                }
            }
            return true;
        };

    if (WalkRead(WalkRead, pAmxBase, 0))
    {
        return true;
    }

    // Graceful fallback if the caller passed a flat 1D Pawn array of iTotalElements cells
    vecOutCells.clear();
    size_t uTotal = static_cast<size_t>(stArray.iTotalElements);
    if (IsCellRangeValid(pAmxBase, uTotal))
    {
        vecOutCells.assign(pAmxBase, pAmxBase + uTotal);
        return true;
    }

    return false;
}

// Writes flat C++ cells back into a Pawn 1D or N-dimensional array without
// disturbing Pawn's relative row-offset headers.
bool ZeusFunctionManager::UnflattenCellsToPawnArray(
    AMX* pAmx,
    cell* pAmxBase,
    const ZeusArraySpec& stArray,
    const std::vector<cell>& vecInCells)
{
    if (pAmxBase == nullptr || !stArray.IsArray() || vecInCells.empty())
    {
        return false;
    }

    uintptr_t uDataStart = 0;
    uintptr_t uDataEnd = 0;
    if (pAmx != nullptr)
    {
        cell* pZero = MF_GetAmxAddr(pAmx, 0);
        if (pZero != nullptr && pAmx->stp > 0)
        {
            uDataStart = reinterpret_cast<uintptr_t>(pZero);
            uDataEnd = uDataStart + static_cast<uintptr_t>(pAmx->stp);
        }
    }

    auto IsCellRangeValid = [&](const cell* pPtr, size_t uCount) -> bool
        {
            if (pPtr == nullptr)
            {
                return false;
            }
            if (uDataEnd == 0)
            {
                return true;
            }
            uintptr_t uBeg = reinterpret_cast<uintptr_t>(pPtr);
            uintptr_t uEnd = uBeg + uCount * sizeof(cell);
            return (uBeg >= uDataStart && uEnd >= uBeg && uEnd <= uDataEnd);
        };

    if (!stArray.IsMultiDim())
    {
        size_t uCopy = std::min(static_cast<size_t>(stArray.iTotalElements), vecInCells.size());
        if (!IsCellRangeValid(pAmxBase, uCopy))
        {
            return false;
        }
        std::memcpy(pAmxBase, vecInCells.data(), uCopy * sizeof(cell));
        return true;
    }

    // First verify multi-dimensional Pawn indirection table before writing any cells
    auto VerifyOnly = [&](auto& self, const cell* pLevel, size_t uDepth) -> bool
        {
            size_t uDim = static_cast<size_t>(stArray.vecDims[uDepth]);
            if (!IsCellRangeValid(pLevel, uDim))
            {
                return false;
            }

            if (uDepth + 1 == stArray.vecDims.size())
            {
                return true;
            }

            for (size_t idx = 0; idx < uDim; idx++)
            {
                cell cRelBytes = pLevel[idx];
                cell cMinBytes = static_cast<cell>((uDim - idx) * sizeof(cell));
                if (cRelBytes < cMinBytes || (cRelBytes % static_cast<cell>(sizeof(cell))) != 0)
                {
                    return false;
                }

                uintptr_t uChildAddr = reinterpret_cast<uintptr_t>(&pLevel[idx]) + static_cast<uintptr_t>(cRelBytes);
                if (!self(self, reinterpret_cast<const cell*>(uChildAddr), uDepth + 1))
                {
                    return false;
                }
            }
            return true;
        };

    if (VerifyOnly(VerifyOnly, pAmxBase, 0))
    {
        size_t uCursor = 0;
        auto WalkWrite = [&](auto& self, cell* pLevel, size_t uDepth) -> void
            {
                size_t uDim = static_cast<size_t>(stArray.vecDims[uDepth]);
                if (uDepth + 1 == stArray.vecDims.size())
                {
                    for (size_t k = 0; k < uDim && uCursor < vecInCells.size(); k++)
                    {
                        pLevel[k] = vecInCells[uCursor++];
                    }
                    return;
                }

                for (size_t idx = 0; idx < uDim; idx++)
                {
                    uintptr_t uChildAddr = reinterpret_cast<uintptr_t>(&pLevel[idx]) + static_cast<uintptr_t>(pLevel[idx]);
                    self(self, reinterpret_cast<cell*>(uChildAddr), uDepth + 1);
                }
            };

        WalkWrite(WalkWrite, pAmxBase, 0);
        return true;
    }

    // Fallback if caller passed a flat 1D Pawn array of iTotalElements cells
    size_t uCopy = std::min(static_cast<size_t>(stArray.iTotalElements), vecInCells.size());
    if (IsCellRangeValid(pAmxBase, uCopy))
    {
        std::memcpy(pAmxBase, vecInCells.data(), uCopy * sizeof(cell));
        return true;
    }

    return false;
}

// Packs flat cells into a contiguous Pawn array image (including relative
// byte-offset headers for 2D+ hooks passed via MF_PrepareCellArrayA).
void ZeusFunctionManager::BuildPawnArrayImage(
    const ZeusArraySpec& stArray,
    const std::vector<cell>& vecFlatCells,
    std::vector<cell>& vecOutPawnImg)
{
    vecOutPawnImg.clear();
    if (!stArray.IsArray())
    {
        return;
    }

    if (!stArray.IsMultiDim())
    {
        size_t uTotal = static_cast<size_t>(stArray.iTotalElements);
        vecOutPawnImg.assign(uTotal, 0);
        size_t uCopy = std::min(uTotal, vecFlatCells.size());
        if (uCopy > 0)
        {
            std::memcpy(vecOutPawnImg.data(), vecFlatCells.data(), uCopy * sizeof(cell));
        }
        return;
    }

    size_t uTotalPawnCells = stArray.ComputePawnCellCount(0);
    vecOutPawnImg.assign(uTotalPawnCells, 0);

    size_t uCursor = 0;
    auto WriteSubTree = [&](auto& self, size_t uTableCellIdx, size_t uDepth) -> void
        {
            size_t uDim = static_cast<size_t>(stArray.vecDims[uDepth]);
            if (uDepth + 1 == stArray.vecDims.size())
            {
                for (size_t k = 0; k < uDim; k++)
                {
                    vecOutPawnImg[uTableCellIdx + k] = (uCursor < vecFlatCells.size()) ? vecFlatCells[uCursor++] : 0;
                }
                return;
            }

            size_t uChildSubtreeCells = stArray.ComputePawnCellCount(uDepth + 1);
            size_t uFirstChildCellIdx = uTableCellIdx + uDim;

            for (size_t r = 0; r < uDim; r++)
            {
                size_t uThisChildIdx = uFirstChildCellIdx + r * uChildSubtreeCells;
                vecOutPawnImg[uTableCellIdx + r] = static_cast<cell>((uThisChildIdx - (uTableCellIdx + r)) * sizeof(cell));
                self(self, uThisChildIdx, uDepth + 1);
            }
        };

    WriteSubTree(WriteSubTree, 0, 0);
}

void ZeusFunctionManager::ExtractPawnArrayImageCells(
    const ZeusArraySpec& stArray,
    const std::vector<cell>& vecPawnImg,
    std::vector<cell>& vecOutFlatCells)
{
    vecOutFlatCells.clear();
    if (!stArray.IsArray() || vecPawnImg.empty())
    {
        return;
    }

    if (!stArray.IsMultiDim())
    {
        size_t uCopy = std::min(static_cast<size_t>(stArray.iTotalElements), vecPawnImg.size());
        vecOutFlatCells.assign(vecPawnImg.begin(), vecPawnImg.begin() + static_cast<std::ptrdiff_t>(uCopy));
        return;
    }

    vecOutFlatCells.reserve(static_cast<size_t>(stArray.iTotalElements));

    auto ReadSubTree = [&](auto& self, size_t uTableCellIdx, size_t uDepth) -> void
        {
            size_t uDim = static_cast<size_t>(stArray.vecDims[uDepth]);
            if (uDepth + 1 == stArray.vecDims.size())
            {
                for (size_t k = 0; k < uDim && (uTableCellIdx + k) < vecPawnImg.size(); k++)
                {
                    vecOutFlatCells.push_back(vecPawnImg[uTableCellIdx + k]);
                }
                return;
            }

            size_t uChildSubtreeCells = stArray.ComputePawnCellCount(uDepth + 1);
            size_t uFirstChildCellIdx = uTableCellIdx + uDim;

            for (size_t r = 0; r < uDim; r++)
            {
                size_t uThisChildIdx = uFirstChildCellIdx + r * uChildSubtreeCells;
                self(self, uThisChildIdx, uDepth + 1);
            }
        };

    ReadSubTree(ReadSubTree, 0, 0);
}

bool ZeusFunctionManager::ReadNativeArrayToPawn(
    AMX* pAmx,
    cell cAmxParam,
    const void* pNativeBase,
    const std::string& strType,
    const ZeusArraySpec& stArray)
{
    if (pAmx == nullptr || pNativeBase == nullptr || !stArray.IsArray())
    {
        return false;
    }

    cell* pAmxBase = MF_GetAmxAddr(pAmx, cAmxParam);
    if (pAmxBase == nullptr)
    {
        return false;
    }

    std::vector<cell> vecCells;
    if (!this->ReadNativeArrayToCells(pNativeBase, strType, stArray, vecCells))
    {
        return false;
    }

    return this->UnflattenCellsToPawnArray(pAmx, pAmxBase, stArray, vecCells);
}

bool ZeusFunctionManager::WritePawnToNativeArray(
    AMX* pAmx,
    cell cAmxParam,
    void* pNativeBase,
    const std::string& strType,
    const ZeusArraySpec& stArray)
{
    if (pAmx == nullptr || pNativeBase == nullptr || !stArray.IsArray())
    {
        return false;
    }

    cell* pAmxBase = MF_GetAmxAddr(pAmx, cAmxParam);
    if (pAmxBase == nullptr)
    {
        return false;
    }

    std::vector<cell> vecCells;
    if (!this->FlattenPawnArrayToCells(pAmx, pAmxBase, stArray, vecCells))
    {
        return false;
    }

    return this->WriteCellsToNativeArray(pNativeBase, strType, stArray, vecCells);
}

void ZeusFunctionManager::SyncCallArrayOutputs(const std::vector<ZeusCallArrayBinding>& vecBindings)
{
    for (const ZeusCallArrayBinding& stBind : vecBindings)
    {
        if (stBind.pAmxBase == nullptr || stBind.vecNativeBytes.empty() || !stBind.stArray.IsArray())
        {
            continue;
        }

        std::vector<cell> vecUpdatedCells;
        if (this->ReadNativeArrayToCells(stBind.vecNativeBytes.data(), stBind.strType, stBind.stArray, vecUpdatedCells))
        {
            this->UnflattenCellsToPawnArray(stBind.pAmx, stBind.pAmxBase, stBind.stArray, vecUpdatedCells);
        }
    }
}

void* ZeusFunctionManager::GetTemporaryPoolPointer(cell* hPlugin, int iElements)
{
    this->m_iPoolIndex = (this->m_iPoolIndex + 1) % MAX_TEMP_STRUCTS;

    for (int j = 0; j < iElements && j < MAX_STRUCT_ELEMENTS; j++)
    {
        this->m_flTempPool[this->m_iPoolIndex][j] = amx_ctof(hPlugin[j]);
    }

    return static_cast<void*>(this->m_flTempPool[this->m_iPoolIndex]);
}

cell* ZeusFunctionManager::ResolvePawnCellPointer(AMX* pAmx, cell iRawValue) const
{
    if (pAmx == nullptr || iRawValue < 0 || pAmx->stp <= 0 ||
        static_cast<uintptr_t>(iRawValue) + sizeof(cell) > static_cast<uintptr_t>(pAmx->stp))
    {
        return nullptr;
    }

    return MF_GetAmxAddr(pAmx, iRawValue);
}

cell ZeusFunctionManager::UnwrapPawnCell(AMX* pAmx, cell iRawValue)
{
    cell* pActualAddress = this->ResolvePawnCellPointer(pAmx, iRawValue);
    return (pActualAddress != nullptr) ? *pActualAddress : iRawValue;
}

ZeusArraySpec ZeusFunctionManager::MakeScalarArraySpec()
{
    ZeusArraySpec stScalar;
    stScalar.vecDims.push_back(1);
    stScalar.RecalculateTotal();
    return stScalar;
}

cell ZeusFunctionManager::ReadScalarReferenceToCell(const void* pNativePtr, const std::string& strType)
{
    if (pNativePtr == nullptr || reinterpret_cast<uintptr_t>(pNativePtr) < 0x10000u)
    {
        return 0;
    }

    std::vector<cell> vecCells;
    if (this->ReadNativeArrayToCells(pNativePtr, strType, MakeScalarArraySpec(), vecCells) && !vecCells.empty())
    {
        return vecCells[0];
    }

    return 0;
}

bool ZeusFunctionManager::WriteScalarCellToNative(void* pNativePtr, const std::string& strType, cell cValue)
{
    if (pNativePtr == nullptr || reinterpret_cast<uintptr_t>(pNativePtr) < 0x10000u)
    {
        return false;
    }

    std::vector<cell> vecCells(1, cValue);
    return this->WriteCellsToNativeArray(pNativePtr, strType, MakeScalarArraySpec(), vecCells);
}

bool ZeusFunctionManager::PrepareStack(AMX* hPlugin, ZeusFunction* pFunc, cell* pParams, std::vector<std::uint32_t>& vecStack, std::vector<ZeusCallArrayBinding>* pvecOutBindings, int iFirstPawnArgIndex)
{
    if (pvecOutBindings != nullptr)
    {
        pvecOutBindings->clear();
        pvecOutBindings->reserve(pFunc->vecArgumentTypes.size());
    }

    int iPawnParamIndex = (iFirstPawnArgIndex >= 1) ? iFirstPawnArgIndex : 2;
    int iPassedParams = static_cast<int>(pParams[0] / sizeof(cell));
    int iExpectedFuncArgs = (pFunc->strClassName.empty() ? 0 : 1) + static_cast<int>(pFunc->vecArgumentTypes.size());
    int iRequiredTotalParams = (iPawnParamIndex - 1) + iExpectedFuncArgs;

    if (iPassedParams < iRequiredTotalParams)
    {
        MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Function '%s' expects %d argument(s), but only %d provided.",
            pFunc->strName.c_str(),
            iExpectedFuncArgs,
            iPassedParams - (iPawnParamIndex - 1));
        return false;
    }

    if (!pFunc->strClassName.empty())
    {
        cell iRawVal = pParams[iPawnParamIndex];
        cell iActualId = this->UnwrapPawnCell(hPlugin, iRawVal);

        void* pInstance = nullptr;

        if (this->IsEntityClass(pFunc->strClassName))
        {
            pInstance = this->ConvertEntityIdToPointer(static_cast<int>(iActualId), pFunc->strClassName);

            // TRACER 1: The Entity Conversion Failure
            if (pInstance == nullptr)
            {
                #ifdef ZEUS_DEBUG
                Zeus::AmxxLogEx("[Launcher] PrepareStack Abort: Failed to convert ID {} to pointer for class {}", iActualId, pFunc->strClassName);
                #endif
                return false;
            }
        }
        else
        {
            // TRACER 2: The Non-Entity ID Rejection
            if (iActualId > 0 && iActualId <= gpGlobals->maxEntities)
            {
                #ifdef ZEUS_DEBUG
                Zeus::AmxxLogEx("[Launcher] PrepareStack Abort: Non-entity class {} received an entity ID {}", pFunc->strClassName, iActualId);
                #endif
                return false;
            }

            pInstance = reinterpret_cast<void*>(iActualId);
        }

        vecStack.push_back(reinterpret_cast<std::uint32_t>(pInstance));
        iPawnParamIndex++;
    }

    int iStringBufferId = 0;

    for (size_t i = 0; i < pFunc->vecArgumentTypes.size(); i++)
    {
        std::string strType = pFunc->vecArgumentTypes[i];
        const ZeusArraySpec& stArgArray = (i < pFunc->vecArgumentArrays.size()) ? pFunc->vecArgumentArrays[i] : ZeusArraySpec();
        cell iRawArg = pParams[i + iPawnParamIndex];

        ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(strType);

        if (stArgArray.IsArray())
        {
            cell* pAmxBase = MF_GetAmxAddr(hPlugin, iRawArg);
            if (pAmxBase == nullptr)
            {
                vecStack.push_back(0);
                continue;
            }

            int iElemBytes = this->GetArrayElementByteSize(strType);
            bool bDirectZeroCopy1D = (!stArgArray.IsMultiDim() &&
                iElemBytes == 4 &&
                pCfg != nullptr &&
                !pCfg->bIsBoolean &&
                pCfg->szHandler == "none" &&
                !this->IsEntityClass(strType) &&
                !(!strType.empty() && strType.back() == '*' && this->IsEntityClass(strType.substr(0, strType.size() - 1))));

            if (bDirectZeroCopy1D)
            {
                // 1D 4-byte int/float array: AMX VM memory is contiguous, aligned, and bit-compatible
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pAmxBase));
            }
            else if (pvecOutBindings != nullptr)
            {
                ZeusCallArrayBinding stBind;
                stBind.pAmx = hPlugin;
                stBind.pAmxBase = pAmxBase;
                stBind.strType = strType;
                stBind.stArray = stArgArray;
                stBind.vecNativeBytes.assign(static_cast<size_t>(stArgArray.iTotalElements) * static_cast<size_t>(iElemBytes), 0);

                std::vector<cell> vecFlat;
                if (this->FlattenPawnArrayToCells(hPlugin, pAmxBase, stArgArray, vecFlat))
                {
                    this->WriteCellsToNativeArray(stBind.vecNativeBytes.data(), strType, stArgArray, vecFlat);
                }

                pvecOutBindings->push_back(std::move(stBind));
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pvecOutBindings->back().vecNativeBytes.data()));
            }
            else
            {
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pAmxBase));
            }
        }
        else if (pCfg && pCfg->bIsComplexStruct)
        {
            cell* pData = MF_GetAmxAddr(hPlugin, iRawArg);

            if (pCfg->ePassMechanism == Pass_Value)
            {
                // WINDOWS (Vector): Unpack the struct and push elements directly to the stack
                for (int j = 0; j < pCfg->iElementCount; j++)
                {
                    vecStack.push_back(static_cast<std::uint32_t>(pData[j]));
                }
            }
            else
            {
                // LINUX (Vector) OR ALL POINTERS (Vector*, Vector&)
                // Bypass the temporary pool entirely. pData points directly into the AMXX 
                // virtual machine memory, which is 100% alive, aligned, and bit-compatible.
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pData));
            }
        }
        else if (this->m_pTypeParser && ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szString = MF_GetAmxString(hPlugin, iRawArg, (iStringBufferId++) & 3, nullptr);
            vecStack.push_back(reinterpret_cast<std::uint32_t>(szString));
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            // string_t requires engine string pool allocation
            const char* szString = MF_GetAmxString(hPlugin, iRawArg, (iStringBufferId++) & 3, nullptr);
            vecStack.push_back(static_cast<std::uint32_t>(ALLOC_STRING(szString)));
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            // EHANDLE is strictly 8 bytes (edict_t* + serial number)
            cell iPawnId = this->UnwrapPawnCell(hPlugin, iRawArg);
            edict_t* pEdict = this->m_TypeConversion.IdToEdict(static_cast<int>(iPawnId));

            vecStack.push_back(reinterpret_cast<std::uint32_t>(pEdict));
            vecStack.push_back(pEdict ? pEdict->serialnumber : 0);
        }
        else if (!stArgArray.IsArray() && !this->IsEntityClass(strType) && ZeusFunctionManager::IsScalarReferenceType(pCfg))
        {
            cell* pAmxCell = this->ResolvePawnCellPointer(hPlugin, iRawArg);
            if (pAmxCell == nullptr)
            {
                MF_LogError(hPlugin, AMX_ERR_NATIVE, "Zeus: Invalid reference argument %zu for '%s'.", i + 1, pFunc->strName.c_str());
                return false;
            }

            const int iElemBytes = this->GetArrayElementByteSize(strType);
            if (iElemBytes == 4 && !pCfg->bIsBoolean)
            {
                // 4-byte scalar references (int&, unsigned int&, float&) bind directly to the AMX cell
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pAmxCell));
            }
            else if (pvecOutBindings != nullptr)
            {
                ZeusCallArrayBinding stBind;
                stBind.pAmx = hPlugin;
                stBind.pAmxBase = pAmxCell;
                stBind.strType = strType;
                stBind.stArray = MakeScalarArraySpec();
                stBind.vecNativeBytes.assign(static_cast<size_t>(iElemBytes), 0);

                this->WriteScalarCellToNative(stBind.vecNativeBytes.data(), strType, *pAmxCell);
                pvecOutBindings->push_back(std::move(stBind));
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pvecOutBindings->back().vecNativeBytes.data()));
            }
            else
            {
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pAmxCell));
            }
        }
        else
        {
            cell iUnwrappedVal = this->UnwrapPawnCell(hPlugin, iRawArg);

            if (this->IsEntityClass(strType))
            {
                void* pTargetPointer = this->ConvertEntityIdToPointer(static_cast<int>(iUnwrappedVal), strType);
                vecStack.push_back(reinterpret_cast<std::uint32_t>(pTargetPointer));
            }
            else if (pCfg != nullptr && pCfg->szBaseType == "float" && pCfg->iSize == 8 && pCfg->ePassMechanism == Pass_Value)
            {
                double dVal = static_cast<double>(amx_ctof(iUnwrappedVal));
                std::uint32_t uWords[2] = { 0, 0 };
                std::memcpy(uWords, &dVal, sizeof(double));
                vecStack.push_back(uWords[0]);
                vecStack.push_back(uWords[1]);
            }
            else
            {
                vecStack.push_back(static_cast<std::uint32_t>(iUnwrappedVal));
            }
        }
    }

    return true;
}

cell ZeusFunctionManager::ExecuteFunction(ZeusFunction* pFn, void* pTarget, const std::vector<std::uint32_t>& vecStack, bool bReturnsFloat)
{
    if (!pFn)
    {
        return 0;
    }

    if (pFn->bIsGlobalVar && pTarget == nullptr)
    {
        Zeus::AmxxLogEx("Error: Cannot execute '{}'; handle points to a global variable address, not a function.", pFn->strName);
        return 0;
    }

    void* pActualAddress = (pTarget != nullptr) ? pTarget : pFn->pOriginalAddress;

    if (!pActualAddress)
    {
        return 0;
    }

    std::vector<std::uint32_t> vecFinalStack = vecStack;
    float flReturnBuffer[3] = { 0.0f, 0.0f, 0.0f };

    this->m_vecLastArrayResult.clear();
    this->m_stLastArraySpec = ZeusArraySpec();

    ZeusTypeConfig* pRetCfg = this->m_pTypeParser->GetType(pFn->strReturnType);
    bool bUseHiddenPointer = false;
    int iStructRetBytes = 0;
    bool bUseStructSret = this->UsesHiddenStructReturn(pFn, &iStructRetBytes);
    void* pStructRetBuf = nullptr;
    void* pThisPointer = nullptr;
    std::uint32_t uCalleePopBytes = 0;

    #ifdef ZEUS_IS_WINDOWS
    // 1. EXTRACT THE 'THIS' POINTER (Windows Only)
    // MSVC requires 'this' to be in the ECX register, NOT on the stack.
    if (pFn->eCallConv == ZeusCall_Thiscall && !vecFinalStack.empty())
    {
        pThisPointer = reinterpret_cast<void*>(vecFinalStack.front());
        vecFinalStack.erase(vecFinalStack.begin());
    }
    #endif

    // 2. INJECT THE HIDDEN RETURN POINTER
    // If returning a complex struct (like Vector or pmtrace_t), x86 pushes a buffer pointer
    // to the stack. We MUST do this AFTER extracting the 'this' pointer!
    if (bUseStructSret)
    {
        pStructRetBuf = this->AllocateTempStructReturnBuffer(static_cast<size_t>(iStructRetBytes));
        vecFinalStack.insert(vecFinalStack.begin(), reinterpret_cast<std::uint32_t>(pStructRetBuf));
        #ifndef ZEUS_IS_WINDOWS
        if (pFn->eCallConv == ZeusCall_Cdecl)
        {
            uCalleePopBytes = 4;
        }
        #endif
    }
    else if (this->UsesHiddenComplexTypeReturn(pFn))
    {
        bUseHiddenPointer = true;
        vecFinalStack.insert(vecFinalStack.begin(), reinterpret_cast<std::uint32_t>(&flReturnBuffer));
        #ifndef ZEUS_IS_WINDOWS
        if (pFn->eCallConv == ZeusCall_Cdecl)
        {
            uCalleePopBytes = 4;
        }
        #endif
    }

    // 3. Delegate execution to the JIT bridge
    cell iRawResult = ZeusJit::Execute(pActualAddress, vecFinalStack, pFn->eCallConv, bReturnsFloat, pThisPointer, uCalleePopBytes);

    // 4. POST-PROCESS RESULTS
    if (bUseStructSret)
    {
        this->m_pLatestPointer = pStructRetBuf;
        return reinterpret_cast<cell>(pStructRetBuf);
    }
    if (pFn->stReturnArray.IsArray())
    {
        const void* pRetArrayPtr = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(iRawResult)));
        this->m_pLatestPointer = const_cast<void*>(pRetArrayPtr);
        this->m_stLastArraySpec = pFn->stReturnArray;

        if (pRetArrayPtr != nullptr)
        {
            this->ReadNativeArrayToCells(pRetArrayPtr, pFn->strReturnType, pFn->stReturnArray, this->m_vecLastArrayResult);
            if (pRetCfg && pRetCfg->szBaseType == "float")
            {
                for (size_t i = 0; i < 3 && i < this->m_vecLastArrayResult.size(); i++)
                {
                    this->m_vecLastResult[i] = amx_ctof(this->m_vecLastArrayResult[i]);
                }
            }
        }
        return iRawResult;
    }

    if (bUseHiddenPointer)
    {
        for (int i = 0; i < 3; i++)
        {
            this->m_vecLastResult[i] = flReturnBuffer[i];
        }
    }
    else if (!pFn->strReturnType.empty() &&
        (this->IsEntityClass(pFn->strReturnType) || pFn->strReturnType.back() == '*'))
    {
        this->m_pLatestPointer = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(iRawResult)));
    }

    return this->PostProcessResult(bUseHiddenPointer ? reinterpret_cast<cell>(&flReturnBuffer) : iRawResult, pFn->strReturnType);
}

// --- MEMORY PROTECTION AND HOOKING ---

bool ZeusFunctionManager::UnprotectMemory(void* pAddress, size_t uSize, uint32_t& uOldProtect)
{
    #ifdef ZEUS_IS_WINDOWS
    DWORD dwOld;
    if (VirtualProtect(pAddress, uSize, PAGE_EXECUTE_READWRITE, &dwOld))
    {
        uOldProtect = static_cast<uint32_t>(dwOld);
        return true;
    }
    #else
    long lPageSize = sysconf(_SC_PAGESIZE);
    uintptr_t uAddr = reinterpret_cast<uintptr_t>(pAddress);
    uintptr_t uAlignedAddr = uAddr & ~(lPageSize - 1);
    size_t uTotalSize = (uAddr + uSize) - uAlignedAddr;

    if (mprotect(reinterpret_cast<void*>(uAlignedAddr), uTotalSize, PROT_READ | PROT_WRITE | PROT_EXEC) == 0)
    {
        uOldProtect = PROT_READ | PROT_EXEC;
        return true;
    }
    #endif
    return false;
}

bool ZeusFunctionManager::ProtectMemory(void* pAddress, size_t uSize, uint32_t uOldProtect)
{
    #ifdef ZEUS_IS_WINDOWS
    DWORD dwOld;
    return VirtualProtect(pAddress, uSize, static_cast<DWORD>(uOldProtect), &dwOld) != 0;
    #else
    long lPageSize = sysconf(_SC_PAGESIZE);
    uintptr_t uAddr = reinterpret_cast<uintptr_t>(pAddress);
    uintptr_t uAlignedAddr = uAddr & ~(lPageSize - 1);
    size_t uTotalSize = (uAddr + uSize) - uAlignedAddr;

    return mprotect(reinterpret_cast<void*>(uAlignedAddr), uTotalSize, uOldProtect) == 0;
    #endif
}

void* ZeusFunctionManager::AllocateExecutableMemory(size_t uSize)
{
    #ifdef ZEUS_IS_WINDOWS
    return VirtualAlloc(nullptr, uSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    #else
    void* pMem = mmap(nullptr, uSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (pMem == MAP_FAILED) ? nullptr : pMem;
    #endif
}

void ZeusFunctionManager::FreeExecutableMemory(void* pAddress, size_t uSize)
{
    if (!pAddress) return;
    #ifdef ZEUS_IS_WINDOWS
    VirtualFree(pAddress, 0, MEM_RELEASE);
    #else
    munmap(pAddress, uSize);
    #endif
}

void* ZeusFunctionManager::ResolveThunk(void* pAddress)
{
    if (pAddress == nullptr)
    {
        return nullptr;
    }

    void* pCurrent = pAddress;

    for (int iHop = 0; iHop < 8; iHop++)
    {
        uintptr_t uTarget = reinterpret_cast<uintptr_t>(pCurrent);
        const uint8_t* pCode = nullptr;
        uintptr_t uLibBase = 0;
        size_t uLibSize = 0;

        // Only follow thunks inside known mirrored libraries so unmapped pointers are never read
        for (const auto& pair : m_mapPristineMirrors)
        {
            uintptr_t uBase = reinterpret_cast<uintptr_t>(pair.second.pBaseAddress);
            size_t uSize = pair.second.uSize;

            if (uTarget >= uBase && (uTarget + 5) <= (uBase + uSize) && !pair.second.vecMemory.empty())
            {
                size_t uRelativeOffset = uTarget - uBase;
                pCode = &pair.second.vecMemory[uRelativeOffset];
                uLibBase = uBase;
                uLibSize = uSize;
                break;
            }
        }

        if (pCode == nullptr)
        {
            break;
        }

        if (pCode[0] == 0xE9)
        {
            int32_t iOffset = *reinterpret_cast<const int32_t*>(pCode + 1);
            intptr_t iNextAddr = static_cast<intptr_t>(uTarget + 5) + iOffset;

            if (iNextAddr < static_cast<intptr_t>(uLibBase) ||
                static_cast<uintptr_t>(iNextAddr) + 5 >(uLibBase + uLibSize))
            {
                break;
            }

            void* pTrueAddress = reinterpret_cast<void*>(static_cast<uintptr_t>(iNextAddr));
            if (pTrueAddress == pCurrent)
            {
                break;
            }

            pCurrent = pTrueAddress;
            continue;
        }

        break;
    }

    return pCurrent;
}

int ZeusFunctionManager::RegisterDynamicForward(AMX* hPlugin, const std::string& strCallback, ZeusFunction* pFunc, ZeusHookPhase ePhase)
{
    std::vector<int> vecParamTypes;

    // 1. First parameter is always the 'this' pointer (e.g., Player ID) if applicable
    if (!pFunc->strClassName.empty())
    {
        vecParamTypes.push_back(FP_CELL);
    }

    // 2. Parse the arguments dynamically
    for (size_t i = 0; i < pFunc->vecArgumentTypes.size(); i++)
    {
        const std::string& strType = pFunc->vecArgumentTypes[i];
        const ZeusArraySpec& stArgArray = (i < pFunc->vecArgumentArrays.size()) ? pFunc->vecArgumentArrays[i] : ZeusArraySpec();
        ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(strType);

        if (stArgArray.IsArray())
        {
            vecParamTypes.push_back(FP_ARRAY);
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            vecParamTypes.push_back(FP_STRING);
        }
        else if (pCfg && pCfg->bIsComplexStruct)
        {
            vecParamTypes.push_back(FP_ARRAY);
        }
        else if (pCfg && pCfg->szBaseType == "float" && (pCfg->ePassMechanism == Pass_Value || pCfg->ePassMechanism == Pass_Reference))
        {
            vecParamTypes.push_back(FP_FLOAT);
        }
        else
        {
            vecParamTypes.push_back(FP_CELL);
        }
    }

    // --- TRACER ---

    #ifdef ZEUS_DEBUG
    Zeus::AmxxLogEx("[Tracer] Registering Forward '{}'. Total Params: {}", strCallback, vecParamTypes.size());
    #endif

    #ifdef ZEUS_DEBUG
    for (size_t i = 0; i < vecParamTypes.size(); i++)
    {
        Zeus::AmxxLogEx(" -> Param {}: TypeCode {}", i, vecParamTypes[i]);
    }
    #endif
    // --------------

    int iForwardHandle = 0; // The actual ID AMXX generates for this specific forward

    // 3. Register Single Plugin Forward (No ET_IGNORE, just the exact parameters)
    switch (vecParamTypes.size())
    {
        case 0:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), FP_DONE);
            break;
        }
        case 1:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], FP_DONE);
            break;
        }
        case 2:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], FP_DONE);
            break;
        }
        case 3:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], FP_DONE);
            break;
        }
        case 4:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], FP_DONE);
            break;
        }
        case 5:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], FP_DONE);
            break;
        }
        case 6:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], FP_DONE);
            break;
        }
        case 7:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], FP_DONE);
            break;
        }
        case 8:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], vecParamTypes[7], FP_DONE);
            break;
        }
        case 9:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], vecParamTypes[7], vecParamTypes[8], FP_DONE);
            break;
        }
        case 10:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], vecParamTypes[7], vecParamTypes[8], vecParamTypes[9], FP_DONE);
            break;
        }
        case 11:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], vecParamTypes[7], vecParamTypes[8], vecParamTypes[9], vecParamTypes[10], FP_DONE);
            break;
        }
        case 12:
        {
            iForwardHandle = MF_RegisterSPForwardByName(hPlugin, strCallback.c_str(), vecParamTypes[0], vecParamTypes[1], vecParamTypes[2], vecParamTypes[3], vecParamTypes[4], vecParamTypes[5], vecParamTypes[6], vecParamTypes[7], vecParamTypes[8], vecParamTypes[9], vecParamTypes[10], vecParamTypes[11], FP_DONE);
            break;
        }
        default:
        {
            #ifdef ZEUS_DEBUG
            Zeus::AmxxLogEx("Hook registration failed: Too many arguments for {}", strCallback);
            #endif
            break;
        }
    }

    #ifdef ZEUS_DEBUG
    Zeus::AmxxLogEx("[Tracer] AMXX returned Forward Handle: {}", iForwardHandle);
    #endif

    return iForwardHandle;
}

extern "C" cell __cdecl ZeusHookDispatcher(int iHookId, std::uint32_t* pStack, void* pThisPtr)
{
    if (g_pFunctionManager == nullptr || iHookId == -1)
    {
        Zeus::AmxxLogEx("[FATAL] Manager is null or HookID is invalid.");
        return 0;
    }

    auto it = g_pFunctionManager->m_mapHooks.find(iHookId);
    if (it == g_pFunctionManager->m_mapHooks.end())
    {
        #ifdef ZEUS_DEBUG
        Zeus::AmxxLogEx("[FATAL] HookID not found in map.");
        #endif
        return 0;
    }

    ZeusHookInfo* pHook = it->second;
    ZeusFunction* pFunc = pHook->pFunc;
    const bool bHasPawnForwards = (!pHook->vecPreForwards.empty() || !pHook->vecPostForwards.empty());

    std::vector<std::uint32_t> vecPawnArgs;
    std::vector<std::uint32_t> vecRawEngineStack;
    std::vector<ZeusHookArraySlot> vecArraySlots;
    std::vector<ZeusHookScalarRefSlot> vecScalarRefSlots;
    std::vector<std::vector<uint8_t>> vecHookScratchBuffers;
    int iStackOffset = 0;

    int iStructSretSize = 0;
    bool bUsesStructSret = g_pFunctionManager->UsesHiddenStructReturn(pFunc, &iStructSretSize);
    bool bUsesComplexRet = g_pFunctionManager->UsesHiddenComplexTypeReturn(pFunc);
    bool bHasHiddenRetPtr = (bUsesStructSret || bUsesComplexRet);
    std::uint32_t uHiddenSretPtr = 0;

    #ifndef ZEUS_IS_WINDOWS
    // LINUX System V i386: Hidden sret buffer pointer is always at [ESP+4], even before 'this'
    if (bHasHiddenRetPtr)
    {
        uHiddenSretPtr = pStack[iStackOffset++];
        vecRawEngineStack.push_back(uHiddenSretPtr);
    }
    #endif

    if (!pFunc->strClassName.empty())
    {
        std::uint32_t uThisAddress = 0;

        #ifdef ZEUS_IS_WINDOWS
        // WINDOWS: __thiscall extracts the entity from the ECX register
        uThisAddress = reinterpret_cast<std::uint32_t>(pThisPtr);
        #else
        // LINUX: __cdecl physically pushes the entity as the first argument on the stack
        uThisAddress = pStack[iStackOffset++];
        #endif

        if (bHasPawnForwards)
        {
            vecPawnArgs.push_back(static_cast<std::uint32_t>(g_pFunctionManager->PostProcessResult(static_cast<cell>(uThisAddress), pFunc->strClassName)));
        }
        vecRawEngineStack.push_back(uThisAddress);
    }

    #ifdef ZEUS_IS_WINDOWS
    // WINDOWS x86: Hidden sret buffer pointer is at [ESP+4] (after ECX 'this' extraction)
    if (bHasHiddenRetPtr)
    {
        uHiddenSretPtr = pStack[iStackOffset++];
        vecRawEngineStack.push_back(uHiddenSretPtr);
    }
    #endif

    for (size_t uArgIdx = 0; uArgIdx < pFunc->vecArgumentTypes.size(); uArgIdx++)
    {
        const std::string& strType = pFunc->vecArgumentTypes[uArgIdx];
        const ZeusArraySpec& stArgArray = (uArgIdx < pFunc->vecArgumentArrays.size()) ? pFunc->vecArgumentArrays[uArgIdx] : ZeusArraySpec();
        size_t uPhysStackPos = vecRawEngineStack.size();

        std::uint32_t uRawValue = pStack[iStackOffset++];
        vecRawEngineStack.push_back(uRawValue);

        ZeusTypeConfig* pCfg = (g_pFunctionManager->m_pTypeParser != nullptr)
            ? g_pFunctionManager->m_pTypeParser->GetType(strType)
            : nullptr;

        // Dynamically detect references/pointers as a failsafe
        bool bIsPointer = (strType.find('&') != std::string::npos || strType.find('*') != std::string::npos);

        // Internal C++-only hooks (e.g. pfnOnFreeEntPrivateData cleanup) only inspect raw
        // engine stack words and must not run Pawn/edict conversion during entity teardown.
        if (!bHasPawnForwards)
        {
            if (!stArgArray.IsArray() && pCfg && pCfg->bIsComplexStruct && pCfg->ePassMechanism == Pass_Value && !bIsPointer)
            {
                for (int i = 1; i < pCfg->iElementCount; i++)
                {
                    vecRawEngineStack.push_back(pStack[iStackOffset++]);
                }
            }
            else if (!stArgArray.IsArray() && pCfg && pCfg->szHandler == "EhandleHandler")
            {
                vecRawEngineStack.push_back(pStack[iStackOffset++]);
            }
            else if (!stArgArray.IsArray() && !bIsPointer && pCfg != nullptr && pCfg->szBaseType == "float" && pCfg->iSize == 8)
            {
                vecRawEngineStack.push_back(pStack[iStackOffset++]);
            }
            continue;
        }

        if (stArgArray.IsArray())
        {
            ZeusHookArraySlot stSlot;
            stSlot.uPawnArgIndex = vecPawnArgs.size();
            stSlot.uPhysicalStackIndex = uPhysStackPos;
            stSlot.pOriginalEnginePtr = reinterpret_cast<void*>(static_cast<uintptr_t>(uRawValue));
            stSlot.strType = strType;
            stSlot.stArray = stArgArray;
            stSlot.bPassedByValueOnStack = false;

            g_pFunctionManager->ReadNativeArrayToCells(stSlot.pOriginalEnginePtr, strType, stArgArray, stSlot.vecBaselineCells);
            g_pFunctionManager->BuildPawnArrayImage(stArgArray, stSlot.vecBaselineCells, stSlot.vecPawnImage);

            vecArraySlots.push_back(std::move(stSlot));
            vecPawnArgs.push_back(0); // Populated right before each MF_ExecuteForward call
        }
        else if (g_pFunctionManager->IsEntityClass(strType))
        {
            vecPawnArgs.push_back(static_cast<std::uint32_t>(g_pFunctionManager->PostProcessResult(static_cast<cell>(uRawValue), strType)));
        }
        else if (pCfg && pCfg->bIsComplexStruct)
        {
            ZeusHookArraySlot stSlot;
            stSlot.uPawnArgIndex = vecPawnArgs.size();
            stSlot.uPhysicalStackIndex = uPhysStackPos;
            stSlot.strType = strType;
            stSlot.stArray.vecDims.push_back(std::max(1, pCfg->iElementCount));
            stSlot.stArray.RecalculateTotal();

            if (pCfg->ePassMechanism == Pass_Value && !bIsPointer)
            {
                // WINDOWS: Pass by value. The struct is physically on the stack.
                stSlot.bPassedByValueOnStack = true;
                stSlot.pOriginalEnginePtr = nullptr;
                stSlot.vecBaselineCells.push_back(static_cast<cell>(uRawValue));

                for (int i = 1; i < pCfg->iElementCount; i++)
                {
                    std::uint32_t uNext = pStack[iStackOffset++];
                    stSlot.vecBaselineCells.push_back(static_cast<cell>(uNext));
                    vecRawEngineStack.push_back(uNext);
                }
            }
            else
            {
                // LINUX OR WINDOWS POINTERS (e.g., Vector&)
                stSlot.bPassedByValueOnStack = false;
                stSlot.pOriginalEnginePtr = reinterpret_cast<void*>(static_cast<uintptr_t>(uRawValue));
                g_pFunctionManager->ReadNativeArrayToCells(stSlot.pOriginalEnginePtr, strType, stSlot.stArray, stSlot.vecBaselineCells);
            }

            g_pFunctionManager->BuildPawnArrayImage(stSlot.stArray, stSlot.vecBaselineCells, stSlot.vecPawnImage);
            vecArraySlots.push_back(std::move(stSlot));
            vecPawnArgs.push_back(0); // Populated right before each MF_ExecuteForward call
        }
        else if (ZeusFunctionManager::IsCStringType(pCfg))
        {
            const char* szEngineString = reinterpret_cast<const char*>(uRawValue);
            vecPawnArgs.push_back(reinterpret_cast<std::uint32_t>(szEngineString ? szEngineString : ""));
        }
        else if (pCfg && pCfg->szHandler == "StringTHandler")
        {
            // Extract text from the engine string pool offset
            const char* szRealString = STRING(uRawValue);
            vecPawnArgs.push_back(reinterpret_cast<std::uint32_t>(szRealString ? szRealString : ""));
        }
        else if (pCfg && pCfg->szHandler == "EhandleHandler")
        {
            // EHANDLE occupies TWO slots on the stack.
            // uRawValue is the edict pointer. We must pop the serial number too!
            std::uint32_t uSerialNumber = pStack[iStackOffset++];
            vecRawEngineStack.push_back(uSerialNumber);

            // Convert the edict pointer safely back to a Pawn ID
            vecPawnArgs.push_back(static_cast<std::uint32_t>(g_pFunctionManager->PostProcessResult(static_cast<cell>(uRawValue), "edict")));
        }
        else
        {
            if (!stArgArray.IsArray() && ZeusFunctionManager::IsScalarReferenceType(pCfg))
            {
                ZeusHookScalarRefSlot stRefSlot;
                stRefSlot.uPawnArgIndex = vecPawnArgs.size();
                stRefSlot.uPhysicalStackIndex = uPhysStackPos;
                stRefSlot.pOriginalEnginePtr = reinterpret_cast<void*>(static_cast<uintptr_t>(uRawValue));
                stRefSlot.strType = strType;

                const cell cDereferenced = g_pFunctionManager->ReadScalarReferenceToCell(stRefSlot.pOriginalEnginePtr, strType);
                vecPawnArgs.push_back(static_cast<std::uint32_t>(cDereferenced));
                vecScalarRefSlots.push_back(std::move(stRefSlot));
            }
            else if (!bIsPointer && pCfg != nullptr && pCfg->szBaseType != "float" && (pCfg->iSize == 1 || pCfg->iSize == 2))
            {
                cell cMasked = 0;
                if (pCfg->iSize == 1)
                {
                    cMasked = pCfg->bIsUnsigned
                        ? static_cast<cell>(static_cast<uint8_t>(uRawValue))
                        : static_cast<cell>(static_cast<int8_t>(uRawValue));
                }
                else
                {
                    cMasked = pCfg->bIsUnsigned
                        ? static_cast<cell>(static_cast<uint16_t>(uRawValue))
                        : static_cast<cell>(static_cast<int16_t>(uRawValue));
                }
                vecPawnArgs.push_back(static_cast<std::uint32_t>(cMasked));
            }
            else if (!bIsPointer && pCfg != nullptr && pCfg->szBaseType == "float" && pCfg->iSize == 8)
            {
                std::uint32_t uHighWord = pStack[iStackOffset++];
                vecRawEngineStack.push_back(uHighWord);

                std::uint32_t uWords[2] = { uRawValue, uHighWord };
                double dVal = 0.0;
                std::memcpy(&dVal, uWords, sizeof(double));
                float flConv = static_cast<float>(dVal);
                vecPawnArgs.push_back(static_cast<std::uint32_t>(amx_ftoc(flConv)));
            }
            else
            {
                vecPawnArgs.push_back(uRawValue);
            }
        }
    }

    // Save any outer active hook context so nested hooks are 100% re-entrant
    ZeusHookInfo* pPrevHookCtx = g_pFunctionManager->m_pActiveHookContext;
    std::uint32_t* pPrevEngineStack = g_pFunctionManager->m_pActiveEngineStack;
    cell cPrevEngineReturn = g_pFunctionManager->m_cActiveEngineReturn;
    void* pPrevHookSretBuf = g_pFunctionManager->m_pActiveHookSretBuffer;
    int iPrevHookSretSize = g_pFunctionManager->m_iActiveHookSretSize;
    void* pPrevHookComplexRetPtr = g_pFunctionManager->m_pActiveHookComplexRetPtr;
    bool bPrevHookComplexRetOverridden = g_pFunctionManager->m_bActiveHookComplexRetOverridden;
    std::vector<ZeusHookArraySlot>* pPrevArraySlots = g_pFunctionManager->m_pActiveHookArraySlots;
    std::vector<ZeusHookScalarRefSlot>* pPrevScalarRefSlots = g_pFunctionManager->m_pActiveHookScalarRefSlots;
    std::vector<std::uint32_t>* pPrevHookPawnArgs = g_pFunctionManager->m_pActiveHookPawnArgs;
    std::vector<std::vector<uint8_t>>* pPrevScratchBuffers = g_pFunctionManager->m_pActiveHookScratchBuffers;

    g_pFunctionManager->m_pActiveHookContext = pHook;
    g_pFunctionManager->m_pActiveEngineStack = vecRawEngineStack.data();
    g_pFunctionManager->m_cActiveEngineReturn = bHasHiddenRetPtr ? static_cast<cell>(uHiddenSretPtr) : 0;
    g_pFunctionManager->m_pActiveHookSretBuffer = bUsesStructSret ? reinterpret_cast<void*>(static_cast<uintptr_t>(uHiddenSretPtr)) : nullptr;
    g_pFunctionManager->m_iActiveHookSretSize = bUsesStructSret ? iStructSretSize : 0;
    g_pFunctionManager->m_pActiveHookComplexRetPtr = bUsesComplexRet ? reinterpret_cast<void*>(static_cast<uintptr_t>(uHiddenSretPtr)) : nullptr;
    g_pFunctionManager->m_bActiveHookComplexRetOverridden = false;
    g_pFunctionManager->m_pActiveHookArraySlots = &vecArraySlots;
    g_pFunctionManager->m_pActiveHookScalarRefSlots = &vecScalarRefSlots;
    g_pFunctionManager->m_pActiveHookPawnArgs = &vecPawnArgs;
    g_pFunctionManager->m_pActiveHookScratchBuffers = &vecHookScratchBuffers;

    ZeusTypeConfig* pRetCfg = g_pFunctionManager->m_pTypeParser->GetType(pFunc->strReturnType);
    bool bReturnsFloat = (!pFunc->stReturnArray.IsArray() && ZeusFunctionManager::IsScalarFloatType(pRetCfg));

    cell cResult = g_pFunctionManager->DispatchHook(iHookId, vecPawnArgs, vecRawEngineStack, bReturnsFloat);

    // Restore outer hook context
    g_pFunctionManager->m_pActiveHookContext = pPrevHookCtx;
    g_pFunctionManager->m_pActiveEngineStack = pPrevEngineStack;
    g_pFunctionManager->m_cActiveEngineReturn = cPrevEngineReturn;
    g_pFunctionManager->m_pActiveHookSretBuffer = pPrevHookSretBuf;
    g_pFunctionManager->m_iActiveHookSretSize = iPrevHookSretSize;
    g_pFunctionManager->m_pActiveHookComplexRetPtr = pPrevHookComplexRetPtr;
    g_pFunctionManager->m_bActiveHookComplexRetOverridden = bPrevHookComplexRetOverridden;
    g_pFunctionManager->m_pActiveHookArraySlots = pPrevArraySlots;
    g_pFunctionManager->m_pActiveHookScalarRefSlots = pPrevScalarRefSlots;
    g_pFunctionManager->m_pActiveHookPawnArgs = pPrevHookPawnArgs;
    g_pFunctionManager->m_pActiveHookScratchBuffers = pPrevScratchBuffers;

    return cResult;
}

void* ZeusFunctionManager::CreateTrampoline(void* pOriginalAddress, std::vector<uint8_t>& vecOriginalBytes)
{
    // We MUST read the LIVE memory to detect Orpheu/Ham jumps and chain them!
    uint8_t* pLiveSource = reinterpret_cast<uint8_t*>(pOriginalAddress);

    std::vector<uint8_t> vecTrampolineCode;
    int iStolenBytes = 0;
    void* pTrampoline = nullptr;
    uint8_t* pTrampBytes = nullptr;

    #ifndef ZEUS_IS_WINDOWS
    // --- LINUX PIC PROLOGUE BYPASSER ---
    int iPicOffset = 0;
    bool bHasPushEbx = false;

    // CRITICAL: We use LIVE source. If another module already placed an E9 jump here, 
    // the PIC bypass correctly fails and lets the Hook Chainer steal the jump instead!
    if (pLiveSource[0] == 0x53)
    {
        bHasPushEbx = true;
        iPicOffset = 1;
    }

    if (pLiveSource[iPicOffset] == 0xE8)
    {
        uint8_t uNextOp = pLiveSource[iPicOffset + 5];
        uint8_t uRegByte = pLiveSource[iPicOffset + 6];

        if (uNextOp == 0x81 && uRegByte >= 0xC0 && uRegByte <= 0xC7)
        {
            uint8_t uRegID = uRegByte - 0xC0;
            uint32_t uAddOffset = *reinterpret_cast<uint32_t*>(pLiveSource + iPicOffset + 7);
            uint32_t uGotAddress = reinterpret_cast<uint32_t>(pOriginalAddress) + iPicOffset + 5 + uAddOffset;

            if (bHasPushEbx)
            {
                vecTrampolineCode.push_back(0x53);
            }

            vecTrampolineCode.push_back(0xB8 + uRegID);
            vecTrampolineCode.push_back(static_cast<uint8_t>(uGotAddress & 0xFF));
            vecTrampolineCode.push_back(static_cast<uint8_t>((uGotAddress >> 8) & 0xFF));
            vecTrampolineCode.push_back(static_cast<uint8_t>((uGotAddress >> 16) & 0xFF));
            vecTrampolineCode.push_back(static_cast<uint8_t>((uGotAddress >> 24) & 0xFF));

            iStolenBytes = iPicOffset + 11;

            // Save LIVE bytes so ToggleHook can safely restore Orpheu/Ham's jumps when unhooking
            for (int i = 0; i < iStolenBytes; i++)
            {
                vecOriginalBytes.push_back(pLiveSource[i]);
            }

            #ifdef ZEUS_DEBUG
            Zeus::ConsoleLog("[JIT] Linux PIC bypassed. Calculated True GOT: {:X}", uGotAddress);
            #endif
        }
    }
    #endif

    // --- STANDARD INSTRUCTION STEALER & HOOK CHAINING ---
    if (iStolenBytes == 0)
    {
        // 1. Measure bytes needed from LIVE memory
        iStolenBytes = copy_bytes(pLiveSource, nullptr, 5);

        if (iStolenBytes < 5)
        {
            return nullptr;
        }

        // 2. Allocate the Heap Trampoline FIRST
        pTrampoline = this->AllocateExecutableMemory(iStolenBytes + 5);
        if (pTrampoline == nullptr)
        {
            return nullptr;
        }

        pTrampBytes = reinterpret_cast<uint8_t*>(pTrampoline);

        // 3. Execute copy_bytes INTO the live trampoline so it mathematically patches relative JMPs
        copy_bytes(pLiveSource, pTrampBytes, 5);

        // 4. Save LIVE bytes so ToggleHook can safely restore Orpheu/Ham's jumps when unhooking
        for (int i = 0; i < iStolenBytes; i++)
        {
            vecOriginalBytes.push_back(pLiveSource[i]);
        }
    }

    if (pTrampoline == nullptr || pTrampBytes == nullptr)
    {
        return nullptr;
    }

    // Write the unbroken E9 return jump back to the live engine execution path
    uint32_t uTrampCodeSize = vecTrampolineCode.empty() ? iStolenBytes : vecTrampolineCode.size();
    pTrampBytes[uTrampCodeSize] = 0xE9;

    uint32_t uReturnAddress = reinterpret_cast<uint32_t>(pOriginalAddress) + iStolenBytes;
    uint32_t uTrampolineJumpSrc = reinterpret_cast<uint32_t>(pTrampoline) + uTrampCodeSize;
    uint32_t uOffset = uReturnAddress - uTrampolineJumpSrc - 5;

    *reinterpret_cast<uint32_t*>(pTrampBytes + uTrampCodeSize + 1) = uOffset;

    return pTrampoline;
}

int ZeusFunctionManager::CreateHook(AMX* hPlugin, ZeusFunction* pFunc, const std::string& strCallback, ZeusHookPhase ePhase, ZeusCxxPostCallback pfnCxxCallback)
{
    if (pFunc == nullptr || pFunc->pOriginalAddress == nullptr)
    {
        Zeus::AmxxLogEx("Error: Cannot create hook. Original address is null.");
        return 0;
    }

    if (pFunc->bIsGlobalVar)
    {
        Zeus::AmxxLogEx("Error: Cannot hook '{}'; handle points to a global variable address, not a function.", pFunc->strName);
        return 0;
    }

    pFunc->pOriginalAddress = this->ResolveThunk(pFunc->pOriginalAddress);

    this->FlushRetiredGateways();

    // --- THE SWITCHBOARD CHECK ---
    // Check if ANY plugin has already hooked this exact function
    for (auto& stPair : m_mapHooks)
    {
        // Skip hooks awaiting deferred teardown so re-hooking right after RemoveHook inside a callback installs a clean detour
        if (stPair.second == nullptr || stPair.second->bPendingRemoval)
        {
            continue;
        }

        // Match physical target address so multiple handles/plugins targeting the same function share one detour
        if (stPair.second->pOriginalAddress == pFunc->pOriginalAddress)
        {
            pFunc->bIsHooked = true;
            if (pfnCxxCallback != nullptr)
            {
                stPair.second->pfnCxxPostCallback = pfnCxxCallback;
            }

            if (hPlugin != nullptr && !strCallback.empty())
            {
                int iForward = this->RegisterDynamicForward(hPlugin, strCallback, pFunc, ePhase);

                if (iForward > 0)
                {
                    if (ePhase == ZeusHook_Pre)
                    {
                        stPair.second->vecPreForwards.push_back(iForward);
                    }
                    else
                    {
                        stPair.second->vecPostForwards.push_back(iForward);
                    }

                    #ifdef ZEUS_DEBUG
                    Zeus::AmxxLogEx("Appended Plugin Forward %d to existing hook for %s", iForward, pFunc->strName.c_str());
                    #endif
                }
            }

            return stPair.first;
        }
    }

    ZeusHookInfo* pHook = new ZeusHookInfo();
    pHook->bIsActive = false;
    pHook->iHookId = m_iNextHookId++;
    pHook->pFunc = pFunc;
    pHook->pOriginalAddress = pFunc->pOriginalAddress;
    pHook->pfnCxxPostCallback = pfnCxxCallback;

    int iRetBytes = 0;
    bool bHasHiddenRetPtr = this->HasHiddenReturnPointer(pFunc);

    #ifdef ZEUS_IS_WINDOWS
    if (pFunc->eCallConv == ZeusCall_Thiscall || pFunc->eCallConv == ZeusCall_Stdcall)
    {
        if (bHasHiddenRetPtr)
        {
            iRetBytes += 4;
        }

        for (size_t i = 0; i < pFunc->vecArgumentTypes.size(); i++)
        {
            const std::string& strType = pFunc->vecArgumentTypes[i];
            const ZeusArraySpec& stArgArray = (i < pFunc->vecArgumentArrays.size()) ? pFunc->vecArgumentArrays[i] : ZeusArraySpec();
            ZeusTypeConfig* pCfg = m_pTypeParser->GetType(strType);

            if (!stArgArray.IsArray() && pCfg != nullptr && pCfg->bIsComplexStruct && pCfg->ePassMechanism == Pass_Value)
            {
                iRetBytes += ((pCfg->iSize + 3) & ~3);
            }
            else if (!stArgArray.IsArray() && pCfg != nullptr && pCfg->szHandler == "EhandleHandler")
            {
                iRetBytes += 8;
            }
            else if (!stArgArray.IsArray() && pCfg != nullptr && pCfg->szBaseType == "float" && pCfg->iSize == 8 && pCfg->ePassMechanism == Pass_Value)
            {
                iRetBytes += 8;
            }
            else
            {
                iRetBytes += 4;
            }
        }
    }
    #else
    if (bHasHiddenRetPtr && pFunc->eCallConv == ZeusCall_Cdecl)
    {
        iRetBytes += 4;
    }
    #endif

    ZeusTypeConfig* pRetCfg = m_pTypeParser->GetType(pFunc->strReturnType);
    bool bReturnsFloat = (!pFunc->stReturnArray.IsArray() && ZeusFunctionManager::IsScalarFloatType(pRetCfg));

    pHook->pGatewayAddress = ZeusJit::CreateThinStub(
        pHook->iHookId,
        this,
        reinterpret_cast<void*>(ZeusHookDispatcher),
        iRetBytes,
        bReturnsFloat
    );

    if (pHook->pGatewayAddress == nullptr)
    {
        #ifdef ZEUS_DEBUG
        Zeus::AmxxLogEx("Critical Error: Failed to allocate Thin Stub memory.");
        #endif
        delete pHook;
        return 0;
    }

    // --- PURE RAW METAL DETOURING ---
    // Blindly copy exactly 5 bytes from the live engine memory.
    // If Orpheu is already here, we safely copy Orpheu's E9 jump!
    uint8_t* pLiveBytes = reinterpret_cast<uint8_t*>(pHook->pOriginalAddress);
    for (int i = 0; i < 5; i++)
    {
        pHook->vecOriginalBytes.push_back(pLiveBytes[i]);
    }

    m_mapHooks[pHook->iHookId] = pHook;

    if (!this->ToggleHook(pHook, true))
    {
        m_mapHooks.erase(pHook->iHookId);
        this->FreeExecutableMemory(pHook->pGatewayAddress, 64);
        delete pHook;
        return 0;
    }

    pFunc->bIsHooked = true;

    if (hPlugin != nullptr && !strCallback.empty())
    {
        int iForward = this->RegisterDynamicForward(hPlugin, strCallback, pFunc, ePhase);

        if (iForward > 0)
        {
            if (ePhase == ZeusHook_Pre)
            {
                pHook->vecPreForwards.push_back(iForward);
            }
            else
            {
                pHook->vecPostForwards.push_back(iForward);
            }
        }
    }

    return pHook->iHookId;
}

void ZeusFunctionManager::FlushRetiredGateways()
{
    if (!m_vecActiveDispatchHookIds.empty() || m_vecRetiredGateways.empty())
    {
        return;
    }

    for (void* pGateway : m_vecRetiredGateways)
    {
        if (pGateway != nullptr)
        {
            this->FreeExecutableMemory(pGateway, 64);
        }
    }

    m_vecRetiredGateways.clear();
}

bool ZeusFunctionManager::RemoveHook(int iHookId)
{
    auto it = m_mapHooks.find(iHookId);
    if (it == m_mapHooks.end())
    {
        return false;
    }

    ZeusHookInfo* pHook = it->second;
    ZeusFunction* pFunc = pHook->pFunc;

    // Keep the internal entity-cleanup detour alive if a script removes its own forward on the same function.
    if (m_iEntityCleanupHookId != 0 && iHookId == m_iEntityCleanupHookId && pHook->pfnCxxPostCallback != nullptr)
    {
        for (int iForward : pHook->vecPreForwards)
        {
            MF_UnregisterSPForward(iForward);
        }
        pHook->vecPreForwards.clear();

        for (int iForward : pHook->vecPostForwards)
        {
            MF_UnregisterSPForward(iForward);
        }
        pHook->vecPostForwards.clear();
        return true;
    }

    // If we are executing inside DispatchHook for this hookId, unpatch code immediately
    // but defer deleting pHook and freeing its Thin Stub gateway until DispatchHook unwinds.
    bool bIsActivelyDispatching = (std::find(m_vecActiveDispatchHookIds.begin(), m_vecActiveDispatchHookIds.end(), iHookId) != m_vecActiveDispatchHookIds.end());
    if (bIsActivelyDispatching)
    {
        this->ToggleHook(pHook, false);
        pFunc->bIsHooked = false;
        pHook->bPendingRemoval = true;
        return true;
    }

    for (int iForward : pHook->vecPreForwards)
    {
        MF_UnregisterSPForward(iForward);
    }

    pHook->vecPreForwards.clear();

    for (int iForward : pHook->vecPostForwards)
    {
        MF_UnregisterSPForward(iForward);
    }

    pHook->vecPostForwards.clear();

    this->ToggleHook(pHook, false);
    pFunc->bIsHooked = false;

    if (pHook->pGatewayAddress != nullptr)
    {
        this->FreeExecutableMemory(pHook->pGatewayAddress, 64);
        pHook->pGatewayAddress = nullptr;
    }

    m_mapHooks.erase(it);
    delete pHook;

    this->FlushRetiredGateways();
    return true;
}

cell ZeusFunctionManager::Internal_ExecuteForward(int iForwardHandle, ZeusHookPhase ePhase, std::vector<std::uint32_t>& vecStack)
{
    // In AMXX, MF_ExecuteForward takes the handle and then the arguments.
    // We must pass the parameters exactly as the forward expects them.
    // The first parameter in our forwards is always the Phase (Pre/Post).

    size_t uArgCount = vecStack.size();
    cell iReturnValue = Zeus_Ignored; // Proper memory space for AMXX to write the result

    // We expand this to 12 to match the maximum capacity of RegisterDynamicForward
    switch (uArgCount)
    {
        case 0:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle);
            break;
        }
        case 1:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0]);
            break;
        }
        case 2:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1]);
            break;
        }
        case 3:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2]);
            break;
        }
        case 4:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3]);
            break;
        }
        case 5:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4]);
            break;
        }
        case 6:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5]);
            break;
        }
        case 7:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6]);
            break;
        }
        case 8:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6], vecStack[7]);
            break;
        }
        case 9:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6], vecStack[7], vecStack[8]);
            break;
        }
        case 10:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6], vecStack[7], vecStack[8], vecStack[9]);
            break;
        }
        case 11:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6], vecStack[7], vecStack[8], vecStack[9], vecStack[10]);
            break;
        }
        case 12:
        {
            iReturnValue = MF_ExecuteForward(iForwardHandle, vecStack[0], vecStack[1], vecStack[2], vecStack[3], vecStack[4], vecStack[5], vecStack[6], vecStack[7], vecStack[8], vecStack[9], vecStack[10], vecStack[11]);
            break;
        }
        default:
        {
            Zeus::ConsoleLog("Error: Forward handle {} has too many arguments ({}).", iForwardHandle, uArgCount);
            break;
        }
    }

    return iReturnValue;
}

void ZeusFunctionManager::SetMemoryProtection(void* pAddress, int iSize, bool bIsPatchable)
{
    #ifdef ZEUS_IS_WINDOWS

    DWORD dwOldProtect;
    DWORD dwNewProtect = bIsPatchable ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    VirtualProtect(pAddress, iSize, dwNewProtect, &dwOldProtect);

    #else

    // Linux mprotect requires the address to be perfectly aligned to the OS Page Size
    long lPageSize = sysconf(_SC_PAGESIZE);

    // Mask off the lower bits to find the exact start of the memory page
    void* pAlignedAddress = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(pAddress) & ~(lPageSize - 1));

    // Because we shifted the start address backwards, we must increase the size forward
    size_t uTotalSize = iSize + (reinterpret_cast<uintptr_t>(pAddress) - reinterpret_cast<uintptr_t>(pAlignedAddress));

    int iNewProtect = bIsPatchable ? (PROT_READ | PROT_WRITE | PROT_EXEC) : (PROT_READ | PROT_EXEC);
    mprotect(pAlignedAddress, uTotalSize, iNewProtect);

    #endif
}

bool ZeusFunctionManager::IsAddressMapped(void* pAddress, size_t uSize)
{
    if (pAddress == nullptr || uSize == 0)
    {
        return false;
    }

    #ifdef ZEUS_IS_WINDOWS
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(pAddress, &mbi, sizeof(mbi)) == 0)
    {
        return false;
    }

    const DWORD dwReadableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    if (mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 ||
        (mbi.Protect & dwReadableMask) == 0)
    {
        return false;
    }

    uintptr_t uRegionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return (reinterpret_cast<uintptr_t>(pAddress) + uSize) <= uRegionEnd;
    #else
    ZeusLinuxSearch stCheck;
    stCheck.uAnchor = reinterpret_cast<uintptr_t>(pAddress);
    return (dl_iterate_phdr(ZeusPhdrCallback, &stCheck) == 1);
    #endif
}

bool ZeusFunctionManager::ToggleHook(ZeusHookInfo* pHook, const bool bEnable)
{
    if (pHook == nullptr || pHook->pOriginalAddress == nullptr || pHook->vecOriginalBytes.empty())
    {
        return false;
    }

    if (pHook->bIsActive == bEnable)
    {
        return true;
    }

    if (!this->IsAddressMapped(pHook->pOriginalAddress, 5))
    {
        pHook->bIsActive = false;
        return false;
    }

    uint32_t uOldProtect = 0;
    this->UnprotectMemory(pHook->pOriginalAddress, 5, uOldProtect);

    uint8_t* pPatch = static_cast<uint8_t*>(pHook->pOriginalAddress);

    if (bEnable)
    {
        // Assert Zeus's dominance: Write our E9 jump to the Thin Stub
        pPatch[0] = 0xE9;
        uint32_t uOffset = reinterpret_cast<uint32_t>(pHook->pGatewayAddress) - reinterpret_cast<uint32_t>(pHook->pOriginalAddress) - 5;
        *reinterpret_cast<uint32_t*>(&pPatch[1]) = uOffset;
    }
    else
    {
        // Unpatch: Write whatever was there before us back to the memory
        // (This might be the pure engine bytes, or Orpheu's E9 jump!)
        std::memcpy(pPatch, pHook->vecOriginalBytes.data(), 5);
    }

    this->ProtectMemory(pHook->pOriginalAddress, 5, uOldProtect);

    #ifdef ZEUS_IS_WINDOWS
    FlushInstructionCache(GetCurrentProcess(), pHook->pOriginalAddress, 5);
    #else
    __builtin___clear_cache(reinterpret_cast<char*>(pHook->pOriginalAddress), reinterpret_cast<char*>(pHook->pOriginalAddress) + 5);
    #endif

    pHook->bIsActive = bEnable;
    return true;
}

cell ZeusFunctionManager::DispatchHook(int iHookId, std::vector<std::uint32_t>& vecPawnArgs, std::vector<std::uint32_t>& vecRawEngineStack, bool bReturnsFloat)
{
    auto itHook = m_mapHooks.find(iHookId);
    if (itHook == m_mapHooks.end() || itHook->second == nullptr)
    {
        return 0;
    }

    ZeusHookInfo* pHook = itHook->second;
    ZeusFunction* pFunc = pHook->pFunc;
    m_vecActiveDispatchHookIds.push_back(iHookId);

    cell iPluginStatus = Zeus_Ignored;
    cell iEngineReturn = 0;
    const bool bHasPawnForwards = (!pHook->vecPreForwards.empty() || !pHook->vecPostForwards.empty());

    std::vector<std::vector<cell>> vecForwardImages;
    auto PrepareHookArraysForForward = [&](bool bCopyBack)
        {
            vecForwardImages.clear();
            if (!bHasPawnForwards || this->m_pActiveHookArraySlots == nullptr)
            {
                return;
            }
            vecForwardImages.resize(this->m_pActiveHookArraySlots->size());
            for (size_t s = 0; s < this->m_pActiveHookArraySlots->size(); s++)
            {
                ZeusHookArraySlot& stSlot = (*this->m_pActiveHookArraySlots)[s];
                stSlot.bOverriddenByNative = false;
                if (!stSlot.vecPawnImage.empty() && stSlot.uPawnArgIndex < vecPawnArgs.size())
                {
                    vecForwardImages[s] = stSlot.vecPawnImage;
                    cell cArrHandle = bCopyBack
                        ? MF_PrepareCellArrayA(vecForwardImages[s].data(), static_cast<unsigned int>(vecForwardImages[s].size()), true)
                        : MF_PrepareCellArray(vecForwardImages[s].data(), static_cast<unsigned int>(vecForwardImages[s].size()));
                    vecPawnArgs[stSlot.uPawnArgIndex] = static_cast<std::uint32_t>(cArrHandle);
                }
            }
        };

    std::vector<int> vecPreForwardsCopy = pHook->vecPreForwards;
    for (int iForward : vecPreForwardsCopy)
    {
        if (pHook->bPendingRemoval)
        {
            break;
        }
        PrepareHookArraysForForward(true);
        cell iStatus = this->Internal_ExecuteForward(iForward, ZeusHook_Pre, vecPawnArgs);
        if (iStatus > iPluginStatus)
        {
            iPluginStatus = iStatus;
        }

        // Sync in-place Pawn mutations back onto the slot and engine stack (unless Zeus_SetHookParam already explicitly overrode this slot)
        if (this->m_pActiveHookArraySlots != nullptr)
        {
            for (size_t s = 0; s < this->m_pActiveHookArraySlots->size(); s++)
            {
                ZeusHookArraySlot& stSlot = (*this->m_pActiveHookArraySlots)[s];
                if (stSlot.bOverriddenByNative || s >= vecForwardImages.size() || vecForwardImages[s].empty())
                {
                    continue;
                }

                std::vector<cell> vecCurrentCells;
                this->ExtractPawnArrayImageCells(stSlot.stArray, vecForwardImages[s], vecCurrentCells);

                if (vecCurrentCells != stSlot.vecBaselineCells)
                {
                    stSlot.vecBaselineCells = vecCurrentCells;
                    stSlot.vecPawnImage = vecForwardImages[s];
                    if (stSlot.bPassedByValueOnStack)
                    {
                        for (size_t k = 0; k < vecCurrentCells.size() && (stSlot.uPhysicalStackIndex + k) < vecRawEngineStack.size(); k++)
                        {
                            vecRawEngineStack[stSlot.uPhysicalStackIndex + k] = static_cast<std::uint32_t>(vecCurrentCells[k]);
                        }
                    }
                    else
                    {
                        int iElemBytes = this->GetArrayElementByteSize(stSlot.strType);
                        stSlot.vecModifiedNativeBytes.assign(
                            static_cast<size_t>(stSlot.stArray.iTotalElements) * static_cast<size_t>(iElemBytes),
                            0);
                        this->WriteCellsToNativeArray(stSlot.vecModifiedNativeBytes.data(), stSlot.strType, stSlot.stArray, vecCurrentCells);
                        vecRawEngineStack[stSlot.uPhysicalStackIndex] = reinterpret_cast<std::uint32_t>(stSlot.vecModifiedNativeBytes.data());
                    }
                }
            }
        }
    }

    // Save any custom return value set via Zeus_SetHookReturn during Pre-Hooks
    cell cPreOverrideReturn = this->m_cActiveEngineReturn;

    auto SyncOverriddenScalarRefsToOriginals = [&]()
        {
            if (!bHasPawnForwards || this->m_pActiveHookScalarRefSlots == nullptr)
            {
                return;
            }
            for (ZeusHookScalarRefSlot& stRef : *this->m_pActiveHookScalarRefSlots)
            {
                if (!stRef.bOverriddenByNative ||
                    stRef.vecOverrideNativeBytes.empty() ||
                    stRef.pOriginalEnginePtr == nullptr ||
                    reinterpret_cast<uintptr_t>(stRef.pOriginalEnginePtr) < 0x10000u)
                {
                    continue;
                }
                if (stRef.pOriginalEnginePtr != stRef.vecOverrideNativeBytes.data())
                {
                    std::memcpy(stRef.pOriginalEnginePtr, stRef.vecOverrideNativeBytes.data(), stRef.vecOverrideNativeBytes.size());
                }
            }
        };

    // Fast-path internal C++-only hooks (e.g. entity cleanup) without Pawn forward or type-conversion work.
    if (!bHasPawnForwards)
    {
        if (iPluginStatus != Zeus_Supercede)
        {
            this->ToggleHook(pHook, false);

            void* pThisPointer = nullptr;
            std::vector<std::uint32_t> vecFinalStack = vecRawEngineStack;
            std::uint32_t uCalleePopBytes = 0;

            #ifdef ZEUS_IS_WINDOWS
            if (pFunc->eCallConv == ZeusCall_Thiscall && !vecFinalStack.empty())
            {
                pThisPointer = reinterpret_cast<void*>(vecFinalStack.front());
                vecFinalStack.erase(vecFinalStack.begin());
            }
            #else
            if ((this->m_pActiveHookSretBuffer != nullptr || this->m_pActiveHookComplexRetPtr != nullptr) &&
                pFunc->eCallConv == ZeusCall_Cdecl)
            {
                uCalleePopBytes = 4;
            }
            #endif

            iEngineReturn = ZeusJit::Execute(pFunc->pOriginalAddress, vecFinalStack, pFunc->eCallConv, bReturnsFloat, pThisPointer, uCalleePopBytes);

            if (!pHook->bPendingRemoval)
            {
                this->ToggleHook(pHook, true);
            }

            if (this->m_pActiveHookSretBuffer != nullptr)
            {
                this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookSretBuffer);
            }
            else if (this->m_pActiveHookComplexRetPtr != nullptr)
            {
                this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookComplexRetPtr);
            }
            else
            {
                this->m_cActiveEngineReturn = iEngineReturn;
            }
        }
    }
    else if (iPluginStatus != Zeus_Supercede)
    {
        this->ToggleHook(pHook, false);

        void* pThisPointer = nullptr;
        std::vector<std::uint32_t> vecFinalStack = vecRawEngineStack;
        std::uint32_t uCalleePopBytes = 0;

        #ifdef ZEUS_IS_WINDOWS
        if (pFunc->eCallConv == ZeusCall_Thiscall && !vecFinalStack.empty())
        {
            pThisPointer = reinterpret_cast<void*>(vecFinalStack.front());
            vecFinalStack.erase(vecFinalStack.begin());
        }
        #else
        if ((this->m_pActiveHookSretBuffer != nullptr || this->m_pActiveHookComplexRetPtr != nullptr) &&
            pFunc->eCallConv == ZeusCall_Cdecl)
        {
            uCalleePopBytes = 4;
        }
        #endif

        iEngineReturn = ZeusJit::Execute(pFunc->pOriginalAddress, vecFinalStack, pFunc->eCallConv, bReturnsFloat, pThisPointer, uCalleePopBytes);

        if (!pHook->bPendingRemoval)
        {
            this->ToggleHook(pHook, true);
        }

        // Only use the engine's return if the Pre-Hook didn't explicitly override it
        if (this->m_pActiveHookSretBuffer != nullptr)
        {
            if (iPluginStatus == Zeus_Override && cPreOverrideReturn != 0)
            {
                const void* pOverrideSrc = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cPreOverrideReturn)));
                if (pOverrideSrc != this->m_pActiveHookSretBuffer &&
                    this->m_iActiveHookSretSize > 0 &&
                    this->IsAddressMapped(const_cast<void*>(pOverrideSrc), static_cast<size_t>(this->m_iActiveHookSretSize)))
                {
                    std::memcpy(this->m_pActiveHookSretBuffer, pOverrideSrc, static_cast<size_t>(this->m_iActiveHookSretSize));
                }
            }
            this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookSretBuffer);
        }
        else if (this->m_pActiveHookComplexRetPtr != nullptr)
        {
            float* pRetFloats = reinterpret_cast<float*>(this->m_pActiveHookComplexRetPtr);
            if (reinterpret_cast<uintptr_t>(pRetFloats) >= 0x10000u)
            {
                if (iPluginStatus == Zeus_Override && this->m_bActiveHookComplexRetOverridden)
                {
                    for (int i = 0; i < 3; i++)
                    {
                        pRetFloats[i] = this->m_vecLastResult[i];
                    }
                }
                else
                {
                    for (int i = 0; i < 3; i++)
                    {
                        this->m_vecLastResult[i] = pRetFloats[i];
                    }
                }
            }
            this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookComplexRetPtr);
        }
        else if (iPluginStatus == Zeus_Override)
        {
            this->m_cActiveEngineReturn = cPreOverrideReturn;
        }
        else
        {
            this->m_cActiveEngineReturn = iEngineReturn;
        }

        // Refresh array slots from live engine pointers so Post-Hooks observe any out-parameter writes
        if (this->m_pActiveHookArraySlots != nullptr && !pHook->vecPostForwards.empty())
        {
            for (ZeusHookArraySlot& stSlot : *this->m_pActiveHookArraySlots)
            {
                if (!stSlot.bPassedByValueOnStack && stSlot.uPhysicalStackIndex < vecRawEngineStack.size())
                {
                    const void* pLivePtr = reinterpret_cast<const void*>(static_cast<uintptr_t>(vecRawEngineStack[stSlot.uPhysicalStackIndex]));
                    if (pLivePtr != nullptr)
                    {
                        this->ReadNativeArrayToCells(pLivePtr, stSlot.strType, stSlot.stArray, stSlot.vecBaselineCells);
                        this->BuildPawnArrayImage(stSlot.stArray, stSlot.vecBaselineCells, stSlot.vecPawnImage);
                    }
                }
            }
        }

        SyncOverriddenScalarRefsToOriginals();
    }
    else
    {
        // If it was superceded, ensure the overridden return remains active
        if (this->m_pActiveHookSretBuffer != nullptr)
        {
            if (cPreOverrideReturn != 0)
            {
                const void* pOverrideSrc = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(cPreOverrideReturn)));
                if (pOverrideSrc != this->m_pActiveHookSretBuffer &&
                    this->m_iActiveHookSretSize > 0 &&
                    this->IsAddressMapped(const_cast<void*>(pOverrideSrc), static_cast<size_t>(this->m_iActiveHookSretSize)))
                {
                    std::memcpy(this->m_pActiveHookSretBuffer, pOverrideSrc, static_cast<size_t>(this->m_iActiveHookSretSize));
                }
            }
            this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookSretBuffer);
        }
        else if (this->m_pActiveHookComplexRetPtr != nullptr)
        {
            const float* pRetFloats = reinterpret_cast<const float*>(this->m_pActiveHookComplexRetPtr);
            if (reinterpret_cast<uintptr_t>(pRetFloats) >= 0x10000u)
            {
                for (int i = 0; i < 3; i++)
                {
                    this->m_vecLastResult[i] = pRetFloats[i];
                }
            }
            this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookComplexRetPtr);
        }
        else
        {
            this->m_cActiveEngineReturn = cPreOverrideReturn;
        }

        SyncOverriddenScalarRefsToOriginals();
    }

    // Refresh scalar Pass_Reference arguments so Post-Hooks see updated out-parameter values
    if (this->m_pActiveHookScalarRefSlots != nullptr && !pHook->vecPostForwards.empty())
    {
        for (const ZeusHookScalarRefSlot& stRef : *this->m_pActiveHookScalarRefSlots)
        {
            if (stRef.uPawnArgIndex >= vecPawnArgs.size())
            {
                continue;
            }
            const void* pLivePtr = (stRef.bOverriddenByNative && !stRef.vecOverrideNativeBytes.empty())
                ? static_cast<const void*>(stRef.vecOverrideNativeBytes.data())
                : stRef.pOriginalEnginePtr;
            vecPawnArgs[stRef.uPawnArgIndex] = static_cast<std::uint32_t>(
                this->ReadScalarReferenceToCell(pLivePtr, stRef.strType));
        }
    }

    std::vector<int> vecPostForwardsCopy = pHook->vecPostForwards;
    for (int iForward : vecPostForwardsCopy)
    {
        if (pHook->bPendingRemoval)
        {
            break;
        }
        PrepareHookArraysForForward(false);
        this->Internal_ExecuteForward(iForward, ZeusHook_Post, vecPawnArgs);
    }

    SyncOverriddenScalarRefsToOriginals();

    if (this->m_pActiveHookSretBuffer != nullptr)
    {
        if (this->m_cActiveEngineReturn != 0)
        {
            const void* pPostOverrideSrc = reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(this->m_cActiveEngineReturn)));
            if (pPostOverrideSrc != this->m_pActiveHookSretBuffer &&
                this->m_iActiveHookSretSize > 0 &&
                this->IsAddressMapped(const_cast<void*>(pPostOverrideSrc), static_cast<size_t>(this->m_iActiveHookSretSize)))
            {
                std::memcpy(this->m_pActiveHookSretBuffer, pPostOverrideSrc, static_cast<size_t>(this->m_iActiveHookSretSize));
            }
        }
        this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookSretBuffer);
    }
    else if (this->m_pActiveHookComplexRetPtr != nullptr)
    {
        this->m_cActiveEngineReturn = reinterpret_cast<cell>(this->m_pActiveHookComplexRetPtr);
    }

    if (pHook->pfnCxxPostCallback != nullptr)
    {
        pHook->pfnCxxPostCallback(vecRawEngineStack, this->m_cActiveEngineReturn);
    }

    cell cFinalDispatchReturn = this->m_cActiveEngineReturn;
    m_vecActiveDispatchHookIds.pop_back();

    if (pHook->bPendingRemoval &&
        std::find(m_vecActiveDispatchHookIds.begin(), m_vecActiveDispatchHookIds.end(), iHookId) == m_vecActiveDispatchHookIds.end())
    {
        for (int iForward : pHook->vecPreForwards)
        {
            MF_UnregisterSPForward(iForward);
        }
        pHook->vecPreForwards.clear();

        for (int iForward : pHook->vecPostForwards)
        {
            MF_UnregisterSPForward(iForward);
        }
        pHook->vecPostForwards.clear();

        this->ToggleHook(pHook, false);
        pFunc->bIsHooked = false;

        // Defer freeing pGatewayAddress past ThinStub's epilogue return instructions
        if (pHook->pGatewayAddress != nullptr)
        {
            m_vecRetiredGateways.push_back(pHook->pGatewayAddress);
            pHook->pGatewayAddress = nullptr;
        }

        m_mapHooks.erase(iHookId);
        delete pHook;
    }

    return cFinalDispatchReturn;
}

void ZeusFunctionManager::ClearAllHooks()
{
    m_iEntityCleanupHookId = 0;
    m_bEntityCleanupReady = false;

    while (!m_mapHooks.empty())
    {
        int iHookId = m_mapHooks.begin()->first;
        this->RemoveHook(iHookId);
    }

    this->FlushRetiredGateways();
    Zeus::AmxxLogEx("All active hooks have been safely removed and memory restored.");
}

bool ZeusFunctionManager::IsFunctionEntryPoint(const uint8_t* pMirrorBase, size_t uLibSize, size_t uOffset)
{
    if (pMirrorBase == nullptr || uOffset + 6 >= uLibSize)
    {
        return false;
    }

    const uint8_t* pCode = &pMirrorBase[uOffset];

    // Reject zeroed gaps, compiler padding bytes, and relative jumps immediately
    if (pCode[0] == 0x00 || pCode[0] == 0xCC || pCode[0] == 0x90 || pCode[0] == 0xE9 ||
        GetAlignmentNopLength(this, pMirrorBase, uLibSize, uOffset) > 0)
    {
        return false;
    }

    // Advance past optional Intel CET endbr32 (F3 0F 1E FB) when inspecting the prologue opcode
    const uint8_t* pPrologue = pCode;
    size_t uPrologueOff = uOffset;
    bool bHasEndbr32 = false;
    if (uOffset + 10 < uLibSize &&
        pCode[0] == 0xF3 && pCode[1] == 0x0F && pCode[2] == 0x1E && pCode[3] == 0xFB)
    {
        bHasEndbr32 = true;
        pPrologue = &pMirrorBase[uOffset + 4];
        uPrologueOff = uOffset + 4;
        if (pPrologue[0] == 0x00 || pPrologue[0] == 0xCC || pPrologue[0] == 0x90 || pPrologue[0] == 0xE9 ||
            GetAlignmentNopLength(this, pMirrorBase, uLibSize, uPrologueOff) > 0)
        {
            return false;
        }
    }

    // Linux GCC -fPIC leaf/FPO prologue starting directly with: call __x86.get_pc_thunk.<reg>; add <reg>, imm32
    if (pPrologue[0] == 0xE8)
    {
        if (uPrologueOff + 11 < uLibSize &&
            ((pPrologue[5] == 0x81 && pPrologue[6] >= 0xC0 && pPrologue[6] <= 0xC7) || pPrologue[5] == 0x05))
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pPrologue[1]);
            intptr_t iThk = static_cast<intptr_t>(uPrologueOff + 5) + iRel;
            if (iThk >= 0 && static_cast<size_t>(iThk) + 4 <= uLibSize &&
                pMirrorBase[iThk] == 0x8B && (pMirrorBase[iThk + 1] & 0xC7) == 0x04 &&
                pMirrorBase[iThk + 2] == 0x24 && pMirrorBase[iThk + 3] == 0xC3)
            {
                return true;
            }
        }
        return false;
    }

    // 1. Unmistakable Standard Frame Prologues (MSVC & GCC)
    if (pPrologue[0] == 0x55)
    {
        // push ebp; mov ebp, esp (55 8B EC or 55 89 E5)
        if ((pPrologue[1] == 0x8B && pPrologue[2] == 0xEC) ||
            (pPrologue[1] == 0x89 && pPrologue[2] == 0xE5))
        {
            return true;
        }
    }

    // Linux GCC -fPIC prologue: push ebx; [sub esp, imm8;] call __x86.get_pc_thunk.bx; add ebx, imm32
    if (pPrologue[0] == 0x53)
    {
        if (pPrologue[1] == 0xE8 && uPrologueOff + 12 < uLibSize &&
            pPrologue[6] == 0x81 && pPrologue[7] == 0xC3)
        {
            return true;
        }
        if (pPrologue[1] == 0x83 && pPrologue[2] == 0xEC && pPrologue[4] == 0xE8 &&
            uPrologueOff + 15 < uLibSize && pPrologue[9] == 0x81 && pPrologue[10] == 0xC3)
        {
            return true;
        }
    }

    // 2. Check for Preceding Function Boundary
    bool bHasBoundary = (uOffset == 0);
    bool bHasStrongPadding = false;

    if (uOffset > 0)
    {
        uint8_t uPrev1 = pMirrorBase[uOffset - 1];

        // Preceded by INT3 (0xCC) or NOP (0x90) alignment padding
        if (uPrev1 == 0xCC || uPrev1 == 0x90)
        {
            bool bDoublePad = (uOffset >= 2 && pMirrorBase[uOffset - 2] == uPrev1);
            // Exclude 0xCCCCCCxx / 0x909090xx 32-bit immediates inside MOV reg, imm32 or PUSH imm32
            if (bDoublePad && uOffset >= 5)
            {
                uint8_t uImmOp = pMirrorBase[uOffset - 5];
                if ((uImmOp >= 0xB8 && uImmOp <= 0xBF) || uImmOp == 0x68 || uImmOp == 0xA1 || uImmOp == 0xA3)
                {
                    bDoublePad = false;
                }
            }

            bool bSinglePadAfterRet =
                (uOffset >= 2 && pMirrorBase[uOffset - 2] == 0xC3) ||
                (uOffset >= 4 && pMirrorBase[uOffset - 4] == 0xC2 && pMirrorBase[uOffset - 2] == 0x00 &&
                    (pMirrorBase[uOffset - 3] % 4 == 0));

            if ((uOffset % 16 == 0) || bDoublePad || bSinglePadAfterRet)
            {
                bHasBoundary = true;
                bHasStrongPadding = true;
            }
        }
        // Preceded by RET (0xC3)
        else if (uPrev1 == 0xC3)
        {
            bHasBoundary = true;
        }
        // Preceded by RETN imm16 (0xC2 XX 0x00)
        else if (uOffset >= 3 && pMirrorBase[uOffset - 3] == 0xC2 && uPrev1 == 0x00 && (pMirrorBase[uOffset - 2] % 4 == 0))
        {
            bHasBoundary = true;
        }
        // Preceded by MSVC __fastfail (CD 29) or GCC ud2 (0F 0B)
        else if (uOffset >= 2 &&
            ((pMirrorBase[uOffset - 2] == 0xCD && uPrev1 == 0x29) ||
                (pMirrorBase[uOffset - 2] == 0x0F && uPrev1 == 0x0B)))
        {
            bHasBoundary = true;
        }
        // GCC / GAS multi-byte NOP alignment on 16-byte boundary (e.g. 8D 74 26 00, 0F 1F ..., 66 90)
        else if ((uOffset % 16 == 0) && uOffset >= 3)
        {
            if ((uPrev1 == 0x00 && (
                    pMirrorBase[uOffset - 2] == 0x26 ||
                    pMirrorBase[uOffset - 2] == 0x27 ||
                    pMirrorBase[uOffset - 2] == 0x00 ||
                    (pMirrorBase[uOffset - 3] == 0x8D && (pMirrorBase[uOffset - 2] == 0x76 || pMirrorBase[uOffset - 2] == 0x7F)) ||
                    (pMirrorBase[uOffset - 3] == 0x0F && pMirrorBase[uOffset - 2] == 0x1F) ||
                    (uOffset >= 4 && pMirrorBase[uOffset - 4] == 0x0F && pMirrorBase[uOffset - 3] == 0x1F))) ||
                (pMirrorBase[uOffset - 2] == 0x66 && uPrev1 == 0x90))
            {
                bHasBoundary = true;
                bHasStrongPadding = true;
            }
        }
    }

    if (!bHasBoundary)
    {
        return false;
    }

    // If preceded by explicit multi-byte compiler padding, CET endbr32, or aligned padding, accept valid code
    if (bHasStrongPadding || bHasEndbr32)
    {
        return true;
    }

    uint8_t b0 = pPrologue[0];
    uint8_t b1 = pPrologue[1];

    // FPO & __thiscall Prologues (stack alloc, register saves, member/stack/global loads, stores, float loads) after RET/RETN
    if ((b0 == 0x83 && b1 == 0xEC) ||
        (b0 == 0x81 && b1 == 0xEC && pPrologue[4] == 0x00 && pPrologue[5] == 0x00) ||
        (b0 >= 0x50 && b0 <= 0x57) ||
        b0 == 0x8A || b0 == 0x8B ||
        (b0 == 0x89 && (b1 == 0x44 || b1 == 0x4C || b1 == 0x54) && pPrologue[2] == 0x24) ||
        (b0 == 0x0F && (b1 == 0xB6 || b1 == 0xB7 || b1 == 0xBE || b1 == 0xBF)) ||
        (b0 >= 0xA0 && b0 <= 0xA3) ||
        b0 == 0x6A || b0 == 0x68 ||
        ((b0 == 0xC6 || b0 == 0xC7) && ((b1 & 0x38) == 0x00)) ||
        ((b0 == 0x30 || b0 == 0x31 || b0 == 0x32 || b0 == 0x33) && (b1 == 0xC0 || b1 == 0xD2)) ||
        (b0 >= 0xB0 && b0 <= 0xBF) ||
        ((b0 == 0x80 || b0 == 0x83) && (b1 == 0x3D || b1 == 0x79 || (b1 == 0x7C && pPrologue[2] == 0x24))) ||
        (b0 == 0x85 && (b1 == 0xC9 || b1 == 0xC0)) ||
        ((b0 == 0xF6 || b0 == 0xF7) && ((b1 & 0x38) == 0x00)) ||
        (b0 == 0x8D && (b1 == 0x41 || b1 == 0x81 || (b1 == 0x44 && pPrologue[2] == 0x24))) ||
        ((b0 == 0xD9 || b0 == 0xDD) && (((b1 & 0xC0) != 0xC0 && (b1 & 0x38) == 0x00) || b1 == 0xEE || b1 == 0xE8)) ||
        (b0 == 0xFF && (b1 == 0x15 || b1 == 0x25 || b1 == 0x35 || b1 == 0x31 || b1 == 0x71 ||
            (b1 == 0x74 && pPrologue[2] == 0x24) || b1 == 0x21 || b1 == 0x61 || b1 == 0xA1)))
    {
        return true;
    }

    return false;
}

bool ZeusFunctionManager::VerifyInstructionStream(const uint8_t* pMirrorBase, size_t uStartOffset, size_t uTargetOffset)
{
    size_t uWalk = uStartOffset;
    size_t uMaxBranchDest = uStartOffset;

    while (uWalk < uTargetOffset)
    {
        uint8_t uOp = pMirrorBase[uWalk];

        // If we hit INT3 padding, we crossed a function boundary
        if (uOp == 0xCC)
        {
            return false;
        }

        int iLen = this->GetInstructionLength(const_cast<unsigned char*>(&pMirrorBase[uWalk]));
        if (iLen <= 0)
        {
            return false;
        }

        // Track forward intra-function branches so early returns don't falsely terminate verification
        if (uOp >= 0x70 && uOp <= 0x7F && iLen == 2)
        {
            int8_t iRel8 = static_cast<int8_t>(pMirrorBase[uWalk + 1]);
            if (iRel8 > 0)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uWalk + 2 + static_cast<size_t>(iRel8));
            }
        }
        else if (uOp == 0xEB && iLen == 2)
        {
            int8_t iRel8 = static_cast<int8_t>(pMirrorBase[uWalk + 1]);
            if (iRel8 > 0)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uWalk + 2 + static_cast<size_t>(iRel8));
            }
            else if (uWalk >= uMaxBranchDest)
            {
                return false;
            }
        }
        else if (uOp == 0x0F && iLen == 6 && pMirrorBase[uWalk + 1] >= 0x80 && pMirrorBase[uWalk + 1] <= 0x8F)
        {
            int32_t iRel32 = *reinterpret_cast<const int32_t*>(&pMirrorBase[uWalk + 2]);
            if (iRel32 > 0 && iRel32 <= 16384)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uWalk + 6 + static_cast<size_t>(iRel32));
            }
        }
        else if (uOp == 0xE9 && iLen == 5)
        {
            int32_t iRel32 = *reinterpret_cast<const int32_t*>(&pMirrorBase[uWalk + 1]);
            if (iRel32 > 0 && iRel32 <= 16384)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uWalk + 5 + static_cast<size_t>(iRel32));
            }
            else if (uWalk >= uMaxBranchDest)
            {
                // Unconditional tail jump with no forward branch bypassing it ends this function
                return false;
            }
        }
        else if ((uOp == 0xC3 || uOp == 0xCB) ||
            (uOp == 0xC2 && iLen == 3 && pMirrorBase[uWalk + 2] == 0x00 && (pMirrorBase[uWalk + 1] % 4 == 0)))
        {
            // If no earlier forward branch jumps past this RET, the preceding function ended here
            if (uWalk >= uMaxBranchDest)
            {
                return false;
            }
        }

        uWalk += static_cast<size_t>(iLen);
    }

    return (uWalk == uTargetOffset);
}

void* ZeusFunctionManager::BacktrackToFunctionStart(const uint8_t* pMirrorBase, uint8_t* pLiveBase, size_t uLibSize, size_t uMatchOffset)
{
    size_t uMinOffset = (uMatchOffset > 16384) ? (uMatchOffset - 16384) : 0;

    for (size_t uCand = uMatchOffset; uCand > uMinOffset; )
    {
        uCand--;

        if (this->IsFunctionEntryPoint(pMirrorBase, uLibSize, uCand))
        {
            if (this->VerifyInstructionStream(pMirrorBase, uCand, uMatchOffset))
            {
                void* pResolved = reinterpret_cast<void*>(pLiveBase + uCand);
                return this->ResolveThunk(pResolved);
            }
        }
    }

    return reinterpret_cast<void*>(pLiveBase + uMatchOffset);
}

void* ZeusFunctionManager::ResolveSmartSignature(const std::string& strLibrary, void* pMatchedAddress, const std::vector<bool>& vecWildcards)
{
    if (pMatchedAddress == nullptr)
    {
        return nullptr;
    }

    void* pBase = nullptr;
    size_t uSize = 0;

    if (!this->GetLibraryInfo(strLibrary, pBase, uSize))
    {
        return pMatchedAddress;
    }

    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);
    uintptr_t uMatchAddr = reinterpret_cast<uintptr_t>(pMatchedAddress);

    if (uMatchAddr < uLiveBase || uMatchAddr >= (uLiveBase + uSize))
    {
        return pMatchedAddress;
    }

    size_t uMatchOffset = uMatchAddr - uLiveBase;
    const uint8_t* pMirrorBase = reinterpret_cast<const uint8_t*>(pBase);

    auto itMirror = m_mapPristineMirrors.find(strLibrary);
    if (itMirror != m_mapPristineMirrors.end() && !itMirror->second.vecMemory.empty())
    {
        pMirrorBase = itMirror->second.vecMemory.data();
    }

    const uint8_t* pMirrorMatch = pMirrorBase + uMatchOffset;
    size_t uSigLength = vecWildcards.size();

    // -------------------------------------------------------------------------
    // PHASE 1: DIRECT ENTRY POINT CONFIRMATION
    // -------------------------------------------------------------------------
    // Check function prologue alignment BEFORE scanning internal instructions so a
    // function signature containing an internal 'E8 ? ? ? ?' call is never hijacked.
    if (this->IsFunctionEntryPoint(pMirrorBase, uSize, uMatchOffset))
    {
        return this->ResolveThunk(pMatchedAddress);
    }

    // -------------------------------------------------------------------------
    // PHASE 2: EXPLICIT CALL-SITE / POINTER XREF DETECTION
    // -------------------------------------------------------------------------
    for (size_t uInstOffset = 0; uInstOffset < uSigLength; )
    {
        int iLen = this->GetInstructionLength(const_cast<unsigned char*>(&pMirrorMatch[uInstOffset]));
        if (iLen <= 0)
        {
            iLen = 1;
        }

        uint8_t uOp = pMirrorMatch[uInstOffset];

        // 2A. Relative Call/Jump XREF only when the signature itself starts at the E8/E9 instruction
        if (uInstOffset == 0 && (uOp == 0xE8 || uOp == 0xE9) && !vecWildcards[0] && (uMatchOffset + 5 <= uSize))
        {
            int32_t iRelOffset = *reinterpret_cast<const int32_t*>(&pMirrorMatch[1]);
            intptr_t iTargetOffset = static_cast<intptr_t>(uMatchOffset + 5) + iRelOffset;

            if (iTargetOffset >= 0 && static_cast<size_t>(iTargetOffset) + 4 <= uSize)
            {
                // Never follow a Linux __x86.get_pc_thunk.<reg> helper as a target function
                const uint8_t* pDest = &pMirrorBase[iTargetOffset];
                bool bIsPcThunk = (uOp == 0xE8 && pDest[0] == 0x8B &&
                    (pDest[1] & 0xC7) == 0x04 && pDest[2] == 0x24 && pDest[3] == 0xC3);

                if (!bIsPcThunk)
                {
                    void* pTarget = reinterpret_cast<void*>(uLiveBase + static_cast<size_t>(iTargetOffset));
                    return this->ResolveThunk(pTarget);
                }
            }
        }

        // 2B. Absolute Function Pointers (e.g. PUSH Target_Address / JMP [Target_Address])
        if (uInstOffset == 0 && iLen >= 5 && (uInstOffset + static_cast<size_t>(iLen)) <= uSigLength)
        {
            auto IsExecCandOffset = [&](size_t uOff) -> bool
                {
                    if (itMirror == m_mapPristineMirrors.end() || itMirror->second.vecExecRanges.empty())
                    {
                        return (uOff < uSize);
                    }
                    for (const ZeusExecRange& stR : itMirror->second.vecExecRanges)
                    {
                        if (uOff >= stR.uStart && uOff < stR.uEnd)
                        {
                            return true;
                        }
                    }
                    return false;
                };

            size_t uOperandIdx = uInstOffset + static_cast<size_t>(iLen) - 4;

            if (vecWildcards[uOperandIdx] && vecWildcards[uOperandIdx + 1] &&
                vecWildcards[uOperandIdx + 2] && vecWildcards[uOperandIdx + 3])
            {
                uintptr_t uCandidateAddr = *reinterpret_cast<const uint32_t*>(&pMirrorMatch[uOperandIdx]);

                if (uCandidateAddr >= uLiveBase && uCandidateAddr < (uLiveBase + uSize))
                {
                    size_t uCandOffset = uCandidateAddr - uLiveBase;

                    if (IsExecCandOffset(uCandOffset) && this->IsFunctionEntryPoint(pMirrorBase, uSize, uCandOffset))
                    {
                        return this->ResolveThunk(reinterpret_cast<void*>(uCandidateAddr));
                    }

                    bool bIsIndirectCallOrJmp = (uOp == 0xFF) && (iLen >= 6) &&
                        ((((pMirrorMatch[1] >> 3) & 7) == 2) || (((pMirrorMatch[1] >> 3) & 7) == 4));

                    if (bIsIndirectCallOrJmp && uCandOffset + sizeof(uintptr_t) <= uSize)
                    {
                        uintptr_t uDerefAddr = *reinterpret_cast<const uintptr_t*>(&pMirrorBase[uCandOffset]);
                        if (uDerefAddr >= uLiveBase && uDerefAddr < (uLiveBase + uSize))
                        {
                            size_t uDerefOff = uDerefAddr - uLiveBase;
                            if (IsExecCandOffset(uDerefOff) && this->IsFunctionEntryPoint(pMirrorBase, uSize, uDerefOff))
                            {
                                return this->ResolveThunk(reinterpret_cast<void*>(uDerefAddr));
                            }
                        }
                    }
                }
            }
        }

        uInstOffset += static_cast<size_t>(iLen);
    }

    // -------------------------------------------------------------------------
    // PHASE 3: MID-FUNCTION BACKTRACKING
    // -------------------------------------------------------------------------
    // The signature matched the internal body of a function. Backtrack up the
    // verified instruction stream to locate the enclosing function's entry point.
    return this->BacktrackToFunctionStart(pMirrorBase, reinterpret_cast<uint8_t*>(pBase), uSize, uMatchOffset);
}

void* ZeusFunctionManager::FindSignature(const std::string& strLib, const std::string& strSig)
{
    if (strSig.empty())
    {
        return nullptr;
    }

    std::string strCleanSig;
    intptr_t iInlineOffset = 0;
    bool bHasInlineOffset = false;
    ZeusMemory::SplitInlineSigilOffset(strSig, strCleanSig, iInlineOffset, bHasInlineOffset);

    if (strCleanSig.empty())
    {
        return nullptr;
    }

    // 1. Symbol Resolution (Bypasses signature scanning entirely)
    if (strCleanSig[0] == '@')
    {
        const char* pszSymbol = strCleanSig.c_str() + 1; // Strip the '@'

        #ifndef ZEUS_IS_WINDOWS
        void* pBase = nullptr;
        size_t uSize = 0;
        this->GetLibraryInfo(strLib, pBase, uSize);
        this->CaptureLibraryMirror(strLib);

        std::string strElfPath = "";
        uintptr_t uSymBase = reinterpret_cast<uintptr_t>(pBase);
        auto itMirror = m_mapPristineMirrors.find(strLib);
        if (itMirror != m_mapPristineMirrors.end())
        {
            strElfPath = itMirror->second.strFilePath;
            if (itMirror->second.uLoadBias != 0)
            {
                uSymBase = itMirror->second.uLoadBias;
            }
        }

        if (strElfPath.empty())
        {
            void* pAnchor = nullptr;
            if (strLib == "mod" || strLib == "server")
            {
                pAnchor = reinterpret_cast<void*>(gpGamedllFuncs->dllapi_table->pfnSpawn);
            }
            else if (strLib == "engine")
            {
                pAnchor = reinterpret_cast<void*>(g_engfuncs.pfnServerPrint);
            }

            Dl_info info;
            if (pAnchor != nullptr && dladdr(pAnchor, &info) != 0 && info.dli_fname != nullptr)
            {
                strElfPath = info.dli_fname;
            }
        }

        if (!strElfPath.empty())
        {
            void* handle = dlopen(strElfPath.c_str(), RTLD_NOW | RTLD_NOLOAD);
            if (!handle)
            {
                handle = dlopen(strElfPath.c_str(), RTLD_NOW);
            }
            if (handle)
            {
                void* pResult = dlsym(handle, pszSymbol);
                dlclose(handle);

                if (pResult)
                {
                    return bHasInlineOffset
                        ? reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pResult) + iInlineOffset)
                        : pResult;
                }
            }

            if (uSymBase != 0)
            {
                void* pElfResult = this->FindSymbolInELF(strElfPath, reinterpret_cast<void*>(uSymBase), pszSymbol);
                if (pElfResult)
                {
                    return bHasInlineOffset
                        ? reinterpret_cast<void*>(reinterpret_cast<intptr_t>(pElfResult) + iInlineOffset)
                        : pElfResult;
                }
            }
        }

        return nullptr;
        #else
        (void)pszSymbol;
        return nullptr;
        #endif
    }

    // 2. Standard Memory Signature Scan
    std::vector<void*> vecResults = this->FindAllSignatures(strLib, strCleanSig);

    if (vecResults.empty())
    {
        #ifdef ZEUS_DEBUG
        Zeus::ConsoleLog("Fatal: Signature not found in library '{}'. Memory may be heavily corrupted.", strLib);
        #endif
        return nullptr;
    }

    if (vecResults.size() > 1)
    {
        #ifdef ZEUS_DEBUG
        Zeus::ConsoleLog("Fatal: Signature matched {} times in '{}'. Signatures must be 100% unique!", vecResults.size(), strLib);
        #endif
        return nullptr;
    }

    if (bHasInlineOffset)
    {
        void* pShifted = reinterpret_cast<void*>(reinterpret_cast<intptr_t>(vecResults[0]) + iInlineOffset);
        return this->ResolveThunk(pShifted);
    }

    // 3. Extract wildcards for the Heuristic Resolver
    std::vector<unsigned char> vecPatBytes;
    std::vector<bool> vecWildcards;
    ZeusMemory::ParseByteSignaturePattern(strCleanSig, vecPatBytes, vecWildcards);

    return this->ResolveSmartSignature(strLib, vecResults[0], vecWildcards);
}

#ifdef ZEUS_IS_LINUX
void* ZeusFunctionManager::FindSymbolInELF(const std::string& strLibraryPath, void* pLiveBase, const std::string& strSymbolName)
{
    if (!pLiveBase || strLibraryPath.empty() || strSymbolName.empty())
        return nullptr;

    int fd = open(strLibraryPath.c_str(), O_RDONLY);
    if (fd < 0) return nullptr;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(Elf32_Ehdr)))
    {
        close(fd);
        return nullptr;
    }

    void* pMap = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);

    if (pMap == MAP_FAILED) return nullptr;

    Elf32_Ehdr* pEhdr = reinterpret_cast<Elf32_Ehdr*>(pMap);
    if (memcmp(pEhdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        pEhdr->e_shoff == 0 ||
        static_cast<size_t>(pEhdr->e_shoff) + static_cast<size_t>(pEhdr->e_shnum) * sizeof(Elf32_Shdr) > static_cast<size_t>(st.st_size))
    {
        munmap(pMap, st.st_size);
        return nullptr;
    }

    Elf32_Shdr* pShdr = reinterpret_cast<Elf32_Shdr*>(reinterpret_cast<char*>(pMap) + pEhdr->e_shoff);
    void* pResultAddress = nullptr;

    // Check both Static Symbol Table (.symtab) and Dynamic Symbol Table (.dynsym)
    for (uint32_t uTargetType : { static_cast<uint32_t>(SHT_SYMTAB), static_cast<uint32_t>(SHT_DYNSYM) })
    {
        for (int i = 0; i < pEhdr->e_shnum && pResultAddress == nullptr; ++i)
        {
            if (pShdr[i].sh_type != uTargetType || pShdr[i].sh_link >= pEhdr->e_shnum)
            {
                continue;
            }

            const Elf32_Shdr& stSymSec = pShdr[i];
            const Elf32_Shdr& stStrSec = pShdr[stSymSec.sh_link];

            if (static_cast<size_t>(stSymSec.sh_offset) + stSymSec.sh_size > static_cast<size_t>(st.st_size) ||
                static_cast<size_t>(stStrSec.sh_offset) + stStrSec.sh_size > static_cast<size_t>(st.st_size))
            {
                continue;
            }

            const Elf32_Sym* pSyms = reinterpret_cast<const Elf32_Sym*>(reinterpret_cast<const char*>(pMap) + stSymSec.sh_offset);
            size_t uNumSyms = stSymSec.sh_size / sizeof(Elf32_Sym);
            const char* szStrings = reinterpret_cast<const char*>(pMap) + stStrSec.sh_offset;

            for (size_t s = 0; s < uNumSyms; ++s)
            {
                if (pSyms[s].st_shndx == SHN_UNDEF || pSyms[s].st_value == 0 || pSyms[s].st_name >= stStrSec.sh_size)
                {
                    continue;
                }

                if (std::strcmp(szStrings + pSyms[s].st_name, strSymbolName.c_str()) == 0)
                {
                    pResultAddress = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(pLiveBase) + pSyms[s].st_value);
                    break;
                }
            }
        }

        if (pResultAddress != nullptr)
        {
            break;
        }
    }

    munmap(pMap, st.st_size);
    return pResultAddress;
}
#endif

#ifdef ZEUS_IS_WINDOWS
static std::string ZeusNormalizeWindowsLibName(const char* pszBaseName, bool bIsAmxxModule, bool bIsMetamodPlugin)
{
    if (pszBaseName == nullptr || pszBaseName[0] == '\0')
    {
        return "";
    }

    std::string strFile = pszBaseName;
    for (size_t i = 0; i < strFile.size(); i++)
    {
        if (strFile[i] >= 'A' && strFile[i] <= 'Z')
        {
            strFile[i] = static_cast<char>(strFile[i] + ('a' - 'A'));
        }
    }

    if (bIsAmxxModule)
    {
        size_t uTagPos = strFile.find("_amxx");
        if (uTagPos == std::string::npos)
        {
            return "";
        }

        std::string strTail = strFile.substr(uTagPos + 5);
        if (strTail != ".dll")
        {
            return "";
        }

        return strFile.substr(0, uTagPos);
    }

    if (bIsMetamodPlugin)
    {
        if (strFile.find("_amxx") != std::string::npos)
        {
            return "";
        }

        if (strFile.size() > 4 && strFile.compare(strFile.size() - 4, 4, ".dll") == 0)
        {
            strFile.erase(strFile.size() - 4);
        }

        if (strFile.size() > 3 && strFile.compare(strFile.size() - 3, 3, "_mm") == 0)
        {
            strFile.erase(strFile.size() - 3);
        }

        if (strFile == "metamod" || strFile == "amxmodx" || strFile == "zeus")
        {
            return "";
        }

        return strFile;
    }

    return "";
}
#endif

bool ZeusFunctionManager::GetLibraryInfo(const std::string& strLibrary, void*& pBase, size_t& uSize)
{
    if (strLibrary.empty())
    {
        return false;
    }

    std::string strLower = strLibrary;
    for (size_t i = 0; i < strLower.size(); i++)
    {
        if (strLower[i] >= 'A' && strLower[i] <= 'Z')
        {
            strLower[i] = static_cast<char>(strLower[i] + ('a' - 'A'));
        }
    }

    void* pAnchor = nullptr;
    std::string strTargetName = "";
    bool bIsAmxxModule = false;
    bool bIsMetamodPlugin = false;

    if (strLower == "engine")
    {
        pAnchor = reinterpret_cast<void*>(g_engfuncs.pfnServerPrint);
    }
    else if (strLower == "mod")
    {
        if (gpGamedllFuncs != nullptr && gpGamedllFuncs->dllapi_table != nullptr)
        {
            pAnchor = reinterpret_cast<void*>(gpGamedllFuncs->dllapi_table->pfnSpawn);
        }
    }
    else if (strLower == "metamod")
    {
        if (gpMetaUtilFuncs != nullptr && gpMetaUtilFuncs->pfnLogConsole != nullptr)
        {
            pAnchor = reinterpret_cast<void*>(gpMetaUtilFuncs->pfnLogConsole);
        }
    }
    else if (strLower == "amxx")
    {
        if (MF_AddNatives != nullptr)
        {
            pAnchor = reinterpret_cast<void*>(MF_AddNatives);
        }
    }
    else if (strLower.size() > 5 && strLower.compare(strLower.size() - 5, 5, "_amxx") == 0)
    {
        strTargetName = strLower.substr(0, strLower.size() - 5);
        bIsAmxxModule = true;
    }
    else if (strLower.size() > 8 && strLower.compare(strLower.size() - 8, 8, "_metamod") == 0)
    {
        strTargetName = strLower.substr(0, strLower.size() - 8);
        bIsMetamodPlugin = true;
    }
    else
    {
        return false;
    }

    #ifdef ZEUS_IS_WINDOWS
    if (pAnchor != nullptr)
    {
        HMODULE hModule = nullptr;
        if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(pAnchor),
            &hModule))
        {
            MODULEINFO stModuleInfo;
            if (GetModuleInformation(GetCurrentProcess(), hModule, &stModuleInfo, sizeof(stModuleInfo)))
            {
                pBase = stModuleInfo.lpBaseOfDll;
                uSize = static_cast<size_t>(stModuleInfo.SizeOfImage);
                return true;
            }
        }
    }
    else if (!strTargetName.empty())
    {
        HMODULE hModules[1024];
        DWORD dwBytesNeeded = 0;

        if (EnumProcessModules(GetCurrentProcess(), hModules, sizeof(hModules), &dwBytesNeeded))
        {
            size_t uCount = dwBytesNeeded / sizeof(HMODULE);
            if (uCount > 1024)
            {
                uCount = 1024;
            }

            char szBaseName[MAX_PATH];
            for (size_t i = 0; i < uCount; i++)
            {
                if (GetModuleBaseNameA(GetCurrentProcess(), hModules[i], szBaseName, sizeof(szBaseName)) > 0)
                {
                    std::string strNorm = ZeusNormalizeWindowsLibName(szBaseName, bIsAmxxModule, bIsMetamodPlugin);
                    if (!strNorm.empty() && strNorm == strTargetName)
                    {
                        MODULEINFO stModuleInfo;
                        if (GetModuleInformation(GetCurrentProcess(), hModules[i], &stModuleInfo, sizeof(stModuleInfo)))
                        {
                            pBase = stModuleInfo.lpBaseOfDll;
                            uSize = static_cast<size_t>(stModuleInfo.SizeOfImage);
                            return true;
                        }
                    }
                }
            }
        }
    }
    #else
    if (pAnchor != nullptr || !strTargetName.empty())
    {
        ZeusLinuxSearch stSearch;
        stSearch.uAnchor = reinterpret_cast<uintptr_t>(pAnchor);
        stSearch.strTargetName = strTargetName;
        stSearch.bIsAmxxModule = bIsAmxxModule;
        stSearch.bIsMetamodPlugin = bIsMetamodPlugin;

        if (dl_iterate_phdr(ZeusPhdrCallback, &stSearch) == 1)
        {
            pBase = stSearch.pBase;
            uSize = stSearch.iSize;
            return true;
        }
    }
    #endif

    return false;
}

template <typename T>
static auto ZeusResolveCheckParm(const T& stFuncs, int) -> decltype(reinterpret_cast<void*>(stFuncs.pfnCheckParm))
{
    return reinterpret_cast<void*>(stFuncs.pfnCheckParm);
}

template <typename T>
static auto ZeusResolveCheckParm(const T& stFuncs, long) -> decltype(reinterpret_cast<void*>(stFuncs.pfnEngCheckParm))
{
    return reinterpret_cast<void*>(stFuncs.pfnEngCheckParm);
}

static void* ZeusResolveCheckParm(...)
{
    return nullptr;
}

void* ZeusFunctionManager::ResolveFromTables(const std::string& strName, const std::string& strLibrary)
{
    if (strLibrary == "engine")
    {
        if (strName == "pfnAddServerCommand") return (void*)g_engfuncs.pfnAddServerCommand;
        if (strName == "pfnAlertMessage") return (void*)g_engfuncs.pfnAlertMessage;
        if (strName == "pfnAllocString") return (void*)g_engfuncs.pfnAllocString;
        if (strName == "pfnAngleVectors") return (void*)g_engfuncs.pfnAngleVectors;
        if (strName == "pfnAnimationAutomove") return (void*)g_engfuncs.pfnAnimationAutomove;
        if (strName == "pfnBuildSoundMsg") return (void*)g_engfuncs.pfnBuildSoundMsg;
        if (strName == "pfnCanSkipPlayer") return (void*)g_engfuncs.pfnCanSkipPlayer;
        if (strName == "pfnChangeLevel") return (void*)g_engfuncs.pfnChangeLevel;
        if (strName == "pfnChangePitch") return (void*)g_engfuncs.pfnChangePitch;
        if (strName == "pfnChangeYaw") return (void*)g_engfuncs.pfnChangeYaw;
        if (strName == "pfnCheckParm" || strName == "pfnEngCheckParm") return ZeusResolveCheckParm(g_engfuncs, 0);
        if (strName == "pfnCheckVisibility") return (void*)g_engfuncs.pfnCheckVisibility;
        if (strName == "pfnClientCommand") return (void*)g_engfuncs.pfnClientCommand;
        if (strName == "pfnClientPrintf") return (void*)g_engfuncs.pfnClientPrintf;
        if (strName == "pfnCmd_Argc") return (void*)g_engfuncs.pfnCmd_Argc;
        if (strName == "pfnCmd_Args") return (void*)g_engfuncs.pfnCmd_Args;
        if (strName == "pfnCmd_Argv") return (void*)g_engfuncs.pfnCmd_Argv;
        if (strName == "pfnCompareFileTime") return (void*)g_engfuncs.pfnCompareFileTime;
        if (strName == "pfnConstructTutorMessageDecayBuffer") return (void*)g_engfuncs.pfnConstructTutorMessageDecayBuffer;
        if (strName == "pfnCRC32_Final") return (void*)g_engfuncs.pfnCRC32_Final;
        if (strName == "pfnCRC32_Init") return (void*)g_engfuncs.pfnCRC32_Init;
        if (strName == "pfnCRC32_ProcessBuffer") return (void*)g_engfuncs.pfnCRC32_ProcessBuffer;
        if (strName == "pfnCRC32_ProcessByte") return (void*)g_engfuncs.pfnCRC32_ProcessByte;
        if (strName == "pfnCreateEntity") return (void*)g_engfuncs.pfnCreateEntity;
        if (strName == "pfnCreateFakeClient") return (void*)g_engfuncs.pfnCreateFakeClient;
        if (strName == "pfnCreateInstancedBaseline") return (void*)g_engfuncs.pfnCreateInstancedBaseline;
        if (strName == "pfnCreateNamedEntity") return (void*)g_engfuncs.pfnCreateNamedEntity;
        if (strName == "pfnCrosshairAngle") return (void*)g_engfuncs.pfnCrosshairAngle;
        if (strName == "pfnCVarGetFloat") return (void*)g_engfuncs.pfnCVarGetFloat;
        if (strName == "pfnCVarGetPointer") return (void*)g_engfuncs.pfnCVarGetPointer;
        if (strName == "pfnCVarGetString") return (void*)g_engfuncs.pfnCVarGetString;
        if (strName == "pfnCVarRegister") return (void*)g_engfuncs.pfnCVarRegister;
        if (strName == "pfnCVarSetFloat") return (void*)g_engfuncs.pfnCVarSetFloat;
        if (strName == "pfnCVarSetString") return (void*)g_engfuncs.pfnCVarSetString;
        if (strName == "pfnCvar_DirectSet") return (void*)g_engfuncs.pfnCvar_DirectSet;
        if (strName == "pfnCvar_RegisterVariable") return (void*)g_engfuncs.pfnCvar_RegisterVariable;
        if (strName == "pfnDecalIndex") return (void*)g_engfuncs.pfnDecalIndex;
        if (strName == "pfnDeltaAddEncoder") return (void*)g_engfuncs.pfnDeltaAddEncoder;
        if (strName == "pfnDeltaFindField") return (void*)g_engfuncs.pfnDeltaFindField;
        if (strName == "pfnDeltaSetField") return (void*)g_engfuncs.pfnDeltaSetField;
        if (strName == "pfnDeltaSetFieldByIndex") return (void*)g_engfuncs.pfnDeltaSetFieldByIndex;
        if (strName == "pfnDeltaUnsetField") return (void*)g_engfuncs.pfnDeltaUnsetField;
        if (strName == "pfnDeltaUnsetFieldByIndex") return (void*)g_engfuncs.pfnDeltaUnsetFieldByIndex;
        if (strName == "pfnDropToFloor") return (void*)g_engfuncs.pfnDropToFloor;
        if (strName == "pfnEmitAmbientSound") return (void*)g_engfuncs.pfnEmitAmbientSound;
        if (strName == "pfnEmitSound") return (void*)g_engfuncs.pfnEmitSound;
        if (strName == "pfnEndSection") return (void*)g_engfuncs.pfnEndSection;
        if (strName == "pfnEngineFprintf") return (void*)g_engfuncs.pfnEngineFprintf;
        if (strName == "pfnEntIsOnFloor") return (void*)g_engfuncs.pfnEntIsOnFloor;
        if (strName == "pfnEntitiesInPVS") return (void*)g_engfuncs.pfnEntitiesInPVS;
        if (strName == "pfnEntOffsetOfPEntity") return (void*)g_engfuncs.pfnEntOffsetOfPEntity;
        if (strName == "pfnFadeClientVolume") return (void*)g_engfuncs.pfnFadeClientVolume;
        if (strName == "pfnFindClientInPVS") return (void*)g_engfuncs.pfnFindClientInPVS;
        if (strName == "pfnFindEntityByString") return (void*)g_engfuncs.pfnFindEntityByString;
        if (strName == "pfnFindEntityByVars") return (void*)g_engfuncs.pfnFindEntityByVars;
        if (strName == "pfnFindEntityInSphere") return (void*)g_engfuncs.pfnFindEntityInSphere;
        if (strName == "pfnForceUnmodified") return (void*)g_engfuncs.pfnForceUnmodified;
        if (strName == "pfnFreeEntPrivateData") return (void*)g_engfuncs.pfnFreeEntPrivateData;
        if (strName == "pfnFreeFile") return (void*)g_engfuncs.pfnFreeFile;
        if (strName == "pfnFunctionFromName") return (void*)g_engfuncs.pfnFunctionFromName;
        if (strName == "pfnGetAimVector") return (void*)g_engfuncs.pfnGetAimVector;
        if (strName == "pfnGetApproxWavePlayLen") return (void*)g_engfuncs.pfnGetApproxWavePlayLen;
        if (strName == "pfnGetAttachment") return (void*)g_engfuncs.pfnGetAttachment;
        if (strName == "pfnGetBonePosition") return (void*)g_engfuncs.pfnGetBonePosition;
        if (strName == "pfnGetCurrentPlayer") return (void*)g_engfuncs.pfnGetCurrentPlayer;
        if (strName == "pfnGetEntityIllum") return (void*)g_engfuncs.pfnGetEntityIllum;
        if (strName == "pfnGetFileSize") return (void*)g_engfuncs.pfnGetFileSize;
        if (strName == "pfnGetGameDir") return (void*)g_engfuncs.pfnGetGameDir;
        if (strName == "pfnGetInfoKeyBuffer") return (void*)g_engfuncs.pfnGetInfoKeyBuffer;
        if (strName == "pfnGetLocalizedStringLength") return (void*)g_engfuncs.pfnGetLocalizedStringLength;
        if (strName == "pfnGetModelPtr") return (void*)g_engfuncs.pfnGetModelPtr;
        if (strName == "pfnGetPhysicsInfoString") return (void*)g_engfuncs.pfnGetPhysicsInfoString;
        if (strName == "pfnGetPhysicsKeyValue") return (void*)g_engfuncs.pfnGetPhysicsKeyValue;
        if (strName == "pfnGetPlayerAuthId") return (void*)g_engfuncs.pfnGetPlayerAuthId;
        if (strName == "pfnGetPlayerStats") return (void*)g_engfuncs.pfnGetPlayerStats;
        if (strName == "pfnGetPlayerUserId") return (void*)g_engfuncs.pfnGetPlayerUserId;
        if (strName == "pfnGetPlayerWONId") return (void*)g_engfuncs.pfnGetPlayerWONId;
        if (strName == "pfnGetSpawnParms") return (void*)g_engfuncs.pfnGetSpawnParms;
        if (strName == "pfnGetTimesTutorMessageShown") return (void*)g_engfuncs.pfnGetTimesTutorMessageShown;
        if (strName == "pfnGetVarsOfEnt") return (void*)g_engfuncs.pfnGetVarsOfEnt;
        if (strName == "pfnIndexOfEdict") return (void*)g_engfuncs.pfnIndexOfEdict;
        if (strName == "pfnInfoKeyValue") return (void*)g_engfuncs.pfnInfoKeyValue;
        if (strName == "pfnInfo_RemoveKey") return (void*)g_engfuncs.pfnInfo_RemoveKey;
        if (strName == "pfnIsCareerMatch") return (void*)g_engfuncs.pfnIsCareerMatch;
        if (strName == "pfnIsDedicatedServer") return (void*)g_engfuncs.pfnIsDedicatedServer;
        if (strName == "pfnIsMapValid") return (void*)g_engfuncs.pfnIsMapValid;
        if (strName == "pfnLightStyle") return (void*)g_engfuncs.pfnLightStyle;
        if (strName == "pfnLoadFileForMe") return (void*)g_engfuncs.pfnLoadFileForMe;
        if (strName == "pfnMakeStatic") return (void*)g_engfuncs.pfnMakeStatic;
        if (strName == "pfnMakeVectors") return (void*)g_engfuncs.pfnMakeVectors;
        if (strName == "pfnMessageBegin") return (void*)g_engfuncs.pfnMessageBegin;
        if (strName == "pfnMessageEnd") return (void*)g_engfuncs.pfnMessageEnd;
        if (strName == "pfnModelFrames") return (void*)g_engfuncs.pfnModelFrames;
        if (strName == "pfnModelIndex") return (void*)g_engfuncs.pfnModelIndex;
        if (strName == "pfnMoveToOrigin") return (void*)g_engfuncs.pfnMoveToOrigin;
        if (strName == "pfnNameForFunction") return (void*)g_engfuncs.pfnNameForFunction;
        if (strName == "pfnNumberOfEntities") return (void*)g_engfuncs.pfnNumberOfEntities;
        if (strName == "pfnParticleEffect") return (void*)g_engfuncs.pfnParticleEffect;
        if (strName == "pfnPEntityOfEntIndex") return (void*)g_engfuncs.pfnPEntityOfEntIndex;
        if (strName == "pfnPEntityOfEntOffset") return (void*)g_engfuncs.pfnPEntityOfEntOffset;
        if (strName == "pfnPlaybackEvent") return (void*)g_engfuncs.pfnPlaybackEvent;
        if (strName == "pfnPointContents") return (void*)g_engfuncs.pfnPointContents;
        if (strName == "pfnPrecacheEvent") return (void*)g_engfuncs.pfnPrecacheEvent;
        if (strName == "pfnPrecacheGeneric") return (void*)g_engfuncs.pfnPrecacheGeneric;
        if (strName == "pfnPrecacheModel") return (void*)g_engfuncs.pfnPrecacheModel;
        if (strName == "pfnPrecacheSound") return (void*)g_engfuncs.pfnPrecacheSound;
        if (strName == "pfnProcessTutorMessageDecayBuffer") return (void*)g_engfuncs.pfnProcessTutorMessageDecayBuffer;
        if (strName == "pfnPvAllocEntPrivateData") return (void*)g_engfuncs.pfnPvAllocEntPrivateData;
        if (strName == "pfnPvEntPrivateData") return (void*)g_engfuncs.pfnPvEntPrivateData;
        if (strName == "pfnQueryClientCvarValue") return (void*)g_engfuncs.pfnQueryClientCvarValue;
        if (strName == "pfnQueryClientCvarValue2") return (void*)g_engfuncs.pfnQueryClientCvarValue2;
        if (strName == "pfnRandomFloat") return (void*)g_engfuncs.pfnRandomFloat;
        if (strName == "pfnRandomLong") return (void*)g_engfuncs.pfnRandomLong;
        if (strName == "pfnRegisterTutorMessageShown") return (void*)g_engfuncs.pfnRegisterTutorMessageShown;
        if (strName == "pfnRegUserMsg") return (void*)g_engfuncs.pfnRegUserMsg;
        if (strName == "pfnRemoveEntity") return (void*)g_engfuncs.pfnRemoveEntity;
        if (strName == "pfnResetTutorMessageDecayData") return (void*)g_engfuncs.pfnResetTutorMessageDecayData;
        if (strName == "pfnRunPlayerMove") return (void*)g_engfuncs.pfnRunPlayerMove;
        if (strName == "pfnSaveSpawnParms") return (void*)g_engfuncs.pfnSaveSpawnParms;
        if (strName == "pfnSequenceGet") return (void*)g_engfuncs.pfnSequenceGet;
        if (strName == "pfnSequencePickSentence") return (void*)g_engfuncs.pfnSequencePickSentence;
        if (strName == "pfnServerCommand") return (void*)g_engfuncs.pfnServerCommand;
        if (strName == "pfnServerExecute") return (void*)g_engfuncs.pfnServerExecute;
        if (strName == "pfnServerPrint") return (void*)g_engfuncs.pfnServerPrint;
        if (strName == "pfnSetClientKeyValue") return (void*)g_engfuncs.pfnSetClientKeyValue;
        if (strName == "pfnSetClientMaxspeed") return (void*)g_engfuncs.pfnSetClientMaxspeed;
        if (strName == "pfnSetFatPAS") return (void*)g_engfuncs.pfnSetFatPAS;
        if (strName == "pfnSetFatPVS") return (void*)g_engfuncs.pfnSetFatPVS;
        if (strName == "pfnSetGroupMask") return (void*)g_engfuncs.pfnSetGroupMask;
        if (strName == "pfnSetKeyValue") return (void*)g_engfuncs.pfnSetKeyValue;
        if (strName == "pfnSetModel") return (void*)g_engfuncs.pfnSetModel;
        if (strName == "pfnSetOrigin") return (void*)g_engfuncs.pfnSetOrigin;
        if (strName == "pfnSetPhysicsKeyValue") return (void*)g_engfuncs.pfnSetPhysicsKeyValue;
        if (strName == "pfnSetSize") return (void*)g_engfuncs.pfnSetSize;
        if (strName == "pfnSetView") return (void*)g_engfuncs.pfnSetView;
        if (strName == "pfnStaticDecal") return (void*)g_engfuncs.pfnStaticDecal;
        if (strName == "pfnSzFromIndex") return (void*)g_engfuncs.pfnSzFromIndex;
        if (strName == "pfnTime") return (void*)g_engfuncs.pfnTime;
        if (strName == "pfnTraceHull") return (void*)g_engfuncs.pfnTraceHull;
        if (strName == "pfnTraceLine") return (void*)g_engfuncs.pfnTraceLine;
        if (strName == "pfnTraceModel") return (void*)g_engfuncs.pfnTraceModel;
        if (strName == "pfnTraceMonsterHull") return (void*)g_engfuncs.pfnTraceMonsterHull;
        if (strName == "pfnTraceSphere") return (void*)g_engfuncs.pfnTraceSphere;
        if (strName == "pfnTraceTexture") return (void*)g_engfuncs.pfnTraceTexture;
        if (strName == "pfnTraceToss") return (void*)g_engfuncs.pfnTraceToss;
        if (strName == "pfnVecToAngles") return (void*)g_engfuncs.pfnVecToAngles;
        if (strName == "pfnVecToYaw") return (void*)g_engfuncs.pfnVecToYaw;
        if (strName == "pfnVoice_GetClientListening") return (void*)g_engfuncs.pfnVoice_GetClientListening;
        if (strName == "pfnVoice_SetClientListening") return (void*)g_engfuncs.pfnVoice_SetClientListening;
        if (strName == "pfnWalkMove") return (void*)g_engfuncs.pfnWalkMove;
        if (strName == "pfnWriteAngle") return (void*)g_engfuncs.pfnWriteAngle;
        if (strName == "pfnWriteByte") return (void*)g_engfuncs.pfnWriteByte;
        if (strName == "pfnWriteChar") return (void*)g_engfuncs.pfnWriteChar;
        if (strName == "pfnWriteCoord") return (void*)g_engfuncs.pfnWriteCoord;
        if (strName == "pfnWriteEntity") return (void*)g_engfuncs.pfnWriteEntity;
        if (strName == "pfnWriteLong") return (void*)g_engfuncs.pfnWriteLong;
        if (strName == "pfnWriteShort") return (void*)g_engfuncs.pfnWriteShort;
        if (strName == "pfnWriteString") return (void*)g_engfuncs.pfnWriteString;
    }
    else if (strLibrary == "mod")
    {
        if (strName == "pfnAddToFullPack") return (void*)gpGamedllFuncs->dllapi_table->pfnAddToFullPack;
        if (strName == "pfnAllowLagCompensation") return (void*)gpGamedllFuncs->dllapi_table->pfnAllowLagCompensation;
        if (strName == "pfnBlocked") return (void*)gpGamedllFuncs->dllapi_table->pfnBlocked;
        if (strName == "pfnClientCommand") return (void*)gpGamedllFuncs->dllapi_table->pfnClientCommand;
        if (strName == "pfnClientConnect") return (void*)gpGamedllFuncs->dllapi_table->pfnClientConnect;
        if (strName == "pfnClientDisconnect") return (void*)gpGamedllFuncs->dllapi_table->pfnClientDisconnect;
        if (strName == "pfnClientKill") return (void*)gpGamedllFuncs->dllapi_table->pfnClientKill;
        if (strName == "pfnClientPutInServer") return (void*)gpGamedllFuncs->dllapi_table->pfnClientPutInServer;
        if (strName == "pfnClientUserInfoChanged") return (void*)gpGamedllFuncs->dllapi_table->pfnClientUserInfoChanged;
        if (strName == "pfnCmdEnd") return (void*)gpGamedllFuncs->dllapi_table->pfnCmdEnd;
        if (strName == "pfnCmdStart") return (void*)gpGamedllFuncs->dllapi_table->pfnCmdStart;
        if (strName == "pfnConnectionlessPacket") return (void*)gpGamedllFuncs->dllapi_table->pfnConnectionlessPacket;
        if (strName == "pfnCreateBaseline") return (void*)gpGamedllFuncs->dllapi_table->pfnCreateBaseline;
        if (strName == "pfnCreateInstancedBaselines") return (void*)gpGamedllFuncs->dllapi_table->pfnCreateInstancedBaselines;
        if (strName == "pfnGameInit") return (void*)gpGamedllFuncs->dllapi_table->pfnGameInit;
        if (strName == "pfnGetGameDescription") return (void*)gpGamedllFuncs->dllapi_table->pfnGetGameDescription;
        if (strName == "pfnGetHullBounds") return (void*)gpGamedllFuncs->dllapi_table->pfnGetHullBounds;
        if (strName == "pfnGetWeaponData") return (void*)gpGamedllFuncs->dllapi_table->pfnGetWeaponData;
        if (strName == "pfnInconsistentFile") return (void*)gpGamedllFuncs->dllapi_table->pfnInconsistentFile;
        if (strName == "pfnKeyValue") return (void*)gpGamedllFuncs->dllapi_table->pfnKeyValue;
        if (strName == "pfnParmsChangeLevel") return (void*)gpGamedllFuncs->dllapi_table->pfnParmsChangeLevel;
        if (strName == "pfnParmsNewLevel") return (void*)gpGamedllFuncs->dllapi_table->pfnParmsNewLevel;
        if (strName == "pfnPlayerCustomization") return (void*)gpGamedllFuncs->dllapi_table->pfnPlayerCustomization;
        if (strName == "pfnPlayerPostThink") return (void*)gpGamedllFuncs->dllapi_table->pfnPlayerPostThink;
        if (strName == "pfnPlayerPreThink") return (void*)gpGamedllFuncs->dllapi_table->pfnPlayerPreThink;
        if (strName == "pfnPM_FindTextureType") return (void*)gpGamedllFuncs->dllapi_table->pfnPM_FindTextureType;
        if (strName == "pfnPM_Init") return (void*)gpGamedllFuncs->dllapi_table->pfnPM_Init;
        if (strName == "pfnPM_Move") return (void*)gpGamedllFuncs->dllapi_table->pfnPM_Move;
        if (strName == "pfnRegisterEncoders") return (void*)gpGamedllFuncs->dllapi_table->pfnRegisterEncoders;
        if (strName == "pfnResetGlobalState") return (void*)gpGamedllFuncs->dllapi_table->pfnResetGlobalState;
        if (strName == "pfnRestore") return (void*)gpGamedllFuncs->dllapi_table->pfnRestore;
        if (strName == "pfnRestoreGlobalState") return (void*)gpGamedllFuncs->dllapi_table->pfnRestoreGlobalState;
        if (strName == "pfnSave") return (void*)gpGamedllFuncs->dllapi_table->pfnSave;
        if (strName == "pfnSaveGlobalState") return (void*)gpGamedllFuncs->dllapi_table->pfnSaveGlobalState;
        if (strName == "pfnSaveReadFields") return (void*)gpGamedllFuncs->dllapi_table->pfnSaveReadFields;
        if (strName == "pfnSaveWriteFields") return (void*)gpGamedllFuncs->dllapi_table->pfnSaveWriteFields;
        if (strName == "pfnServerActivate") return (void*)gpGamedllFuncs->dllapi_table->pfnServerActivate;
        if (strName == "pfnServerDeactivate") return (void*)gpGamedllFuncs->dllapi_table->pfnServerDeactivate;
        if (strName == "pfnSetAbsBox") return (void*)gpGamedllFuncs->dllapi_table->pfnSetAbsBox;
        if (strName == "pfnSetupVisibility") return (void*)gpGamedllFuncs->dllapi_table->pfnSetupVisibility;
        if (strName == "pfnSpawn") return (void*)gpGamedllFuncs->dllapi_table->pfnSpawn;
        if (strName == "pfnSpectatorConnect") return (void*)gpGamedllFuncs->dllapi_table->pfnSpectatorConnect;
        if (strName == "pfnSpectatorDisconnect") return (void*)gpGamedllFuncs->dllapi_table->pfnSpectatorDisconnect;
        if (strName == "pfnSpectatorThink") return (void*)gpGamedllFuncs->dllapi_table->pfnSpectatorThink;
        if (strName == "pfnStartFrame") return (void*)gpGamedllFuncs->dllapi_table->pfnStartFrame;
        if (strName == "pfnSys_Error") return (void*)gpGamedllFuncs->dllapi_table->pfnSys_Error;
        if (strName == "pfnThink") return (void*)gpGamedllFuncs->dllapi_table->pfnThink;
        if (strName == "pfnTouch") return (void*)gpGamedllFuncs->dllapi_table->pfnTouch;
        if (strName == "pfnUpdateClientData") return (void*)gpGamedllFuncs->dllapi_table->pfnUpdateClientData;
        if (strName == "pfnUse") return (void*)gpGamedllFuncs->dllapi_table->pfnUse;
        
        if (gpGamedllFuncs != nullptr && gpGamedllFuncs->newapi_table != nullptr)
        {
            if (strName == "pfnCvarValue") return (void*)gpGamedllFuncs->newapi_table->pfnCvarValue;
            if (strName == "pfnCvarValue2") return (void*)gpGamedllFuncs->newapi_table->pfnCvarValue2;
            if (strName == "pfnGameShutdown") return (void*)gpGamedllFuncs->newapi_table->pfnGameShutdown;
            if (strName == "pfnOnFreeEntPrivateData") return (void*)gpGamedllFuncs->newapi_table->pfnOnFreeEntPrivateData;
            if (strName == "pfnShouldCollide") return (void*)gpGamedllFuncs->newapi_table->pfnShouldCollide;
        }
    }

    return nullptr;
}

cell ZeusFunctionManager::PostProcessResult(cell iRaw, const std::string& strType)
{
    ZeusTypeConfig* pCfg = this->m_pTypeParser->GetType(strType);

    if (pCfg && pCfg->bIsBoolean)
    {
        return (iRaw != 0) ? TRUE : FALSE;
    }

    // --- NEW: Handle the string_t engine index ---
    if (pCfg && pCfg->szHandler == "StringTHandler")
    {
        if (iRaw == 0 || gpGlobals == nullptr)
        {
            return 0;
        }

        // iRaw is the string_t integer index. 
        // We resolve it against the engine's master string pool.
        const char* szResolvedString = reinterpret_cast<const char*>(gpGlobals->pStringBase + iRaw);

        // Store the resolved C-string so Zeus_GetReturnString can pass it to Pawn
        this->m_strLastResult = szResolvedString;

        return iRaw;
    }

    if (ZeusFunctionManager::IsCStringType(pCfg))
    {
        if (iRaw == 0)
        {
            return 0;
        }

        this->m_strLastResult = reinterpret_cast<const char*>(iRaw);
        return iRaw;
    }

    // --- Handling GoldSrc Entity Handles (8-byte structs) ---
    if (pCfg && pCfg->szHandler == "EhandleHandler")
    {
        if (iRaw == 0)
        {
            return static_cast<cell>(ZeusInvalidEntity); // Null handle
        }

        // Because the edict_t* is the very first member of the EHANDLE class,
        // casting the base memory address directly yields the edict pointer!
        edict_t* pEdict = reinterpret_cast<edict_t*>(iRaw);

        // We completely ignore the serial number (the next 4 bytes)
        // and just pass the edict to the existing Pawn ID converter.
        return this->m_TypeConversion.EdictToId(pEdict);
    }

    if (pCfg && pCfg->szHandler == "VectorHandler")
    {
        float* pVec = reinterpret_cast<float*>(iRaw);
        if (pVec)
        {
            for (int i = 0; i < pCfg->iElementCount; i++)
            {
                this->m_vecLastResult[i] = pVec[i];
            }
        }
        return iRaw;
    }

    if (ZeusFunctionManager::IsScalarReferenceType(pCfg))
    {
        return this->ReadScalarReferenceToCell(reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(iRaw))), strType);
    }

    if (pCfg && (pCfg->szBaseType == "float" || pCfg->szBaseType == "integer"))
    {
        return iRaw;
    }

    if (this->IsEntityClass(strType))
    {
        return this->ConvertEntityPointerToId(
            reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(iRaw))),
            strType);
    }

    return iRaw;
}

int ZeusFunctionManager::GetInstructionLength(unsigned char* pCode)
{
    int iLen = 0;
    bool bOperand16 = false;
    bool bAddress16 = false;
    unsigned char uOp = pCode[iLen];

    while (iLen < 14 && (
        uOp == 0x66 || uOp == 0x67 || uOp == 0x2E || uOp == 0x3E ||
        uOp == 0x26 || uOp == 0x64 || uOp == 0x65 || uOp == 0x36 ||
        uOp == 0xF0 || uOp == 0xF2 || uOp == 0xF3))
    {
        if (uOp == 0x66)
        {
            bOperand16 = true;
        }
        else if (uOp == 0x67)
        {
            bAddress16 = true;
        }

        iLen++;
        uOp = pCode[iLen];
    }

    bool bTwoByte = false;
    unsigned char uThreeByte = 0;
    if (uOp == 0x0F)
    {
        bTwoByte = true;
        iLen++;
        uOp = pCode[iLen];

        if (uOp == 0x38 || uOp == 0x3A)
        {
            uThreeByte = uOp;
            iLen++;
            uOp = pCode[iLen];
        }
    }

    iLen++;

    bool bHasModRM = false;
    int iImmSize = 0;
    int iFullImmSize = bOperand16 ? 2 : 4;

    if (!bTwoByte)
    {
        if ((uOp >= 0x88 && uOp <= 0x8F) || (uOp >= 0xC0 && uOp <= 0xC1) ||
            (uOp >= 0xD0 && uOp <= 0xD3) || (uOp >= 0xD8 && uOp <= 0xDF) ||
            (uOp >= 0xF6 && uOp <= 0xF7) || uOp == 0xFE || uOp == 0xFF ||
            uOp == 0x80 || uOp == 0x81 || uOp == 0x82 || uOp == 0x83 ||
            uOp == 0x84 || uOp == 0x85 || uOp == 0x8A || uOp == 0x8B ||
            uOp == 0x38 || uOp == 0x39 || uOp == 0x3A || uOp == 0x3B ||
            uOp == 0x00 || uOp == 0x01 || uOp == 0x02 || uOp == 0x03 ||
            uOp == 0x08 || uOp == 0x09 || uOp == 0x0A || uOp == 0x0B ||
            uOp == 0x10 || uOp == 0x11 || uOp == 0x12 || uOp == 0x13 ||
            uOp == 0x18 || uOp == 0x19 || uOp == 0x1A || uOp == 0x1B ||
            uOp == 0x20 || uOp == 0x21 || uOp == 0x22 || uOp == 0x23 ||
            uOp == 0x28 || uOp == 0x29 || uOp == 0x2A || uOp == 0x2B ||
            uOp == 0x30 || uOp == 0x31 || uOp == 0x32 || uOp == 0x33 ||
            uOp == 0x8D || uOp == 0x8E || uOp == 0x8C || uOp == 0x8F ||
            uOp == 0x62 || uOp == 0x63 || uOp == 0x69 || uOp == 0x6B ||
            uOp == 0xC4 || uOp == 0xC5 || uOp == 0xC6 || uOp == 0xC7)
        {
            bHasModRM = true;
        }

        if (uOp == 0x68 || uOp == 0x69 || uOp == 0x81 || uOp == 0xC7 ||
            uOp == 0xA9 || uOp == 0x05 || uOp == 0x0D || uOp == 0x15 ||
            uOp == 0x1D || uOp == 0x25 || uOp == 0x2D || uOp == 0x35 ||
            uOp == 0x3D || uOp == 0xE8 || uOp == 0xE9 ||
            (uOp >= 0xB8 && uOp <= 0xBF))
        {
            iImmSize = iFullImmSize;
        }
        else if (uOp == 0x6A || uOp == 0x6B || uOp == 0x80 || uOp == 0x82 ||
            uOp == 0x83 || uOp == 0xC0 || uOp == 0xC1 || uOp == 0xC6 ||
            uOp == 0xCD || uOp == 0xEB || (uOp >= 0x70 && uOp <= 0x7F) ||
            (uOp >= 0xB0 && uOp <= 0xB7) || (uOp >= 0xE0 && uOp <= 0xE7) ||
            uOp == 0xA8 || uOp == 0x04 || uOp == 0x0C || uOp == 0x14 ||
            uOp == 0x1C || uOp == 0x24 || uOp == 0x2C || uOp == 0x34 || uOp == 0x3C)
        {
            iImmSize = 1;
        }
        else if (uOp == 0xC2 || uOp == 0xCA)
        {
            iImmSize = 2;
        }
        else if (uOp == 0xC8)
        {
            iImmSize = 3;
        }
        else if (uOp >= 0xA0 && uOp <= 0xA3)
        {
            iImmSize = bAddress16 ? 2 : 4;
        }
    }
    else if (uThreeByte != 0)
    {
        bHasModRM = true;
        iImmSize = (uThreeByte == 0x3A) ? 1 : 0;
    }
    else
    {
        if ((uOp >= 0x10 && uOp <= 0x18) || uOp == 0x1F ||
            (uOp >= 0x20 && uOp <= 0x23) || (uOp >= 0x28 && uOp <= 0x2F) ||
            (uOp >= 0x40 && uOp <= 0x4F) || (uOp >= 0x51 && uOp <= 0x76) ||
            uOp == 0x7E || uOp == 0x7F || (uOp >= 0x90 && uOp <= 0x9F) ||
            (uOp >= 0xA3 && uOp <= 0xBF) || (uOp >= 0xC0 && uOp <= 0xC7) ||
            (uOp >= 0xD0 && uOp <= 0xFF) || (uOp >= 0x00 && uOp <= 0x03))
        {
            bHasModRM = true;
        }

        if (uOp >= 0x80 && uOp <= 0x8F)
        {
            iImmSize = iFullImmSize;
        }
        else if ((uOp >= 0x70 && uOp <= 0x73) || uOp == 0xA4 || uOp == 0xAC ||
            uOp == 0xBA || uOp == 0xC2 || uOp == 0xC4 || uOp == 0xC5 || uOp == 0xC6)
        {
            iImmSize = 1;
        }
    }

    unsigned char uModRM = 0;

    if (bHasModRM)
    {
        uModRM = pCode[iLen];
        iLen++;
        int iMod = uModRM >> 6;
        int iRM = uModRM & 7;

        if (bAddress16)
        {
            if (iMod == 1)
            {
                iLen += 1;
            }
            else if (iMod == 2 || (iMod == 0 && iRM == 6))
            {
                iLen += 2;
            }
        }
        else
        {
            if (iMod != 3 && iRM == 4)
            {
                unsigned char uSib = pCode[iLen];
                iLen++;
                if (iMod == 0 && (uSib & 7) == 5)
                {
                    iLen += 4;
                }
            }

            if (iMod == 1)
            {
                iLen += 1;
            }
            else if (iMod == 2)
            {
                iLen += 4;
            }
            else if (iMod == 0 && iRM == 5)
            {
                iLen += 4;
            }
        }
    }

    if (!bTwoByte && (uOp == 0xF6 || uOp == 0xF7))
    {
        int iReg = (uModRM >> 3) & 7;
        if (iReg == 0 || iReg == 1)
        {
            iImmSize = (uOp == 0xF6) ? 1 : iFullImmSize;
        }
    }

    iLen += iImmSize;
    return (iLen <= 0 || iLen > 15) ? 1 : iLen;
}

static uint8_t ComputeCalleeFingerprint(
    ZeusFunctionManager* pMgr,
    const ZeusMirror& stMirror,
    size_t uCalleeOff,
    int iDepth)
{
    if (pMgr == nullptr || stMirror.vecMemory.empty() || iDepth <= 0)
    {
        return 0;
    }

    size_t uCacheKey = (uCalleeOff << 2) | static_cast<size_t>(iDepth & 3);
    auto itCached = stMirror.mapCalleeFpCache.find(uCacheKey);
    if (itCached != stMirror.mapCalleeFpCache.end())
    {
        return itCached->second;
    }

    const uint8_t* pMem = stMirror.vecMemory.data();
    size_t uLibSize = stMirror.vecMemory.size();
    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(stMirror.pBaseAddress);
    uintptr_t uEngBase = stMirror.uEngfuncsBase;

    size_t uCur = uCalleeOff;
    for (int iHop = 0; iHop < 3; iHop++)
    {
        if (uCur + 5 <= uLibSize && pMem[uCur] == 0xE9)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pMem[uCur + 1]);
            int64_t iNext = static_cast<int64_t>(uCur) + 5 + static_cast<int64_t>(iRel);
            if (iNext >= 0 && static_cast<size_t>(iNext) + 6 < uLibSize && static_cast<size_t>(iNext) != uCur)
            {
                uCur = static_cast<size_t>(iNext);
                continue;
            }
        }
        break;
    }

    if (uCur + 4 <= uLibSize &&
        pMem[uCur] == 0xF3 && pMem[uCur + 1] == 0x0F && pMem[uCur + 2] == 0x1E && pMem[uCur + 3] == 0xFB)
    {
        uCur += 4;
    }

    if (uCur + 6 >= uLibSize || IsElfPltStub(pMem, uCur, uLibSize))
    {
        stMirror.mapCalleeFpCache[uCacheKey] = 0;
        return 0;
    }

    // Cycle guard before recursive callee inspection
    stMirror.mapCalleeFpCache[uCacheKey] = 1;

    uint32_t uHash = 2166136261u;
    uint32_t uFeatures = 0;
    auto MixFp = [&](uint32_t uVal)
        {
            uHash = (uHash ^ uVal) * 16777619u;
            uFeatures++;
        };

    auto ClassifyFpAddr = [&](uint32_t uAddr, uint32_t& uOutCode) -> bool
        {
            if (uEngBase != 0 && uAddr >= uEngBase && uAddr < (uEngBase + sizeof(enginefuncs_t)))
            {
                uOutCode = 0x200u | static_cast<uint32_t>((uAddr - uEngBase) / sizeof(void*));
                return true;
            }
            if (uAddr >= uLiveBase && uAddr < (uLiveBase + uLibSize))
            {
                size_t uStrOff = static_cast<size_t>(uAddr - uLiveBase);
                size_t uSLen = 0;
                uint32_t uSH = 2166136261u;
                while (uStrOff + uSLen < uLibSize && uSLen < 64)
                {
                    uint8_t ch = pMem[uStrOff + uSLen];
                    if (ch == 0)
                    {
                        break;
                    }
                    if (ch < 0x20 || ch > 0x7E)
                    {
                        uSLen = 0;
                        break;
                    }
                    uSH = (uSH ^ ch) * 16777619u;
                    uSLen++;
                }
                if (uSLen >= 3)
                {
                    uOutCode = 0x700u | ((uSH ^ (uSH >> 8) ^ (uSH >> 16)) & 0xFFu);
                    return true;
                }
                return true; // Intra-module non-string address: omit relocated VA
            }
            return false;
        };

    uintptr_t rgSubPic[8] = { 0 };
    size_t uSkipAdd = static_cast<size_t>(-1);
    size_t uWalk = uCur;
    size_t uMaxBr = uCur;

    for (int iStep = 0; iStep < 36 && (uWalk + 16) < uLibSize; iStep++)
    {
        if (pMem[uWalk] == 0xCC)
        {
            break;
        }
        int iILen = pMgr->GetInstructionLength(const_cast<uint8_t*>(&pMem[uWalk]));
        if (iILen <= 0 || uWalk + static_cast<size_t>(iILen) > uLibSize)
        {
            break;
        }
        if (uWalk == uSkipAdd)
        {
            uSkipAdd = static_cast<size_t>(-1);
            uWalk += static_cast<size_t>(iILen);
            continue;
        }

        int iP = 0;
        bool bOp16 = false;
        bool bSegFs = false;
        while (iP < iILen && (
            pMem[uWalk + iP] == 0x66 || pMem[uWalk + iP] == 0x67 || pMem[uWalk + iP] == 0x2E ||
            pMem[uWalk + iP] == 0x3E || pMem[uWalk + iP] == 0x26 || pMem[uWalk + iP] == 0x64 ||
            pMem[uWalk + iP] == 0x65 || pMem[uWalk + iP] == 0x36 || pMem[uWalk + iP] == 0xF0 ||
            pMem[uWalk + iP] == 0xF2 || pMem[uWalk + iP] == 0xF3))
        {
            if (pMem[uWalk + iP] == 0x66)
            {
                bOp16 = true;
            }
            else if (pMem[uWalk + iP] == 0x64 || pMem[uWalk + iP] == 0x65)
            {
                bSegFs = true;
            }
            iP++;
        }

        if (bSegFs)
        {
            uWalk += static_cast<size_t>(iILen);
            continue;
        }

        bool bTwo = false;
        uint8_t uOp = pMem[uWalk + iP++];
        if (uOp == 0x0F && iP < iILen)
        {
            bTwo = true;
            uOp = pMem[uWalk + iP++];
        }

        // Skip Linux -fPIC PC-thunk inside callee while recording PIC base register
        if (!bTwo && uOp == 0xE8 && iILen == 5)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP]);
            int64_t iThk = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel);
            int iThkReg = -1;
            size_t uLook = uWalk + 5;
            if (iRel == 0 && uWalk + 6 <= uLibSize && pMem[uWalk + 5] >= 0x58 && pMem[uWalk + 5] <= 0x5F && pMem[uWalk + 5] != 0x5C)
            {
                iThkReg = pMem[uWalk + 5] - 0x58;
                uLook = uWalk + 6;
            }
            else if (iRel != 0 && iThk >= 0 && static_cast<size_t>(iThk) + 4 <= uLibSize &&
                pMem[iThk] == 0x8B && (pMem[iThk + 1] & 0xC7) == 0x04 && pMem[iThk + 2] == 0x24 && pMem[iThk + 3] == 0xC3)
            {
                iThkReg = (pMem[iThk + 1] >> 3) & 7;
            }

            if (iThkReg >= 0 && uLook + 6 <= uLibSize &&
                pMem[uLook] == 0x81 && pMem[uLook + 1] == static_cast<uint8_t>(0xC0 + iThkReg))
            {
                uint32_t uAdd = *reinterpret_cast<const uint32_t*>(&pMem[uLook + 2]);
                rgSubPic[iThkReg] = uLiveBase + uWalk + 5 + uAdd;
                uSkipAdd = uLook;
                uWalk += 5;
                continue;
            }
        }

        if (!bTwo && uOp >= 0x70 && uOp <= 0x7F && iILen == 2)
        {
            int8_t iR8 = static_cast<int8_t>(pMem[uWalk + 1]);
            if (iR8 > 0)
            {
                uMaxBr = std::max(uMaxBr, uWalk + 2 + static_cast<size_t>(iR8));
            }
            MixFp(0x400u | (uOp & 0x0Fu));
        }
        else if (bTwo && uOp >= 0x80 && uOp <= 0x8F && iILen == 6)
        {
            int32_t iR32 = *reinterpret_cast<const int32_t*>(&pMem[uWalk + 2]);
            if (iR32 > 0 && iR32 <= 8192)
            {
                uMaxBr = std::max(uMaxBr, uWalk + 6 + static_cast<size_t>(iR32));
            }
            MixFp(0x400u | (uOp & 0x0Fu));
        }
        else if (!bTwo && uOp == 0xE8 && iILen == 5)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP]);
            if (iRel != 0)
            {
                int64_t iSub = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel);
                if (iSub >= 0 && static_cast<size_t>(iSub) + 6 <= uLibSize &&
                    pMem[iSub] == 0xFF && pMem[iSub + 1] == 0xA3 && rgSubPic[3] != 0)
                {
                    int32_t iPltDisp = *reinterpret_cast<const int32_t*>(&pMem[iSub + 2]);
                    uintptr_t uGotSlot = static_cast<uintptr_t>(static_cast<intptr_t>(rgSubPic[3]) + iPltDisp);
                    if (uGotSlot >= uLiveBase && (uGotSlot - uLiveBase) + 4 <= uLibSize)
                    {
                        uintptr_t uPltTarget = *reinterpret_cast<const uint32_t*>(&pMem[uGotSlot - uLiveBase]);
                        if (uPltTarget >= uLiveBase && (uPltTarget - uLiveBase) + 16 < uLibSize)
                        {
                            iSub = static_cast<int64_t>(uPltTarget - uLiveBase);
                        }
                    }
                }
                uint8_t uSubFp = (iDepth > 1 && iSub >= 0 && static_cast<size_t>(iSub) < uLibSize)
                    ? ComputeCalleeFingerprint(pMgr, stMirror, static_cast<size_t>(iSub), iDepth - 1)
                    : 0;
                MixFp(0x1000u | uSubFp);
            }
        }
        else if (!bTwo && uOp == 0xE9 && iILen == 5)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP]);
            if (iRel < -512 || iRel > 1024)
            {
                int64_t iSub = static_cast<int64_t>(uWalk) + 5 + static_cast<int64_t>(iRel);
                uint8_t uSubFp = (iDepth > 1 && iSub >= 0 && static_cast<size_t>(iSub) < uLibSize)
                    ? ComputeCalleeFingerprint(pMgr, stMirror, static_cast<size_t>(iSub), iDepth - 1)
                    : 0;
                MixFp(0x1100u | uSubFp);
                if (uWalk >= uMaxBr)
                {
                    break;
                }
            }
            else if (iRel > 0)
            {
                uMaxBr = std::max(uMaxBr, uWalk + 5 + static_cast<size_t>(iRel));
            }
        }
        else if (!bTwo && uOp == 0xEB && iILen == 2)
        {
            int8_t iR8 = static_cast<int8_t>(pMem[uWalk + 1]);
            if (iR8 > 0)
            {
                uMaxBr = std::max(uMaxBr, uWalk + 2 + static_cast<size_t>(iR8));
            }
        }
        else if (!bTwo && uOp >= 0xD8 && uOp <= 0xDF && iP < iILen)
        {
            MixFp(0x600u | static_cast<uint32_t>((uOp - 0xD8) << 3) | static_cast<uint32_t>((pMem[uWalk + iP] >> 3) & 7));
        }
        else if (!bTwo && uOp == 0x6A && iILen == 2)
        {
            MixFp(0x800u | pMem[uWalk + 1]);
        }
        else if (!bTwo && !bOp16 && (uOp == 0x68 || (uOp >= 0xB8 && uOp <= 0xBF) || uOp == 0x3D || uOp == 0xA9) && iILen >= 5)
        {
            uint32_t uImm = *reinterpret_cast<const uint32_t*>(&pMem[uWalk + iILen - 4]);
            uint32_t uAddrCode = 0;
            if (stMirror.ImmIsAddress(uImm, uWalk + static_cast<size_t>(iILen) - 4) && ClassifyFpAddr(uImm, uAddrCode))
            {
                if (uAddrCode != 0)
                {
                    MixFp(uAddrCode);
                }
            }
            else if (!stMirror.ImmIsAddress(uImm, uWalk + static_cast<size_t>(iILen) - 4))
            {
                MixFp(0x800u | ((uImm ^ (uImm >> 8) ^ (uImm >> 16) ^ (uImm >> 24)) & 0xFFu));
            }
        }
        else if (!bTwo && (uOp == 0xC2 || uOp == 0xC3 || uOp == 0xCB))
        {
            uint32_t uRetS = (uOp == 0xC2 && iILen == 3)
                ? (*reinterpret_cast<const uint16_t*>(&pMem[uWalk + iP]) / 4u)
                : 0u;
            MixFp(0x900u | (uRetS & 0x0Fu));
            if (uWalk >= uMaxBr)
            {
                break;
            }
        }
        else if (iP < iILen)
        {
            bool bMod = (!bTwo)
                ? ((uOp >= 0x88 && uOp <= 0x8F) || (uOp >= 0xC0 && uOp <= 0xC1) ||
                    (uOp >= 0xD0 && uOp <= 0xD3) || (uOp >= 0xF6 && uOp <= 0xF7) ||
                    uOp == 0xFE || uOp == 0xFF || (uOp >= 0x80 && uOp <= 0x85) ||
                    uOp == 0x8A || uOp == 0x8B || (uOp >= 0x38 && uOp <= 0x3B) ||
                    (uOp <= 0x03) || (uOp >= 0x08 && uOp <= 0x0B) ||
                    (uOp >= 0x20 && uOp <= 0x23) || (uOp >= 0x28 && uOp <= 0x2B) ||
                    uOp == 0x69 || uOp == 0x6B || uOp == 0xC6 || uOp == 0xC7)
                : ((uOp >= 0x40 && uOp <= 0x4F) || (uOp >= 0x90 && uOp <= 0x9F) || (uOp >= 0xAF && uOp <= 0xBF));

            if (bMod)
            {
                uint8_t uModRM = pMem[uWalk + iP];
                int iM = (uModRM >> 6) & 3;
                int iR = (uModRM >> 3) & 7;
                int iB = uModRM & 7;

                if (iM == 0 && iB == 5 && (iP + 5) <= iILen)
                {
                    uint32_t uMAddr = *reinterpret_cast<const uint32_t*>(&pMem[uWalk + iP + 1]);
                    uint32_t uAddrCode = 0;
                    if (ClassifyFpAddr(uMAddr, uAddrCode) && uAddrCode != 0)
                    {
                        MixFp(uAddrCode);
                    }
                }
                else if ((iM == 1 || iM == 2) && iB != 4 && rgSubPic[iB] != 0)
                {
                    int32_t iPDisp = (iM == 1)
                        ? static_cast<int8_t>(pMem[uWalk + iP + 1])
                        : *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP + 1]);
                    uint32_t uEff = static_cast<uint32_t>(static_cast<intptr_t>(rgSubPic[iB]) + iPDisp);
                    uint32_t uAddrCode = 0;
                    if (ClassifyFpAddr(uEff, uAddrCode) && uAddrCode != 0)
                    {
                        MixFp(uAddrCode);
                    }
                }
                else if ((iM == 1 || iM == 2) && iB != 4 && iB != 5 && !(!bTwo && uOp == 0xFF && (iR == 2 || iR == 4)))
                {
                    int32_t iDisp = (iM == 1)
                        ? static_cast<int8_t>(pMem[uWalk + iP + 1])
                        : *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP + 1]);
                    if (iDisp != 0 && iDisp >= -4096 && iDisp <= 4096)
                    {
                        MixFp(0x3000u | (static_cast<uint32_t>(iDisp) & 0xFFFu));
                    }
                }

                if (!bTwo && uOp == 0xFF && (iR == 2 || iR == 4) &&
                    (iM == 0 || iM == 1 || iM == 2) && iB != 4 && !(iM == 0 && iB == 5) && rgSubPic[iB] == 0)
                {
                    int32_t iDisp = (iM == 0) ? 0 : ((iM == 1)
                        ? static_cast<int8_t>(pMem[uWalk + iP + 1])
                        : *reinterpret_cast<const int32_t*>(&pMem[uWalk + iP + 1]));
                    if (iDisp >= 0 && iDisp < 1024 && (iDisp % 4) == 0)
                    {
                        MixFp(0x380u | static_cast<uint32_t>(iDisp / 4));
                    }
                }
                else if (!bTwo && (uOp == 0x80 || uOp == 0x82 || uOp == 0x83 || uOp == 0xC6) && !(iM == 3 && iB == 4) && iILen >= 3)
                {
                    MixFp(0x880u | (static_cast<uint32_t>(iR) << 8) | pMem[uWalk + iILen - 1]);
                }
                else if (!bTwo && (uOp == 0x81 || uOp == 0xC7) && !(iM == 3 && iB == 4) && !bOp16 && iILen >= 6)
                {
                    uint32_t uImm = *reinterpret_cast<const uint32_t*>(&pMem[uWalk + iILen - 4]);
                    if (!stMirror.ImmIsAddress(uImm, uWalk + static_cast<size_t>(iILen) - 4))
                    {
                        MixFp(0x890u | ((uImm ^ (uImm >> 8) ^ (uImm >> 16) ^ (uImm >> 24)) & 0xFFu));
                    }
                }
            }
        }

        uWalk += static_cast<size_t>(iILen);
    }

    uint8_t uFolded = 0;
    if (uFeatures > 0)
    {
        uFolded = static_cast<uint8_t>((uHash ^ (uHash >> 8) ^ (uHash >> 16) ^ (uHash >> 24)) & 0xFFu);
        if (uFolded == 0)
        {
            uFolded = 1;
        }
    }

    stMirror.mapCalleeFpCache[uCacheKey] = uFolded;
    return uFolded;
}

static void AnalyzeMirrorFunction(
    ZeusFunctionManager* pMgr,
    const ZeusMirror& stMirror,
    size_t uFuncStartOff,
    size_t uEmitStartOff,
    bool bCollectGlobals,
    std::vector<int>& vecOutNibbles,
    std::vector<int>* pvecOutFullTokens,
    size_t* puOutCappedTokenCount,
    std::vector<ZeusRawGlobalHit>* pvecOutGlobals,
    std::vector<uint16_t>* pvecOutTokenInstOffsets)
{
    vecOutNibbles.clear();
    if (pvecOutFullTokens != nullptr)
    {
        pvecOutFullTokens->clear();
    }
    if (puOutCappedTokenCount != nullptr)
    {
        *puOutCappedTokenCount = 0;
    }
    if (pvecOutGlobals != nullptr)
    {
        pvecOutGlobals->clear();
    }
    if (pvecOutTokenInstOffsets != nullptr)
    {
        pvecOutTokenInstOffsets->clear();
    }

    if (pMgr == nullptr || stMirror.vecMemory.empty())
    {
        return;
    }

    const unsigned char* pMirrorBase = stMirror.vecMemory.data();
    size_t uLibSize = stMirror.vecMemory.size();
    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(stMirror.pBaseAddress);
    uintptr_t uEngfuncsBase = stMirror.uEngfuncsBase;

    if (uFuncStartOff + 6 >= uLibSize || uEmitStartOff + 6 >= uLibSize)
    {
        return;
    }

    // Follow compiler E9 thunk at function entry so thunk and body produce identical Sigils
    if (uEmitStartOff == uFuncStartOff && uFuncStartOff + 5 <= uLibSize && pMirrorBase[uFuncStartOff] == 0xE9)
    {
        int32_t iThunkRel = *reinterpret_cast<const int32_t*>(&pMirrorBase[uFuncStartOff + 1]);
        intptr_t iThunkDest = static_cast<intptr_t>(uFuncStartOff + 5) + iThunkRel;
        if (iThunkDest >= 0 && static_cast<size_t>(iThunkDest) + 16 < uLibSize)
        {
            uFuncStartOff = static_cast<size_t>(iThunkDest);
            uEmitStartOff = uFuncStartOff;
        }
    }

    if (uEmitStartOff < uFuncStartOff)
    {
        uFuncStartOff = uEmitStartOff;
    }

    if (pMirrorBase[uEmitStartOff] == 0x90 || pMirrorBase[uEmitStartOff] == 0xCC)
    {
        return;
    }

    auto IsExecOffset = [&](size_t uOff) -> bool
        {
            for (const ZeusExecRange& stR : stMirror.vecExecRanges)
            {
                if (uOff >= stR.uStart && uOff < stR.uEnd)
                {
                    return true;
                }
            }
            return false;
        };

    auto IsAsciiStringAt = [&](size_t uOff) -> bool
        {
            size_t uLen = 0;
            while (uOff + uLen < uLibSize && uLen < 96)
            {
                unsigned char c = pMirrorBase[uOff + uLen];
                if (c == 0)
                {
                    return (uLen >= 3);
                }
                if (c < 0x20 || c > 0x7E)
                {
                    return false;
                }
                uLen++;
            }
            return false;
        };

    auto IsGlobalDataAddress = [&](uintptr_t uAddr) -> bool
        {
            if (uAddr < uLiveBase || (uAddr - uLiveBase) + 4 > uLibSize)
            {
                return false;
            }

            size_t uOff = static_cast<size_t>(uAddr - uLiveBase);
            if (IsExecOffset(uOff))
            {
                return false;
            }

            if (uEngfuncsBase != 0 &&
                uAddr >= uEngfuncsBase && uAddr < (uEngfuncsBase + sizeof(enginefuncs_t)))
            {
                return false;
            }

            if (!stMirror.vecDataRanges.empty())
            {
                bool bInData = false;
                for (const ZeusExecRange& stR : stMirror.vecDataRanges)
                {
                    if (uOff >= stR.uStart && uOff < stR.uEnd)
                    {
                        bInData = true;
                        break;
                    }
                }
                if (!bInData)
                {
                    return false;
                }
            }
            else if (uOff < 0x400)
            {
                return false;
            }

            if (IsAsciiStringAt(uOff))
            {
                return false;
            }

            // Exclude C++ vtables in .data.rel.ro (3+ consecutive pointers into executable sections)
            if (uOff + 12 <= uLibSize)
            {
                uintptr_t uP0 = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uOff]);
                uintptr_t uP1 = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uOff + 4]);
                uintptr_t uP2 = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uOff + 8]);
                if (uP0 >= uLiveBase && (uP0 - uLiveBase) < uLibSize && IsExecOffset(static_cast<size_t>(uP0 - uLiveBase)) &&
                    uP1 >= uLiveBase && (uP1 - uLiveBase) < uLibSize && IsExecOffset(static_cast<size_t>(uP1 - uLiveBase)) &&
                    uP2 >= uLiveBase && (uP2 - uLiveBase) < uLibSize && IsExecOffset(static_cast<size_t>(uP2 - uLiveBase)))
                {
                    return false;
                }
            }

            return true;
        };

    auto DetectPicThunkCall = [&](size_t uCallAbsOff, uintptr_t rgPicRegs[8], size_t& uOutSkipAddOff) -> bool
        {
            if (uCallAbsOff + 5 > uLibSize || pMirrorBase[uCallAbsOff] != 0xE8)
            {
                return false;
            }

            int32_t iRel = *reinterpret_cast<const int32_t*>(&pMirrorBase[uCallAbsOff + 1]);
            int iThunkReg = -1;
            size_t uSearchStart = uCallAbsOff + 5;
            uintptr_t uRetIp = uLiveBase + uCallAbsOff + 5;

            if (iRel == 0)
            {
                if (uCallAbsOff + 6 <= uLibSize &&
                    pMirrorBase[uCallAbsOff + 5] >= 0x58 && pMirrorBase[uCallAbsOff + 5] <= 0x5F)
                {
                    int iPopReg = pMirrorBase[uCallAbsOff + 5] - 0x58;
                    if (iPopReg != 4)
                    {
                        iThunkReg = iPopReg;
                        uSearchStart = uCallAbsOff + 6;
                    }
                }
            }
            else
            {
                intptr_t iCallee = static_cast<intptr_t>(uCallAbsOff + 5) + iRel;
                if (iCallee >= 0 && static_cast<size_t>(iCallee) + 4 <= uLibSize)
                {
                    const unsigned char* pThk = &pMirrorBase[iCallee];
                    if (pThk[0] == 0x8B && (pThk[1] & 0xC7) == 0x04 && pThk[2] == 0x24 && pThk[3] == 0xC3)
                    {
                        iThunkReg = (pThk[1] >> 3) & 7;
                    }
                }
            }

            if (iThunkReg < 0)
            {
                return false;
            }

            size_t uLook = uSearchStart;
            for (int iStep = 0; iStep < 4 && (uLook + 6) <= uLibSize; iStep++)
            {
                if (pMirrorBase[uLook] == 0xCC || pMirrorBase[uLook] == 0xC3 || pMirrorBase[uLook] == 0xC2)
                {
                    break;
                }

                int iLookLen = pMgr->GetInstructionLength(const_cast<unsigned char*>(&pMirrorBase[uLook]));
                if (iLookLen <= 0)
                {
                    break;
                }

                if (iLookLen == 6 && pMirrorBase[uLook] == 0x81 &&
                    pMirrorBase[uLook + 1] == static_cast<unsigned char>(0xC0 + iThunkReg))
                {
                    uint32_t uGotAdd = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uLook + 2]);
                    rgPicRegs[iThunkReg] = uRetIp + uGotAdd;
                    uOutSkipAddOff = uLook;
                    return true;
                }
                if (iThunkReg == 0 && iLookLen == 5 && pMirrorBase[uLook] == 0x05)
                {
                    uint32_t uGotAdd = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uLook + 1]);
                    rgPicRegs[0] = uRetIp + uGotAdd;
                    uOutSkipAddOff = uLook;
                    return true;
                }

                uLook += static_cast<size_t>(iLookLen);
            }

            return false;
        };

    auto IsRegDereferencedAhead = [&](size_t uStartLook, size_t uLimitLook, int iTargetReg) -> bool
        {
            size_t uLook = uStartLook;
            for (int iStep = 0; iStep < 32 && uLook < uLimitLook && (uLook + 2) <= uLibSize; iStep++)
            {
                unsigned char uFirst = pMirrorBase[uLook];
                if (uFirst == 0xCC || uFirst == 0xC3 || uFirst == 0xC2 || uFirst == 0xCB)
                {
                    break;
                }

                int iSubLen = pMgr->GetInstructionLength(const_cast<unsigned char*>(&pMirrorBase[uLook]));
                if (iSubLen <= 0)
                {
                    break;
                }

                if (uFirst == 0xE8 && iTargetReg < 3)
                {
                    return false;
                }

                int iPos = 0;
                while (iPos < iSubLen && (
                    pMirrorBase[uLook + iPos] == 0x66 || pMirrorBase[uLook + iPos] == 0x67 ||
                    pMirrorBase[uLook + iPos] == 0x2E || pMirrorBase[uLook + iPos] == 0x3E ||
                    pMirrorBase[uLook + iPos] == 0x26 || pMirrorBase[uLook + iPos] == 0x64 ||
                    pMirrorBase[uLook + iPos] == 0x65 || pMirrorBase[uLook + iPos] == 0x36 ||
                    pMirrorBase[uLook + iPos] == 0xF0 || pMirrorBase[uLook + iPos] == 0xF2 ||
                    pMirrorBase[uLook + iPos] == 0xF3))
                {
                    iPos++;
                }

                bool bTwo = false;
                unsigned char uLookOp = pMirrorBase[uLook + iPos++];
                if (uLookOp == 0x0F && iPos < iSubLen)
                {
                    bTwo = true;
                    uLookOp = pMirrorBase[uLook + iPos++];
                }

                if (!bTwo && (uLookOp == 0x88 || uLookOp == 0x89 || uLookOp == 0x8A || uLookOp == 0x8B ||
                    uLookOp == 0xC6 || uLookOp == 0xC7 || uLookOp == 0x80 || uLookOp == 0x81 ||
                    uLookOp == 0x83 || uLookOp == 0x38 || uLookOp == 0x39 || uLookOp == 0x3A ||
                    uLookOp == 0x3B || uLookOp == 0x84 || uLookOp == 0x85 || uLookOp == 0xF6 ||
                    uLookOp == 0xF7 || uLookOp == 0xFF) && iPos < iSubLen)
                {
                    unsigned char uModRM = pMirrorBase[uLook + iPos];
                    int iM = (uModRM >> 6) & 3;
                    int iR = (uModRM >> 3) & 7;
                    int iB = uModRM & 7;

                    if (iM == 0 && iB == iTargetReg)
                    {
                        return true;
                    }
                    if (iM == 0 && iB == 4 && (iPos + 1) < iSubLen && (pMirrorBase[uLook + iPos + 1] & 7) == iTargetReg)
                    {
                        return true;
                    }

                    if (uLookOp == 0xFF && iR == 2 && iTargetReg < 3)
                    {
                        return false;
                    }

                    if ((uLookOp == 0x8A || uLookOp == 0x8B) && iR == iTargetReg)
                    {
                        return false;
                    }
                }
                else if (!bTwo && ((uLookOp >= 0xB8 && uLookOp <= 0xBF && (uLookOp - 0xB8) == iTargetReg) ||
                    (uLookOp >= 0x58 && uLookOp <= 0x5F && (uLookOp - 0x58) == iTargetReg)))
                {
                    return false;
                }

                uLook += static_cast<size_t>(iSubLen);
            }
            return false;
        };

    static constexpr size_t MAX_SIGIL_TOKENS = 512;
    static constexpr size_t DEFAULT_CAP_NIBBLES = 42;

    std::vector<int> vecLocalFullTokens;
    std::vector<uint16_t> vecLocalInstOffsets;
    vecLocalFullTokens.reserve(64);
    if (pvecOutTokenInstOffsets != nullptr)
    {
        vecLocalInstOffsets.reserve(64);
    }

    size_t uCappedTokenCount = 0;
    bool bFrozenNibbles = false;

    auto EmitToken1 = [&](int iTag, bool bCanEmit, uint16_t uRelInstOff)
        {
            if (!bCanEmit || vecLocalFullTokens.size() >= MAX_SIGIL_TOKENS)
            {
                return;
            }
            vecLocalFullTokens.push_back(iTag << 8);
            if (pvecOutTokenInstOffsets != nullptr)
            {
                vecLocalInstOffsets.push_back(uRelInstOff);
            }
            if (!bFrozenNibbles)
            {
                vecOutNibbles.push_back(iTag);
                uCappedTokenCount++;
                if (vecOutNibbles.size() >= DEFAULT_CAP_NIBBLES)
                {
                    bFrozenNibbles = true;
                }
            }
        };

    auto EmitToken2 = [&](int iTag, int iNibVal, bool bCanEmit, uint16_t uRelInstOff)
        {
            if (!bCanEmit || vecLocalFullTokens.size() >= MAX_SIGIL_TOKENS)
            {
                return;
            }
            vecLocalFullTokens.push_back((iTag << 8) | (iNibVal & 0x0F));
            if (pvecOutTokenInstOffsets != nullptr)
            {
                vecLocalInstOffsets.push_back(uRelInstOff);
            }
            if (!bFrozenNibbles)
            {
                vecOutNibbles.push_back(iTag);
                vecOutNibbles.push_back(iNibVal & 0x0F);
                uCappedTokenCount++;
                if (vecOutNibbles.size() >= DEFAULT_CAP_NIBBLES)
                {
                    bFrozenNibbles = true;
                }
            }
        };

    auto EmitToken3 = [&](int iTag, int iByteVal, bool bCanEmit, uint16_t uRelInstOff)
        {
            if (!bCanEmit || vecLocalFullTokens.size() >= MAX_SIGIL_TOKENS)
            {
                return;
            }
            int iMasked = iByteVal & 0xFF;
            vecLocalFullTokens.push_back((iTag << 8) | iMasked);
            if (pvecOutTokenInstOffsets != nullptr)
            {
                vecLocalInstOffsets.push_back(uRelInstOff);
            }
            if (!bFrozenNibbles)
            {
                vecOutNibbles.push_back(iTag);
                vecOutNibbles.push_back(iMasked & 0x0F);
                vecOutNibbles.push_back((iMasked >> 4) & 0x0F);
                uCappedTokenCount++;
                if (vecOutNibbles.size() >= DEFAULT_CAP_NIBBLES)
                {
                    bFrozenNibbles = true;
                }
            }
        };

    auto EmitStructOffset = [&](int32_t iDisp, bool bIsWriteOrLea, bool bCanEmit, uint16_t uRelInstOff)
        {
            if (iDisp == 0 || iDisp < -4096 || iDisp > 4096)
            {
                return;
            }
            int iEnc7 = (iDisp > 0 && iDisp < 512 && (iDisp & 3) == 0)
                ? ((iDisp >> 2) & 0x7F)
                : ((iDisp ^ (iDisp >> 6)) & 0x7F);
            EmitToken3(13, iEnc7 | (bIsWriteOrLea ? 0x80 : 0), bCanEmit, uRelInstOff);
        };

    auto TryPushApiOrString = [&](uint32_t uAddr, bool bAllowFloatConst, bool bCanEmit, uint16_t uRelInstOff) -> bool
        {
            if (uAddr < uLiveBase || uAddr >= (uLiveBase + uLibSize))
            {
                return false;
            }

            if (uEngfuncsBase != 0 &&
                uAddr >= uEngfuncsBase && uAddr < (uEngfuncsBase + sizeof(enginefuncs_t)))
            {
                int iSlot = static_cast<int>((uAddr - uEngfuncsBase) / sizeof(void*));
                EmitToken3(2, iSlot, bCanEmit, uRelInstOff);
                return true;
            }

            size_t uOff = static_cast<size_t>(uAddr - uLiveBase);
            size_t uStrLen = 0;
            uint32_t uHash = 2166136261u;

            while (uOff + uStrLen < uLibSize && uStrLen < 96)
            {
                unsigned char c = pMirrorBase[uOff + uStrLen];
                if (c == 0)
                {
                    break;
                }
                if (c < 0x20 || c > 0x7E)
                {
                    uStrLen = 0;
                    break;
                }
                uHash = (uHash ^ c) * 16777619u;
                uStrLen++;
            }

            if (uStrLen >= 3)
            {
                int iFolded = static_cast<int>((uHash ^ (uHash >> 8) ^ (uHash >> 16)) & 0xFFu);
                EmitToken3(7, iFolded, bCanEmit, uRelInstOff);
                return true;
            }

            if (bAllowFloatConst && uOff + 4 <= uLibSize)
            {
                uint32_t uBits = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uOff]);
                uint32_t uExp = (uBits >> 23) & 0xFFu;
                if (uBits != 0x00000000u && uBits != 0x80000000u && uExp >= 107u && uExp <= 147u)
                {
                    int iConstHash = static_cast<int>(((uBits >> 16) ^ (uBits >> 24) ^ uBits) & 0xFFu);
                    EmitToken3(8, iConstHash, bCanEmit, uRelInstOff);
                    return true;
                }
            }

            return false;
        };

    auto PushConst32Hash = [&](uint32_t uConst, bool bCanEmit, uint16_t uRelInstOff)
        {
            int iConstHash = static_cast<int>((uConst ^ (uConst >> 8) ^ (uConst >> 16) ^ (uConst >> 24)) & 0xFFu);
            EmitToken3(8, iConstHash, bCanEmit, uRelInstOff);
        };

    size_t uMaxEndOff = uFuncStartOff + 16384u;
    if (uLibSize <= 16 || uMaxEndOff > (uLibSize - 15))
    {
        uMaxEndOff = (uLibSize > 15) ? (uLibSize - 15) : 0;
    }

    size_t uLastHitTokenIdx = static_cast<size_t>(-1);
    int iCurSlotOrdinal = 0;

    auto RecordGlobalAccess = [&](uintptr_t uAddr, size_t uAbsInstOff, size_t uAbsTriggerOff, int iKind, bool bCanEmit)
        {
            if (!bCollectGlobals || pvecOutGlobals == nullptr || !bCanEmit || !IsGlobalDataAddress(uAddr))
            {
                return;
            }

            size_t uTokIdx = vecLocalFullTokens.size();
            if (uTokIdx == uLastHitTokenIdx)
            {
                iCurSlotOrdinal++;
            }
            else
            {
                uLastHitTokenIdx = uTokIdx;
                iCurSlotOrdinal = 0;
            }

            ZeusRawGlobalHit stHit;
            stHit.uGlobalAddr = uAddr;
            stHit.uInstOffsetInFunc = uAbsInstOff - uFuncStartOff;
            stHit.uTriggerOffsetInFunc = uAbsTriggerOff - uFuncStartOff;
            stHit.uNibbleInsertPos = vecOutNibbles.size();
            stHit.uTokenIdx = uTokIdx;
            stHit.iAccessKind = iKind;
            stHit.iSlotOrdinal = std::min(iCurSlotOrdinal, 15);
            stHit.bWithinCap = !bFrozenNibbles;
            pvecOutGlobals->push_back(stHit);
        };

    bool bNeedFullStream = (pvecOutFullTokens != nullptr || bCollectGlobals);
    uintptr_t rgPicRegs[8] = { 0 };
    uintptr_t rgRegEngfuncs[8] = { 0 };
    uintptr_t rgRegGlobalPtr[8] = { 0 };
    size_t uSkipPicAddOff = static_cast<size_t>(-1);

    size_t uCurOff = uFuncStartOff;
    size_t uMaxBranchDest = uFuncStartOff;
    size_t uLastCallAbsOff = uFuncStartOff;
    bool bEaxHoldsCallRet = false;
    int iRegCopyOfRet = -1;
    bool bInFloatBlock = false;

    while (uCurOff < uMaxEndOff && (bNeedFullStream || !bFrozenNibbles) && vecLocalFullTokens.size() < MAX_SIGIL_TOKENS)
    {
        const unsigned char* pInst = &pMirrorBase[uCurOff];
        if (pInst[0] == 0xCC)
        {
            break;
        }

        int iLen = pMgr->GetInstructionLength(const_cast<unsigned char*>(pInst));
        if (iLen <= 0 || uCurOff + static_cast<size_t>(iLen) > uLibSize)
        {
            break;
        }

        if (uCurOff == uSkipPicAddOff)
        {
            uSkipPicAddOff = static_cast<size_t>(-1);
            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        bool bCanEmit = (uCurOff >= uEmitStartOff);
        uint16_t uRelInstOff = static_cast<uint16_t>(std::min<size_t>(uCurOff - uFuncStartOff, 0xFFFFu));
        int iOpPos = 0;
        bool bOp16 = false;
        bool bAddr16 = false;
        bool bSegFs = false;

        while (iOpPos < iLen && (
            pInst[iOpPos] == 0x66 || pInst[iOpPos] == 0x67 || pInst[iOpPos] == 0x2E ||
            pInst[iOpPos] == 0x3E || pInst[iOpPos] == 0x26 || pInst[iOpPos] == 0x64 ||
            pInst[iOpPos] == 0x65 || pInst[iOpPos] == 0x36 || pInst[iOpPos] == 0xF0 ||
            pInst[iOpPos] == 0xF2 || pInst[iOpPos] == 0xF3))
        {
            if (pInst[iOpPos] == 0x66)
            {
                bOp16 = true;
            }
            else if (pInst[iOpPos] == 0x67)
            {
                bAddr16 = true;
            }
            else if (pInst[iOpPos] == 0x64 || pInst[iOpPos] == 0x65)
            {
                bSegFs = true;
            }
            iOpPos++;
        }

        // Skip Windows SEH fs:[0] prologue/epilogue bookkeeping
        if (bSegFs)
        {
            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        bool bTwoByte = false;
        bool bThreeByte = false;
        unsigned char uOp = pInst[iOpPos++];
        if (uOp == 0x0F && iOpPos < iLen)
        {
            bTwoByte = true;
            uOp = pInst[iOpPos++];
            if ((uOp == 0x38 || uOp == 0x3A) && iOpPos < iLen)
            {
                bThreeByte = true;
                uOp = pInst[iOpPos++];
            }
        }

        // 1. Linux GCC/Clang -fPIC PC-thunk detection
        if (!bTwoByte && uOp == 0xE8 && iLen == 5)
        {
            size_t uFoundAddOff = static_cast<size_t>(-1);
            if (DetectPicThunkCall(uCurOff, rgPicRegs, uFoundAddOff))
            {
                if (uFoundAddOff == uCurOff + 5)
                {
                    int iAddLen = pMgr->GetInstructionLength(const_cast<unsigned char*>(&pMirrorBase[uFoundAddOff]));
                    uCurOff = uFoundAddOff + static_cast<size_t>((iAddLen > 0) ? iAddLen : 6);
                }
                else
                {
                    uSkipPicAddOff = uFoundAddOff;
                    uCurOff += 5;
                }
                continue;
            }
        }

        // 2. Floating-point / SSE block (x87 D8..DF or SSE 0F 10..5F / 6E / 7E / D6)
        bool bIsFloatOp = (!bTwoByte && uOp >= 0xD8 && uOp <= 0xDF) ||
            (bTwoByte && !bThreeByte && ((uOp >= 0x10 && uOp <= 0x17) || (uOp >= 0x28 && uOp <= 0x2F) ||
                (uOp >= 0x51 && uOp <= 0x5F) || uOp == 0x6E || uOp == 0x7E || uOp == 0xD6));
        if (bIsFloatOp)
        {
            if (!bInFloatBlock)
            {
                EmitToken1(6, bCanEmit, uRelInstOff);
                bInFloatBlock = true;
            }

            if (!bAddr16 && iOpPos < iLen)
            {
                unsigned char uFpModRM = pInst[iOpPos];
                int iFpMod = (uFpModRM >> 6) & 3;
                int iFpReg = (uFpModRM >> 3) & 7;
                int iFpRM = uFpModRM & 7;

                // Emit granular floating-point operation class (Tag 14, 0..6)
                if (!bTwoByte)
                {
                    if (uOp == 0xD8 || uOp == 0xDC)
                    {
                        int iFpCls = (iFpReg == 0) ? 0 : ((iFpReg == 4 || iFpReg == 5) ? 1
                            : ((iFpReg == 1) ? 2 : ((iFpReg == 6 || iFpReg == 7) ? 3 : 4)));
                        EmitToken2(14, iFpCls, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0xD9 && iFpMod == 3 && uFpModRM >= 0xE0)
                    {
                        EmitToken2(14, 5, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0xDA || uOp == 0xDB || uOp == 0xDE || uOp == 0xDF)
                    {
                        EmitToken2(14, 6, bCanEmit, uRelInstOff);
                    }
                }
                else
                {
                    if (uOp == 0x58)
                    {
                        EmitToken2(14, 0, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0x5C)
                    {
                        EmitToken2(14, 1, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0x59)
                    {
                        EmitToken2(14, 2, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0x5E)
                    {
                        EmitToken2(14, 3, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0x2E || uOp == 0x2F)
                    {
                        EmitToken2(14, 4, bCanEmit, uRelInstOff);
                    }
                    else if (uOp == 0x2A || uOp == 0x2C || uOp == 0x2D || uOp == 0x5B ||
                        uOp == 0x6E || uOp == 0x7E || uOp == 0xD6)
                    {
                        EmitToken2(14, 6, bCanEmit, uRelInstOff);
                    }
                }

                bool bIsFpStore = (!bTwoByte && (uOp == 0xD9 || uOp == 0xDD || uOp == 0xDB || uOp == 0xDF) && (iFpReg == 2 || iFpReg == 3)) ||
                    (bTwoByte && (uOp == 0x11 || uOp == 0x13 || uOp == 0x15 || uOp == 0x17 || uOp == 0x29 || uOp == 0x2B || uOp == 0x7E || uOp == 0xD6));

                uint32_t uFpAddr = 0;
                if (iFpMod == 0 && iFpRM == 5 && iOpPos + 5 <= iLen)
                {
                    uFpAddr = *reinterpret_cast<const uint32_t*>(&pInst[iOpPos + 1]);
                }
                else if ((iFpMod == 1 || iFpMod == 2) && iFpRM != 4 && rgPicRegs[iFpRM] != 0)
                {
                    int32_t iPicDisp = (iFpMod == 1)
                        ? static_cast<int8_t>(pInst[iOpPos + 1])
                        : *reinterpret_cast<const int32_t*>(&pInst[iOpPos + 1]);
                    uFpAddr = static_cast<uint32_t>(static_cast<intptr_t>(rgPicRegs[iFpRM]) + iPicDisp);
                }
                else if (iFpMod == 0 && iFpRM != 4 && iFpRM != 5 && rgRegGlobalPtr[iFpRM] != 0)
                {
                    uFpAddr = static_cast<uint32_t>(rgRegGlobalPtr[iFpRM]);
                }

                if (uFpAddr != 0)
                {
                    if (IsGlobalDataAddress(uFpAddr))
                    {
                        RecordGlobalAccess(uFpAddr, uCurOff, uCurOff, bIsFpStore ? GlobalAccess_Write : GlobalAccess_Read, bCanEmit);
                    }
                    else
                    {
                        TryPushApiOrString(uFpAddr, true, bCanEmit, uRelInstOff);
                    }
                }
                else if (iFpMod == 1 || iFpMod == 2)
                {
                    int32_t iFpDisp = 0;
                    bool bHasFpDisp = false;
                    if (iFpRM != 4 && iFpRM != 5 && rgPicRegs[iFpRM] == 0)
                    {
                        iFpDisp = (iFpMod == 1)
                            ? static_cast<int8_t>(pInst[iOpPos + 1])
                            : *reinterpret_cast<const int32_t*>(&pInst[iOpPos + 1]);
                        bHasFpDisp = true;
                    }
                    else if (iFpRM == 4 && (iOpPos + 2 + ((iFpMod == 1) ? 1 : 4)) <= iLen)
                    {
                        int iSibBase = pInst[iOpPos + 1] & 7;
                        if (iSibBase != 4 && iSibBase != 5 && rgPicRegs[iSibBase] == 0)
                        {
                            iFpDisp = (iFpMod == 1)
                                ? static_cast<int8_t>(pInst[iOpPos + 2])
                                : *reinterpret_cast<const int32_t*>(&pInst[iOpPos + 2]);
                            bHasFpDisp = true;
                        }
                    }
                    if (bHasFpDisp)
                    {
                        EmitStructOffset(iFpDisp, bIsFpStore, bCanEmit, uRelInstOff);
                    }
                }
            }

            uCurOff += static_cast<size_t>(iLen);
            continue;
        }
        bInFloatBlock = false;

        // 3. Direct E8 Call -> 2-Hop Structural Callee Fingerprint (Tag 12 or Tag 1)
        if (!bTwoByte && uOp == 0xE8 && iLen == 5)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pInst[iOpPos]);
            if (iRel != 0)
            {
                intptr_t iCalleeOff = static_cast<intptr_t>(uCurOff + 5) + iRel;

                // Follow intra-module PLT stub (FF A3 disp32 = jmp [ebx + disp32]) on Linux -fPIC
                if (iCalleeOff >= 0 && static_cast<size_t>(iCalleeOff) + 6 <= uLibSize && rgPicRegs[3] != 0)
                {
                    size_t uPltJmpOff = static_cast<size_t>(iCalleeOff);
                    if (uPltJmpOff + 10 <= uLibSize &&
                        pMirrorBase[uPltJmpOff] == 0xF3 && pMirrorBase[uPltJmpOff + 1] == 0x0F &&
                        pMirrorBase[uPltJmpOff + 2] == 0x1E && pMirrorBase[uPltJmpOff + 3] == 0xFB)
                    {
                        uPltJmpOff += 4;
                    }

                    if (uPltJmpOff + 6 <= uLibSize && pMirrorBase[uPltJmpOff] == 0xFF && pMirrorBase[uPltJmpOff + 1] == 0xA3)
                    {
                        int32_t iPltDisp = *reinterpret_cast<const int32_t*>(&pMirrorBase[uPltJmpOff + 2]);
                        uintptr_t uGotSlot = static_cast<uintptr_t>(static_cast<intptr_t>(rgPicRegs[3]) + iPltDisp);
                        if (uGotSlot >= uLiveBase && (uGotSlot - uLiveBase) + 4 <= uLibSize)
                        {
                            uintptr_t uPltTarget = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uGotSlot - uLiveBase]);
                            if (uPltTarget >= uLiveBase && (uPltTarget - uLiveBase) + 16 < uLibSize)
                            {
                                size_t uTargetOff = static_cast<size_t>(uPltTarget - uLiveBase);
                                if (uTargetOff != (uPltJmpOff + 6) &&
                                    IsExecOffset(uTargetOff) &&
                                    !IsElfPltStub(pMirrorBase, uTargetOff, uLibSize))
                                {
                                    iCalleeOff = static_cast<intptr_t>(uTargetOff);
                                }
                            }
                        }
                    }
                }

                uint8_t uCalleeFp = (bCanEmit && iCalleeOff >= 0 && static_cast<size_t>(iCalleeOff) < uLibSize)
                    ? ComputeCalleeFingerprint(pMgr, stMirror, static_cast<size_t>(iCalleeOff), 2)
                    : 0;
                if (uCalleeFp != 0)
                {
                    EmitToken3(12, uCalleeFp, bCanEmit, uRelInstOff);
                }
                else
                {
                    EmitToken1(1, bCanEmit, uRelInstOff);
                }
            }

            rgRegGlobalPtr[0] = rgRegGlobalPtr[1] = rgRegGlobalPtr[2] = 0;
            rgRegEngfuncs[0] = rgRegEngfuncs[1] = rgRegEngfuncs[2] = 0;
            bEaxHoldsCallRet = true;
            iRegCopyOfRet = -1;
            uLastCallAbsOff = uCurOff;
            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        // 4. Branches & Jumps
        if (!bTwoByte && uOp == 0xE9 && iLen == 5)
        {
            int32_t iRel = *reinterpret_cast<const int32_t*>(&pInst[iOpPos]);
            bEaxHoldsCallRet = false;
            iRegCopyOfRet = -1;

            if (iRel < -512 || iRel > 1024)
            {
                intptr_t iCalleeOff = static_cast<intptr_t>(uCurOff + 5) + iRel;
                uint8_t uCalleeFp = (bCanEmit && iCalleeOff >= 0 && static_cast<size_t>(iCalleeOff) < uLibSize)
                    ? ComputeCalleeFingerprint(pMgr, stMirror, static_cast<size_t>(iCalleeOff), 2)
                    : 0;
                if (uCalleeFp != 0)
                {
                    EmitToken3(12, uCalleeFp, bCanEmit, uRelInstOff);
                }
                else
                {
                    EmitToken1(1, bCanEmit, uRelInstOff);
                }

                if (uCurOff >= uMaxBranchDest)
                {
                    bFrozenNibbles = true;
                    break;
                }
            }
            else
            {
                if (iRel > 0)
                {
                    uMaxBranchDest = std::max(uMaxBranchDest, uCurOff + 5 + static_cast<size_t>(iRel));
                }
                else
                {
                    EmitToken1(5, bCanEmit, uRelInstOff);
                }
            }
            uCurOff += 5;
            continue;
        }

        if (!bTwoByte && uOp == 0xEB && iLen == 2)
        {
            int8_t iRel8 = static_cast<int8_t>(pInst[iOpPos]);
            bEaxHoldsCallRet = false;
            iRegCopyOfRet = -1;

            if (iRel8 > 0)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uCurOff + 2 + static_cast<size_t>(iRel8));
            }
            else
            {
                EmitToken1(5, bCanEmit, uRelInstOff);
            }
            uCurOff += 2;
            continue;
        }

        if ((!bTwoByte && uOp >= 0x70 && uOp <= 0x7F) || (bTwoByte && !bThreeByte && uOp >= 0x80 && uOp <= 0x8F))
        {
            int32_t iRel = (!bTwoByte)
                ? static_cast<int8_t>(pInst[iOpPos])
                : *reinterpret_cast<const int32_t*>(&pInst[iOpPos]);

            if (iRel > 0 && iRel <= 16384)
            {
                uMaxBranchDest = std::max(uMaxBranchDest, uCurOff + static_cast<size_t>(iLen) + static_cast<size_t>(iRel));
            }

            if (iRel < 0)
            {
                EmitToken1(5, bCanEmit, uRelInstOff);
            }
            else
            {
                EmitToken2(15, uOp & 0x0F, bCanEmit, uRelInstOff);
            }
            bEaxHoldsCallRet = false;
            iRegCopyOfRet = -1;
            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        // 5. PUSH imm8 (6A) -> exact 8-bit constant
        if (!bTwoByte && uOp == 0x6A && iLen == 2)
        {
            EmitToken3(8, pInst[iOpPos], bCanEmit, uRelInstOff);
            uCurOff += 2;
            continue;
        }

        // 6. Direct Accumulator Memory Moves: A0..A3
        if (!bTwoByte && !bAddr16 && uOp >= 0xA0 && uOp <= 0xA3 && iLen >= 5)
        {
            uint32_t uMemAddr = *reinterpret_cast<const uint32_t*>(&pInst[iOpPos]);
            if (uOp == 0xA0 || uOp == 0xA1)
            {
                bool bPushed = (uOp == 0xA1) && TryPushApiOrString(uMemAddr, false, bCanEmit, uRelInstOff);
                if (!bPushed)
                {
                    EmitToken2(14, 12, bCanEmit, uRelInstOff);
                }
                RecordGlobalAccess(uMemAddr, uCurOff, uCurOff, GlobalAccess_Read, bCanEmit);
                rgRegGlobalPtr[0] = 0;
                rgRegEngfuncs[0] = 0;
                bEaxHoldsCallRet = false;
                iRegCopyOfRet = -1;
            }
            else
            {
                EmitToken2(14, 13, bCanEmit, uRelInstOff);
                int iKind = bEaxHoldsCallRet ? GlobalAccess_WriteCallRet : GlobalAccess_Write;
                size_t uTrig = bEaxHoldsCallRet ? uLastCallAbsOff : uCurOff;
                RecordGlobalAccess(uMemAddr, uCurOff, uTrig, iKind, bCanEmit);
            }

            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        // 7. Immediate 32-bit Instructions without ModR/M (PUSH imm32, MOV reg, imm32, EAX ALU imm32)
        if (!bTwoByte && !bOp16 &&
            (uOp == 0x68 || (uOp >= 0xB8 && uOp <= 0xBF) ||
                uOp == 0x05 || uOp == 0x0D || uOp == 0x25 || uOp == 0x2D || uOp == 0x35 || uOp == 0x3D || uOp == 0xA9) &&
            iLen >= 5)
        {
            uint32_t uImm = *reinterpret_cast<const uint32_t*>(&pInst[iLen - 4]);
            bool bImmIsAddr = stMirror.ImmIsAddress(uImm, uCurOff + static_cast<size_t>(iLen) - 4);
            bool bWasApiOrStr = bImmIsAddr && TryPushApiOrString(uImm, false, bCanEmit, uRelInstOff);

            if (!bWasApiOrStr)
            {
                if (!bImmIsAddr)
                {
                    PushConst32Hash(uImm, bCanEmit, uRelInstOff);
                    if (uOp >= 0xB8 && uOp <= 0xBF)
                    {
                        int iDstReg = uOp - 0xB8;
                        rgRegGlobalPtr[iDstReg] = 0;
                        rgRegEngfuncs[iDstReg] = 0;
                        if (iDstReg == 0)
                        {
                            bEaxHoldsCallRet = false;
                            iRegCopyOfRet = -1;
                        }
                    }
                    else if (uOp == 0x05 || uOp == 0x0D || uOp == 0x25 || uOp == 0x2D || uOp == 0x35)
                    {
                        rgRegGlobalPtr[0] = 0;
                        rgRegEngfuncs[0] = 0;
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
                else if (uOp >= 0xB8 && uOp <= 0xBF)
                {
                    int iDstReg = uOp - 0xB8;
                    if (uEngfuncsBase != 0 && uImm == uEngfuncsBase)
                    {
                        rgRegEngfuncs[iDstReg] = uEngfuncsBase;
                        rgRegGlobalPtr[iDstReg] = 0;
                    }
                    else if (IsGlobalDataAddress(uImm))
                    {
                        rgRegGlobalPtr[iDstReg] = uImm;
                        rgRegEngfuncs[iDstReg] = 0;
                        if (!IsRegDereferencedAhead(uCurOff + static_cast<size_t>(iLen), uMaxEndOff, iDstReg))
                        {
                            RecordGlobalAccess(uImm, uCurOff, uCurOff, GlobalAccess_Address, bCanEmit);
                        }
                    }
                    else
                    {
                        rgRegGlobalPtr[iDstReg] = 0;
                        rgRegEngfuncs[iDstReg] = 0;
                    }
                    if (iDstReg == 0)
                    {
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
                else if (uOp == 0x68 && IsGlobalDataAddress(uImm))
                {
                    RecordGlobalAccess(uImm, uCurOff, uCurOff, GlobalAccess_Address, bCanEmit);
                }
            }
            else if (uOp >= 0xB8 && uOp <= 0xBF)
            {
                int iDstReg = uOp - 0xB8;
                rgRegGlobalPtr[iDstReg] = 0;
                rgRegEngfuncs[iDstReg] = 0;
                if (iDstReg == 0)
                {
                    bEaxHoldsCallRet = false;
                    iRegCopyOfRet = -1;
                }
            }

            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        // 8. Function Returns (C2 imm16, C3, CB)
        if (!bTwoByte && uOp == 0xC2 && iLen == 3)
        {
            uint16_t uCleanup = *reinterpret_cast<const uint16_t*>(&pInst[iOpPos]);
            EmitToken2(9, (uCleanup / 4) & 0x0F, bCanEmit, uRelInstOff);
            bEaxHoldsCallRet = false;
            iRegCopyOfRet = -1;
            if (uCurOff >= uMaxBranchDest)
            {
                bFrozenNibbles = true;
                break;
            }
            uCurOff += 3;
            continue;
        }

        if (!bTwoByte && (uOp == 0xC3 || uOp == 0xCB))
        {
            EmitToken2(9, 0, bCanEmit, uRelInstOff);
            bEaxHoldsCallRet = false;
            iRegCopyOfRet = -1;
            if (uCurOff >= uMaxBranchDest)
            {
                bFrozenNibbles = true;
                break;
            }
            uCurOff += static_cast<size_t>(iLen);
            continue;
        }

        // 9. General ModR/M Instructions
        bool bHasModRM = false;
        if (!bTwoByte)
        {
            bHasModRM = ((uOp >= 0x88 && uOp <= 0x8F) || (uOp >= 0xC0 && uOp <= 0xC1) ||
                (uOp >= 0xD0 && uOp <= 0xD3) || (uOp >= 0xF6 && uOp <= 0xF7) ||
                uOp == 0xFE || uOp == 0xFF || (uOp >= 0x80 && uOp <= 0x85) ||
                uOp == 0x8A || uOp == 0x8B || (uOp >= 0x38 && uOp <= 0x3B) ||
                (uOp <= 0x03) || (uOp >= 0x08 && uOp <= 0x0B) ||
                (uOp >= 0x10 && uOp <= 0x13) || (uOp >= 0x18 && uOp <= 0x1B) ||
                (uOp >= 0x20 && uOp <= 0x23) || (uOp >= 0x28 && uOp <= 0x2B) ||
                (uOp >= 0x30 && uOp <= 0x33) || uOp == 0x69 || uOp == 0x6B ||
                uOp == 0xC6 || uOp == 0xC7);
        }
        else if (!bThreeByte)
        {
            bHasModRM = ((uOp >= 0x40 && uOp <= 0x4F) || (uOp >= 0x90 && uOp <= 0x9F) ||
                (uOp >= 0xAF && uOp <= 0xBF));
        }

        if (bHasModRM && !bAddr16 && iOpPos < iLen)
        {
            unsigned char uModRM = pInst[iOpPos];
            int iMod = (uModRM >> 6) & 3;
            int iReg = (uModRM >> 3) & 7;
            int iRM = uModRM & 7;
            int iDispPos = iOpPos + 1;

            // Ignore stack pointer frame allocation/cleanup/alignment (add/sub/and esp, imm)
            if (!bTwoByte && (uOp == 0x81 || uOp == 0x83) && iMod == 3 && iRM == 4)
            {
                uCurOff += static_cast<size_t>(iLen);
                continue;
            }

            if (!bTwoByte && iMod == 3)
            {
                if (uOp == 0x89 && iReg == 0)
                {
                    if (bEaxHoldsCallRet)
                    {
                        iRegCopyOfRet = iRM;
                    }
                    rgRegGlobalPtr[iRM] = 0;
                    rgRegEngfuncs[iRM] = 0;
                }
                else if (uOp == 0x8B && iRM == 0)
                {
                    if (bEaxHoldsCallRet)
                    {
                        iRegCopyOfRet = iReg;
                    }
                    rgRegGlobalPtr[iReg] = 0;
                    rgRegEngfuncs[iReg] = 0;
                }
                else if (uOp == 0x89)
                {
                    rgRegGlobalPtr[iRM] = 0;
                    rgRegEngfuncs[iRM] = 0;
                    if (iRM == 0)
                    {
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
                else if (uOp == 0x8B || uOp == 0x31 || uOp == 0x33 || uOp == 0x29 || uOp == 0x2B ||
                    uOp == 0x01 || uOp == 0x03 || uOp == 0x09 || uOp == 0x0B || uOp == 0x21 || uOp == 0x23)
                {
                    int iClobber = (uOp == 0x8B || (uOp & 2) != 0) ? iReg : iRM;
                    rgRegGlobalPtr[iClobber] = 0;
                    rgRegEngfuncs[iClobber] = 0;
                    if (iClobber == 0)
                    {
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
            }

            uintptr_t uResolvedGlobalMem = 0;
            bool bHandledViaEngfuncsGot = false;
            bool bHandledMemToken = false;

            if (iMod != 3)
            {
                if (iMod == 0 && iRM == 5 && (iDispPos + 4) <= iLen)
                {
                    uint32_t uMemAddr = *reinterpret_cast<const uint32_t*>(&pInst[iDispPos]);
                    bHandledMemToken = TryPushApiOrString(uMemAddr, false, bCanEmit, uRelInstOff);
                    uResolvedGlobalMem = uMemAddr;
                }
                else if (iMod == 0 && iRM == 4 && (iDispPos + 5) <= iLen && (pInst[iDispPos] & 7) == 5)
                {
                    uint32_t uMemAddr = *reinterpret_cast<const uint32_t*>(&pInst[iDispPos + 1]);
                    bHandledMemToken = TryPushApiOrString(uMemAddr, false, bCanEmit, uRelInstOff);
                    uResolvedGlobalMem = uMemAddr;
                }
                else if ((iMod == 1 || iMod == 2) && iRM != 4 && rgPicRegs[iRM] != 0)
                {
                    int32_t iPicDisp = (iMod == 1)
                        ? static_cast<int8_t>(pInst[iDispPos])
                        : *reinterpret_cast<const int32_t*>(&pInst[iDispPos]);
                    uint32_t uEffAddr = static_cast<uint32_t>(static_cast<intptr_t>(rgPicRegs[iRM]) + iPicDisp);

                    bHandledMemToken = TryPushApiOrString(uEffAddr, false, bCanEmit, uRelInstOff);

                    if (!bTwoByte && uOp == 0x8B &&
                        uEffAddr >= uLiveBase && (uEffAddr - uLiveBase) + 4 <= uLibSize)
                    {
                        uintptr_t uGotPtr = *reinterpret_cast<const uint32_t*>(&pMirrorBase[uEffAddr - uLiveBase]);
                        if (uEngfuncsBase != 0 && uGotPtr == uEngfuncsBase)
                        {
                            rgRegEngfuncs[iReg] = uEngfuncsBase;
                            rgRegGlobalPtr[iReg] = 0;
                            bHandledViaEngfuncsGot = true;
                        }
                        else
                        {
                            bool bDerefLater = bCollectGlobals &&
                                IsRegDereferencedAhead(uCurOff + static_cast<size_t>(iLen), uMaxEndOff, iReg);
                            if (IsGlobalDataAddress(uGotPtr) && (bDerefLater || iPicDisp < 0))
                            {
                                rgRegGlobalPtr[iReg] = uGotPtr;
                                rgRegEngfuncs[iReg] = 0;
                                if (!bDerefLater)
                                {
                                    RecordGlobalAccess(uGotPtr, uCurOff, uCurOff, GlobalAccess_Address, bCanEmit);
                                }
                            }
                            else
                            {
                                uResolvedGlobalMem = uEffAddr;
                            }
                        }
                    }
                    else
                    {
                        uResolvedGlobalMem = uEffAddr;
                        if (!bTwoByte && uOp == 0x8D && IsGlobalDataAddress(uEffAddr))
                        {
                            rgRegGlobalPtr[iReg] = uEffAddr;
                            rgRegEngfuncs[iReg] = 0;
                        }
                    }
                }
                else if ((iMod == 0 || iMod == 1 || iMod == 2) && iRM != 4 && rgRegEngfuncs[iRM] != 0)
                {
                    int32_t iEngDisp = (iMod == 0) ? 0 : ((iMod == 1)
                        ? static_cast<int8_t>(pInst[iDispPos])
                        : *reinterpret_cast<const int32_t*>(&pInst[iDispPos]));
                    if (iEngDisp >= 0 && static_cast<size_t>(iEngDisp) < sizeof(enginefuncs_t))
                    {
                        TryPushApiOrString(static_cast<uint32_t>(uEngfuncsBase + static_cast<size_t>(iEngDisp)), false, bCanEmit, uRelInstOff);
                        bHandledViaEngfuncsGot = true;
                        bHandledMemToken = true;
                    }
                }
                else if (iMod == 0 && iRM != 4 && iRM != 5 && rgRegGlobalPtr[iRM] != 0)
                {
                    uResolvedGlobalMem = rgRegGlobalPtr[iRM];
                }

                // Emit register-independent struct / member offset (Tag 13) for non-stack, non-PIC pointers
                if (!bHandledMemToken && !bHandledViaEngfuncsGot && (iMod == 1 || iMod == 2) &&
                    !(!bTwoByte && uOp == 0xFF && (iReg == 2 || iReg == 4)))
                {
                    int32_t iStructDisp = 0;
                    bool bHasStructDisp = false;
                    if (iRM != 4 && iRM != 5 && rgPicRegs[iRM] == 0 && rgRegEngfuncs[iRM] == 0)
                    {
                        iStructDisp = (iMod == 1)
                            ? static_cast<int8_t>(pInst[iDispPos])
                            : *reinterpret_cast<const int32_t*>(&pInst[iDispPos]);
                        bHasStructDisp = true;
                    }
                    else if (iRM == 4 && (iDispPos + 1 + ((iMod == 1) ? 1 : 4)) <= iLen)
                    {
                        int iSibBase = pInst[iDispPos] & 7;
                        if (iSibBase != 4 && iSibBase != 5 && rgPicRegs[iSibBase] == 0)
                        {
                            iStructDisp = (iMod == 1)
                                ? static_cast<int8_t>(pInst[iDispPos + 1])
                                : *reinterpret_cast<const int32_t*>(&pInst[iDispPos + 1]);
                            bHasStructDisp = true;
                        }
                    }

                    if (bHasStructDisp)
                    {
                        bool bIsWriteOrLea = !bTwoByte && (
                            uOp == 0x88 || uOp == 0x89 || uOp == 0xC6 || uOp == 0xC7 || uOp == 0x8D ||
                            uOp == 0x00 || uOp == 0x01 || uOp == 0x08 || uOp == 0x09 ||
                            uOp == 0x20 || uOp == 0x21 || uOp == 0x28 || uOp == 0x29 ||
                            uOp == 0x30 || uOp == 0x31);
                        EmitStructOffset(iStructDisp, bIsWriteOrLea, bCanEmit, uRelInstOff);
                    }
                }

                if (uResolvedGlobalMem != 0 && IsGlobalDataAddress(uResolvedGlobalMem))
                {
                    int iKind = GlobalAccess_Read;
                    size_t uTrig = uCurOff;

                    if (!bTwoByte)
                    {
                        if (uOp == 0x8D)
                        {
                            iKind = GlobalAccess_Address;
                        }
                        else if (uOp == 0x88 || uOp == 0x89)
                        {
                            bool bFromRet = bEaxHoldsCallRet && (iReg == 0 || iReg == iRegCopyOfRet);
                            iKind = bFromRet ? GlobalAccess_WriteCallRet : GlobalAccess_Write;
                            if (bFromRet)
                            {
                                uTrig = uLastCallAbsOff;
                            }
                        }
                        else if (uOp == 0xC6 || uOp == 0xC7)
                        {
                            iKind = GlobalAccess_WriteImm;
                        }
                        else if (uOp == 0x80 || uOp == 0x81 || uOp == 0x82 || uOp == 0x83)
                        {
                            if (iReg == 7)
                            {
                                iKind = GlobalAccess_Read;
                            }
                            else if (iReg == 4 && pInst[iLen - 1] == 0)
                            {
                                iKind = GlobalAccess_WriteImm;
                            }
                            else
                            {
                                iKind = GlobalAccess_Write;
                            }
                        }
                        else if (uOp == 0xFE || uOp == 0xFF)
                        {
                            iKind = (iReg == 0 || iReg == 1) ? GlobalAccess_Write : GlobalAccess_Read;
                        }
                        else if (uOp == 0x00 || uOp == 0x01 || uOp == 0x08 || uOp == 0x09 ||
                            uOp == 0x10 || uOp == 0x11 || uOp == 0x18 || uOp == 0x19 ||
                            uOp == 0x20 || uOp == 0x21 || uOp == 0x28 || uOp == 0x29 ||
                            uOp == 0x30 || uOp == 0x31)
                        {
                            iKind = GlobalAccess_Write;
                        }
                    }

                    RecordGlobalAccess(uResolvedGlobalMem, uCurOff, uTrig, iKind, bCanEmit);
                }
            }

            // Structural Sigil Tokens for VTable calls, ALU/shift/mul/div classes, and immediates
            if (!bTwoByte)
            {
                if (uOp == 0xFF && (iReg == 2 || iReg == 4))
                {
                    if (!bHandledViaEngfuncsGot && !bHandledMemToken)
                    {
                        if ((iMod == 0 || iMod == 1 || iMod == 2) && iRM != 4 && !(iMod == 0 && iRM == 5) && rgPicRegs[iRM] == 0)
                        {
                            int32_t iDisp = (iMod == 0) ? 0 : ((iMod == 1)
                                ? static_cast<int8_t>(pInst[iDispPos])
                                : *reinterpret_cast<const int32_t*>(&pInst[iDispPos]));

                            if (iDisp >= 0 && (iDisp % 4) == 0 && iDisp < 1024)
                            {
                                EmitToken3(3, iDisp / 4, bCanEmit, uRelInstOff);
                            }
                        }
                        else if (iMod == 0 && iRM == 5 && (iDispPos + 4) <= iLen)
                        {
                            EmitToken2(14, 11, bCanEmit, uRelInstOff);
                        }
                    }

                    if (iReg == 2)
                    {
                        rgRegGlobalPtr[0] = rgRegGlobalPtr[1] = rgRegGlobalPtr[2] = 0;
                        rgRegEngfuncs[0] = rgRegEngfuncs[1] = rgRegEngfuncs[2] = 0;
                        bEaxHoldsCallRet = true;
                        iRegCopyOfRet = -1;
                        uLastCallAbsOff = uCurOff;
                    }
                    else if (uCurOff >= uMaxBranchDest)
                    {
                        bFrozenNibbles = true;
                        break;
                    }
                    uCurOff += static_cast<size_t>(iLen);
                    continue;
                }
                else if (uOp == 0x69 || uOp == 0x6B)
                {
                    EmitToken2(14, 7, bCanEmit, uRelInstOff);
                    uint32_t uImm = (uOp == 0x6B)
                        ? static_cast<uint32_t>(pInst[iLen - 1])
                        : *reinterpret_cast<const uint32_t*>(&pInst[iLen - 4]);
                    PushConst32Hash(uImm, bCanEmit, uRelInstOff);
                }
                else if (uOp == 0xC0 || uOp == 0xC1 || (uOp >= 0xD0 && uOp <= 0xD3))
                {
                    EmitToken2(14, (iReg == 4) ? 9 : ((iReg == 5) ? 10 : 11), bCanEmit, uRelInstOff);
                    if ((uOp == 0xC0 || uOp == 0xC1) && iLen >= 3)
                    {
                        EmitToken3(8, pInst[iLen - 1], bCanEmit, uRelInstOff);
                    }
                }
                else if (uOp == 0xF6 || uOp == 0xF7)
                {
                    if (iReg == 4 || iReg == 5)
                    {
                        EmitToken2(14, 7, bCanEmit, uRelInstOff);
                    }
                    else if (iReg == 6 || iReg == 7)
                    {
                        EmitToken2(14, 8, bCanEmit, uRelInstOff);
                    }
                    else if (iReg == 2 || iReg == 3)
                    {
                        EmitToken2(14, 14, bCanEmit, uRelInstOff);
                    }
                    else if (iReg == 0)
                    {
                        if (uOp == 0xF7 && !bOp16 && iLen >= 6)
                        {
                            uint32_t uMask = *reinterpret_cast<const uint32_t*>(&pInst[iLen - 4]);
                            PushConst32Hash(uMask, bCanEmit, uRelInstOff);
                        }
                        else if (uOp == 0xF6 && iLen >= 3)
                        {
                            EmitToken3(8, pInst[iLen - 1], bCanEmit, uRelInstOff);
                        }
                    }
                }
                else if (uOp <= 0x03)
                {
                    EmitToken2(14, 15, bCanEmit, uRelInstOff);
                }
                else if (uOp >= 0x28 && uOp <= 0x2B && !(iMod == 3 && iReg == iRM))
                {
                    EmitToken2(14, 14, bCanEmit, uRelInstOff);
                }
                else if (uOp >= 0x20 && uOp <= 0x23)
                {
                    EmitToken2(14, 12, bCanEmit, uRelInstOff);
                }
                else if (uOp >= 0x08 && uOp <= 0x0B && !(iMod == 3 && iReg == iRM))
                {
                    EmitToken2(14, 13, bCanEmit, uRelInstOff);
                }
                else if (uOp >= 0x38 && uOp <= 0x3B)
                {
                    EmitToken2(14, 4, bCanEmit, uRelInstOff);
                }
                else if ((uOp == 0x84 || uOp == 0x85) && iMod != 3)
                {
                    EmitToken2(14, 5, bCanEmit, uRelInstOff);
                }
                else if (uOp >= 0x80 && uOp <= 0x83)
                {
                    int iAluCls = (iReg == 0) ? 15 : ((iReg == 5) ? 14
                        : ((iReg == 4) ? 12 : ((iReg == 1) ? 13 : 4)));
                    EmitToken2(14, iAluCls, bCanEmit, uRelInstOff);

                    if (uOp == 0x81 && !bOp16 && iLen >= 6)
                    {
                        uint32_t uImm = *reinterpret_cast<const uint32_t*>(&pInst[iLen - 4]);
                        bool bImmIsAddr = stMirror.ImmIsAddress(uImm, uCurOff + static_cast<size_t>(iLen) - 4);
                        if (!(bImmIsAddr && TryPushApiOrString(uImm, false, bCanEmit, uRelInstOff)) && !bImmIsAddr)
                        {
                            PushConst32Hash(uImm, bCanEmit, uRelInstOff);
                        }
                    }
                    else if ((uOp == 0x80 || uOp == 0x82 || uOp == 0x83) && iLen >= 3)
                    {
                        EmitToken3(8, pInst[iLen - 1], bCanEmit, uRelInstOff);
                    }
                }
                else if (uOp == 0xC7 && !bOp16 && iLen >= 6)
                {
                    uint32_t uImm = *reinterpret_cast<const uint32_t*>(&pInst[iLen - 4]);
                    bool bImmIsAddr = stMirror.ImmIsAddress(uImm, uCurOff + static_cast<size_t>(iLen) - 4);
                    if (!(bImmIsAddr && TryPushApiOrString(uImm, false, bCanEmit, uRelInstOff)) && !bImmIsAddr)
                    {
                        PushConst32Hash(uImm, bCanEmit, uRelInstOff);
                    }
                }
                else if (uOp == 0xC6 && iLen >= 3)
                {
                    EmitToken3(8, pInst[iLen - 1], bCanEmit, uRelInstOff);
                }

                if (iMod != 3 && (uOp == 0x8A || uOp == 0x8B))
                {
                    if (!bHandledViaEngfuncsGot && uResolvedGlobalMem != 0)
                    {
                        rgRegGlobalPtr[iReg] = 0;
                        rgRegEngfuncs[iReg] = 0;
                    }
                    if (iReg == 0)
                    {
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
            }
            else if (!bThreeByte)
            {
                if (uOp == 0xAF)
                {
                    EmitToken2(14, 7, bCanEmit, uRelInstOff);
                }
                else if (uOp == 0xB6 || uOp == 0xB7)
                {
                    EmitToken2(14, 8, bCanEmit, uRelInstOff);
                }
                else if (uOp == 0xBE || uOp == 0xBF)
                {
                    EmitToken2(14, 9, bCanEmit, uRelInstOff);
                }
                else if ((uOp >= 0x40 && uOp <= 0x4F) || (uOp >= 0x90 && uOp <= 0x9F))
                {
                    EmitToken2(15, uOp & 0x0F, bCanEmit, uRelInstOff);
                }

                if (uOp >= 0xB6 && uOp <= 0xBF)
                {
                    rgRegGlobalPtr[iReg] = 0;
                    rgRegEngfuncs[iReg] = 0;
                    if (iReg == 0)
                    {
                        bEaxHoldsCallRet = false;
                        iRegCopyOfRet = -1;
                    }
                }
            }
        }
        else if (!bTwoByte && uOp >= 0x58 && uOp <= 0x5F)
        {
            int iPopReg = uOp - 0x58;
            rgRegGlobalPtr[iPopReg] = 0;
            rgRegEngfuncs[iPopReg] = 0;
            if (iPopReg == 0)
            {
                bEaxHoldsCallRet = false;
                iRegCopyOfRet = -1;
            }
        }

        uCurOff += static_cast<size_t>(iLen);
    }

    if (pvecOutFullTokens != nullptr)
    {
        *pvecOutFullTokens = std::move(vecLocalFullTokens);
    }
    if (puOutCappedTokenCount != nullptr)
    {
        *puOutCappedTokenCount = uCappedTokenCount;
    }
    if (pvecOutTokenInstOffsets != nullptr)
    {
        *pvecOutTokenInstOffsets = std::move(vecLocalInstOffsets);
    }
}

std::vector<int> ZeusFunctionManager::GetSigilDistances(void* pAddress)
{
    std::vector<int> vecDistances;
    if (pAddress == nullptr)
    {
        return vecDistances;
    }

    if (m_mapPristineMirrors.empty())
    {
        this->CaptureLibraryMirror("mod");
        this->CaptureLibraryMirror("engine");
    }

    uintptr_t uTarget = reinterpret_cast<uintptr_t>(pAddress);
    std::string strFoundLib;
    const ZeusMirror* pFoundMirror = nullptr;
    size_t uTargetRelOff = 0;

    for (const auto& pair : m_mapPristineMirrors)
    {
        if (pair.second.vecMemory.empty())
        {
            continue;
        }

        uintptr_t uBase = reinterpret_cast<uintptr_t>(pair.second.pBaseAddress);
        uintptr_t uVecBase = reinterpret_cast<uintptr_t>(pair.second.vecMemory.data());
        size_t uSize = pair.second.uSize;

        if (uTarget >= uBase && uTarget < (uBase + uSize))
        {
            strFoundLib = pair.first;
            pFoundMirror = &pair.second;
            uTargetRelOff = static_cast<size_t>(uTarget - uBase);
            break;
        }
        else if (uTarget >= uVecBase && uTarget < (uVecBase + uSize))
        {
            strFoundLib = pair.first;
            pFoundMirror = &pair.second;
            uTargetRelOff = static_cast<size_t>(uTarget - uVecBase);
            break;
        }
    }

    if (pFoundMirror == nullptr)
    {
        return vecDistances;
    }

    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pFoundMirror->pBaseAddress);
    const ZeusLibraryCache& stCache = EnsureSigilLibraryCache(
        this,
        strFoundLib,
        pFoundMirror->pBaseAddress,
        pFoundMirror->vecMemory.size(),
        const_cast<unsigned char*>(pFoundMirror->vecMemory.data()),
        pFoundMirror);

    void* pLiveTarget = reinterpret_cast<void*>(uLiveBase + uTargetRelOff);
    void* pResolvedTarget = this->ResolveThunk(pLiveTarget);
    auto itIndexed = stCache.mapByLiveAddr.find(pResolvedTarget);

    size_t uFuncStartOff = uTargetRelOff;
    if (itIndexed != stCache.mapByLiveAddr.end())
    {
        uFuncStartOff = stCache.vecEntries[itIndexed->second].uFuncStartOff;
    }
    else if (!this->IsFunctionEntryPoint(pFoundMirror->vecMemory.data(), pFoundMirror->uSize, uTargetRelOff))
    {
        void* pBack = this->BacktrackToFunctionStart(
            pFoundMirror->vecMemory.data(),
            reinterpret_cast<uint8_t*>(pFoundMirror->pBaseAddress),
            pFoundMirror->uSize,
            uTargetRelOff);
        uintptr_t uBackAddr = reinterpret_cast<uintptr_t>(pBack);
        if (uBackAddr >= uLiveBase && (uBackAddr - uLiveBase) <= uTargetRelOff)
        {
            size_t uCand = static_cast<size_t>(uBackAddr - uLiveBase);
            if (this->VerifyInstructionStream(pFoundMirror->vecMemory.data(), uCand, uTargetRelOff))
            {
                uFuncStartOff = uCand;
            }
        }
    }

    // Prefer compiler-invariant Sigil v3 whenever targeting a function entry point
    if (itIndexed != stCache.mapByLiveAddr.end() || uFuncStartOff == uTargetRelOff)
    {
        void* pFuncEntry = (itIndexed != stCache.mapByLiveAddr.end())
            ? pResolvedTarget
            : this->ResolveThunk(reinterpret_cast<void*>(uLiveBase + uFuncStartOff));
        MakeV3FunctionSigil(this, strFoundLib, *pFoundMirror, pFuncEntry, vecDistances);
        if (!vecDistances.empty())
        {
            return vecDistances;
        }
    }

    AnalyzeMirrorFunction(
        this,
        *pFoundMirror,
        uFuncStartOff,
        uTargetRelOff,
        false,
        vecDistances,
        nullptr,
        nullptr,
        nullptr);

    return vecDistances;
}

ZeusSigilScanResult ZeusFunctionManager::AnalyzeSigilTarget(
    const std::string& strLibrary,
    void* pTargetAddress,
    const std::string& strFilter)
{
    ZeusSigilScanResult stRes;
    stRes.pTargetAddress = pTargetAddress;

    if (pTargetAddress == nullptr)
    {
        return stRes;
    }

    std::string strLib = strLibrary;
    uintptr_t uTarget = reinterpret_cast<uintptr_t>(pTargetAddress);

    if (strLib.empty())
    {
        for (const char* szCandLib : { "mod", "engine", "metamod", "amxx" })
        {
            void* pCandBase = nullptr;
            size_t uCandSize = 0;
            if (this->GetLibraryInfo(szCandLib, pCandBase, uCandSize) && pCandBase != nullptr)
            {
                uintptr_t uB = reinterpret_cast<uintptr_t>(pCandBase);
                if (uTarget >= uB && uTarget < (uB + uCandSize))
                {
                    strLib = szCandLib;
                    break;
                }
            }
        }
    }

    if (strLib.empty())
    {
        return stRes;
    }

    this->CaptureLibraryMirror(strLib);
    auto itMirror = m_mapPristineMirrors.find(strLib);
    if (itMirror == m_mapPristineMirrors.end() || itMirror->second.vecMemory.empty())
    {
        return stRes;
    }

    const ZeusMirror& stMirror = itMirror->second;
    uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(stMirror.pBaseAddress);
    size_t uLibSize = stMirror.uSize;

    if (uTarget < uLiveBase || uTarget >= (uLiveBase + uLibSize))
    {
        return stRes;
    }

    size_t uRelTarget = static_cast<size_t>(uTarget - uLiveBase);
    bool bTargetInExec = false;
    for (const ZeusExecRange& stR : stMirror.vecExecRanges)
    {
        if (uRelTarget >= stR.uStart && uRelTarget < stR.uEnd)
        {
            bTargetInExec = true;
            break;
        }
    }

    auto AccessPriority = [](int iKind) -> int
        {
            switch (iKind)
            {
                case GlobalAccess_WriteCallRet: return 50;
                case GlobalAccess_WriteImm:     return 35;
                case GlobalAccess_Write:        return 30;
                case GlobalAccess_Read:         return 20;
                case GlobalAccess_Address:      return 15;
                default:                        return 0;
            }
        };

    auto SelectUniqueTokenPrefix = [&](const std::vector<int>& vecTokens, void* pExpectedAddr, std::vector<int>& vecOutBestNibbles) -> std::string
        {
            vecOutBestNibbles.clear();
            if (vecTokens.empty())
            {
                return "";
            }

            size_t uMinK = vecTokens.size();
            int iAccW = 0;
            for (size_t k = 0; k < vecTokens.size(); k++)
            {
                iAccW += GetSigilTokenWeight(vecTokens[k]);
                if ((k + 1) >= 10 && iAccW >= 20)
                {
                    uMinK = k + 1;
                    break;
                }
            }

            const size_t rgStepCaps[] = { 14, 18, 24, 32, 44, 60, 88, 128, 192, 256, 384, 512 };
            std::vector<size_t> vecTryCaps;
            vecTryCaps.push_back(uMinK);
            for (size_t uStep : rgStepCaps)
            {
                if (uStep > uMinK && uStep < vecTokens.size())
                {
                    vecTryCaps.push_back(uStep);
                }
            }
            if (vecTryCaps.back() != vecTokens.size())
            {
                vecTryCaps.push_back(vecTokens.size());
            }

            std::string strFallback;
            std::vector<int> vecFallbackNibbles;

            for (size_t uCapK : vecTryCaps)
            {
                std::vector<int> vecCandNibbles;
                PackSigilTokensToNibbles(vecTokens, 0, uCapK, vecCandNibbles);
                std::string strCand = this->EncodeDistances(vecCandNibbles);
                if (strCand.empty())
                {
                    continue;
                }

                if (strFallback.empty())
                {
                    strFallback = strCand;
                    vecFallbackNibbles = vecCandNibbles;
                }

                std::vector<void*> vecCheck = this->FindAllSigils(strLib, strCand, false);
                if (vecCheck.size() == 1 && vecCheck[0] == pExpectedAddr)
                {
                    vecOutBestNibbles = std::move(vecCandNibbles);
                    return strCand;
                }
            }

            vecOutBestNibbles = std::move(vecFallbackNibbles);
            return strFallback;
        };

    auto BuildVerifiedGlobalSigil = [&](const std::vector<int>& vecFullToks, const ZeusRawGlobalHit& stHit, void* pExpectedGlobal, std::vector<int>& vecOutVarNibbles, bool& bOutUnique) -> std::string
        {
            bOutUnique = false;
            vecOutVarNibbles.clear();
            if (vecFullToks.empty())
            {
                return "";
            }

            const size_t rgCaps[] = { 14, 24, 40, 72, 128, vecFullToks.size() };
            std::string strFallback;
            std::vector<int> vecFallback;

            for (size_t uRawCap : rgCaps)
            {
                size_t uCap = std::min(uRawCap, vecFullToks.size());
                if (stHit.uTokenIdx > uCap && (stHit.uTokenIdx - uCap) > 255)
                {
                    uCap = std::min(vecFullToks.size(), stHit.uTokenIdx);
                }

                std::vector<int> vecCand = BuildGlobalVarSigilNibbles(vecFullToks, uCap, stHit);
                std::string strCand = this->EncodeDistances(vecCand);
                if (strFallback.empty())
                {
                    strFallback = strCand;
                    vecFallback = vecCand;
                }

                std::vector<void*> vecCheck = this->FindAllSigils(strLib, strCand, false);
                if (vecCheck.size() == 1 && vecCheck[0] == pExpectedGlobal)
                {
                    bOutUnique = true;
                    vecOutVarNibbles = std::move(vecCand);
                    return strCand;
                }
                if (uCap == vecFullToks.size())
                {
                    break;
                }
            }

            vecOutVarNibbles = std::move(vecFallback);
            return strFallback;
        };

    // =========================================================================
    // CASE 1: TARGET ADDRESS IS A GLOBAL VARIABLE IN .data / .bss
    // =========================================================================
    const ZeusLibraryCache& stCache = EnsureSigilLibraryCache(
        this,
        strLib,
        stMirror.pBaseAddress,
        stMirror.vecMemory.size(),
        const_cast<unsigned char*>(stMirror.vecMemory.data()),
        &stMirror);

    if (!bTargetInExec)
    {
        stRes.bIsDataTarget = true;

        int iBestScore = -1;
        ZeusGlobalSigilInfo stBestGlobalInfo;
        void* pBestXrefFunc = nullptr;

        for (const ZeusCachedSigilEntry& stFnEntry : stCache.vecEntries)
        {
            size_t uOff = stFnEntry.uFuncStartOff;
            std::vector<int> vecFuncNibbles;
            std::vector<int> vecFullTokens;
            size_t uCappedCount = 0;
            std::vector<ZeusRawGlobalHit> vecGlobals;

            AnalyzeMirrorFunction(
                this,
                stMirror,
                uOff,
                uOff,
                true,
                vecFuncNibbles,
                &vecFullTokens,
                &uCappedCount,
                &vecGlobals);

            if (vecFullTokens.empty() || vecGlobals.empty())
            {
                continue;
            }

            int iFuncWeight = 0;
            for (size_t t = 0; t < vecFullTokens.size() && t < 24; t++)
            {
                iFuncWeight += GetSigilTokenWeight(vecFullTokens[t]);
            }

            if (iFuncWeight < 3)
            {
                continue;
            }

            for (const ZeusRawGlobalHit& stHit : vecGlobals)
            {
                if (stHit.uGlobalAddr != uTarget)
                {
                    continue;
                }

                std::vector<int> vecVarNibbles;
                bool bUniqueMatch = false;
                std::string strVarSigil = BuildVerifiedGlobalSigil(
                    vecFullTokens,
                    stHit,
                    pTargetAddress,
                    vecVarNibbles,
                    bUniqueMatch);

                int iScore = (bUniqueMatch ? 10000 : 0) +
                    AccessPriority(stHit.iAccessKind) * 10 +
                    ((stHit.uTokenIdx <= 16) ? 200 : 0) +
                    std::min(iFuncWeight, 60) * 4;

                if (iScore > iBestScore)
                {
                    iBestScore = iScore;
                    pBestXrefFunc = reinterpret_cast<void*>(uLiveBase + uOff);
                    stBestGlobalInfo.pGlobalAddress = pTargetAddress;
                    stBestGlobalInfo.uGlobalRva = uRelTarget;
                    stBestGlobalInfo.uInstOffsetInFunc = stHit.uInstOffsetInFunc;
                    stBestGlobalInfo.iAccessKind = stHit.iAccessKind;
                    stBestGlobalInfo.strSigil = strVarSigil;
                    stBestGlobalInfo.vecDistances = std::move(vecVarNibbles);
                }
            }
        }

        if (iBestScore >= 0)
        {
            stRes.bSuccess = true;
            stRes.bPrimaryIsGlobal = true;
            stRes.pFunctionEntry = pBestXrefFunc;
            stRes.pExtractedGlobal = pTargetAddress;
            stRes.strPrimarySigil = stBestGlobalInfo.strSigil;
            stRes.vecPrimaryDistances = stBestGlobalInfo.vecDistances;
            stRes.vecGlobals.push_back(std::move(stBestGlobalInfo));
        }

        return stRes;
    }

    // =========================================================================
    // CASE 2: TARGET ADDRESS IS IN EXECUTABLE CODE (FUNCTION ENTRY OR MID-BODY)
    // =========================================================================
    void* pResolvedTarget = this->ResolveThunk(reinterpret_cast<void*>(uLiveBase + uRelTarget));
    auto itDirectIndexed = stCache.mapByLiveAddr.find(pResolvedTarget);

    size_t uFuncStartOff = uRelTarget;
    bool bIsDirectEntry = (itDirectIndexed != stCache.mapByLiveAddr.end()) ||
        this->IsFunctionEntryPoint(stMirror.vecMemory.data(), uLibSize, uRelTarget);

    if (itDirectIndexed != stCache.mapByLiveAddr.end())
    {
        uFuncStartOff = stCache.vecEntries[itDirectIndexed->second].uFuncStartOff;
    }
    else if (!bIsDirectEntry)
    {
        void* pBack = this->BacktrackToFunctionStart(
            stMirror.vecMemory.data(),
            reinterpret_cast<uint8_t*>(stMirror.pBaseAddress),
            uLibSize,
            uRelTarget);
        uintptr_t uBackAddr = reinterpret_cast<uintptr_t>(pBack);
        if (uBackAddr >= uLiveBase && (uBackAddr - uLiveBase) <= uRelTarget)
        {
            size_t uCandOff = static_cast<size_t>(uBackAddr - uLiveBase);
            if (this->VerifyInstructionStream(stMirror.vecMemory.data(), uCandOff, uRelTarget))
            {
                uFuncStartOff = uCandOff;
            }
        }
    }

    stRes.bIsMidFunction = (itDirectIndexed == stCache.mapByLiveAddr.end() && uFuncStartOff != uRelTarget);
    stRes.pFunctionEntry = this->ResolveThunk(reinterpret_cast<void*>(uLiveBase + uFuncStartOff));
    stRes.iEntryOffset = stRes.bIsMidFunction
        ? (static_cast<intptr_t>(uFuncStartOff) - static_cast<intptr_t>(uRelTarget))
        : 0;

    std::vector<int> vecFuncNibbles;
    std::vector<int> vecFullTokens;
    size_t uCappedCount = 0;
    std::vector<ZeusRawGlobalHit> vecRawGlobals;

    AnalyzeMirrorFunction(
        this,
        stMirror,
        uFuncStartOff,
        uFuncStartOff,
        true,
        vecFuncNibbles,
        &vecFullTokens,
        &uCappedCount,
        &vecRawGlobals);

    // Primary function Sigil: compiler-invariant Sigil v3 (matching sigil.py v2.0)
    std::vector<int> vecV3Nibbles;
    stRes.strFuncSigil = MakeV3FunctionSigil(this, strLib, stMirror, stRes.pFunctionEntry, vecV3Nibbles);
    if (!stRes.strFuncSigil.empty())
    {
        vecFuncNibbles = std::move(vecV3Nibbles);
    }
    else
    {
        std::vector<int> vecSelectedFuncNibbles;
        stRes.strFuncSigil = SelectUniqueTokenPrefix(vecFullTokens, stRes.pFunctionEntry, vecSelectedFuncNibbles);
        if (!vecSelectedFuncNibbles.empty())
        {
            vecFuncNibbles = std::move(vecSelectedFuncNibbles);
        }
    }

    // Build deduplicated per-global list (picking the strongest anchor per global variable in the function)
    std::unordered_map<uintptr_t, size_t> mapGlobalIdx;
    for (const ZeusRawGlobalHit& stHit : vecRawGlobals)
    {
        std::vector<int> vecVarNibbles;
        bool bUniqueVar = false;
        std::string strVarSigil = BuildVerifiedGlobalSigil(
            vecFullTokens,
            stHit,
            reinterpret_cast<void*>(stHit.uGlobalAddr),
            vecVarNibbles,
            bUniqueVar);

        ZeusGlobalSigilInfo stInfo;
        stInfo.pGlobalAddress = reinterpret_cast<void*>(stHit.uGlobalAddr);
        stInfo.uGlobalRva = static_cast<size_t>(stHit.uGlobalAddr - uLiveBase);
        stInfo.uInstOffsetInFunc = stHit.uInstOffsetInFunc;
        stInfo.iAccessKind = stHit.iAccessKind;
        stInfo.strSigil = std::move(strVarSigil);
        stInfo.vecDistances = std::move(vecVarNibbles);

        auto itExisting = mapGlobalIdx.find(stHit.uGlobalAddr);
        if (itExisting == mapGlobalIdx.end())
        {
            mapGlobalIdx[stHit.uGlobalAddr] = stRes.vecGlobals.size();
            stRes.vecGlobals.push_back(std::move(stInfo));
        }
        else
        {
            ZeusGlobalSigilInfo& stCur = stRes.vecGlobals[itExisting->second];
            if (AccessPriority(stInfo.iAccessKind) > AccessPriority(stCur.iAccessKind))
            {
                stCur = std::move(stInfo);
            }
        }
    }

    // Check optional filter ("var", "global", "#1", or specific global hex RVA/address)
    std::string strTrimFilter = ZeusMemory::TrimPatternWhitespace(strFilter);
    if (!strTrimFilter.empty() && !stRes.vecGlobals.empty())
    {
        std::string strLowFilter = strTrimFilter;
        for (char& ch : strLowFilter)
        {
            if (ch >= 'A' && ch <= 'Z')
            {
                ch = static_cast<char>(ch + ('a' - 'A'));
            }
        }

        const ZeusGlobalSigilInfo* pChosen = nullptr;
        if (strLowFilter == "var" || strLowFilter == "global")
        {
            int iBestPrio = -1;
            for (const ZeusGlobalSigilInfo& stG : stRes.vecGlobals)
            {
                int iPrio = AccessPriority(stG.iAccessKind);
                if (iPrio > iBestPrio)
                {
                    iBestPrio = iPrio;
                    pChosen = &stG;
                }
            }
        }
        else if (strLowFilter[0] == '#' && strLowFilter.size() > 1)
        {
            long lIdx = std::strtol(strLowFilter.c_str() + 1, nullptr, 10);
            if (lIdx >= 1 && static_cast<size_t>(lIdx) <= stRes.vecGlobals.size())
            {
                pChosen = &stRes.vecGlobals[static_cast<size_t>(lIdx - 1)];
            }
        }
        else
        {
            char* pEnd = nullptr;
            errno = 0;
            unsigned long long ullFilter = std::strtoull(strTrimFilter.c_str(), &pEnd, 16);
            if (errno != ERANGE && pEnd != strTrimFilter.c_str() && *pEnd == '\0')
            {
                uintptr_t uFilterVal = static_cast<uintptr_t>(ullFilter);
                for (const ZeusGlobalSigilInfo& stG : stRes.vecGlobals)
                {
                    if (reinterpret_cast<uintptr_t>(stG.pGlobalAddress) == uFilterVal ||
                        stG.uGlobalRva == uFilterVal ||
                        (uFilterVal >= 0x10000000u && (uFilterVal - 0x10000000u) == stG.uGlobalRva))
                    {
                        pChosen = &stG;
                        break;
                    }
                }
            }
        }

        if (pChosen != nullptr)
        {
            stRes.bSuccess = !pChosen->strSigil.empty();
            stRes.bPrimaryIsGlobal = true;
            stRes.pExtractedGlobal = pChosen->pGlobalAddress;
            stRes.strPrimarySigil = pChosen->strSigil;
            stRes.vecPrimaryDistances = pChosen->vecDistances;
            return stRes;
        }
    }

    // Mid-function target: check if the targeted instruction (or CALL -> store pair) directly accesses a global variable
    if (stRes.bIsMidFunction || !bIsDirectEntry)
    {
        size_t uTargetInFunc = uRelTarget - uFuncStartOff;
        int iFirstLen = this->GetInstructionLength(const_cast<unsigned char*>(&stMirror.vecMemory[uRelTarget]));
        size_t uSpan = static_cast<size_t>(std::max(1, iFirstLen));
        uint8_t uFirstOp = stMirror.vecMemory[uRelTarget];
        uint8_t uSecondByte = (uRelTarget + 1 < uLibSize) ? stMirror.vecMemory[uRelTarget + 1] : 0;
        bool bIsIndirectCall = (uFirstOp == 0xFF && ((uSecondByte >> 3) & 7) == 2);

        if (!bIsIndirectCall)
        {
            for (const ZeusRawGlobalHit& stHit : vecRawGlobals)
            {
                bool bDirectHit = (stHit.uInstOffsetInFunc >= uTargetInFunc && stHit.uInstOffsetInFunc < (uTargetInFunc + uSpan)) ||
                    (stHit.iAccessKind == GlobalAccess_WriteCallRet &&
                        stHit.uTriggerOffsetInFunc >= uTargetInFunc && stHit.uTriggerOffsetInFunc < (uTargetInFunc + uSpan));

                if (bDirectHit && (stRes.bIsMidFunction || vecFullTokens.size() <= 3))
                {
                    std::vector<int> vecVarNibbles;
                    bool bUniqueVar = false;
                    std::string strVarSigil = BuildVerifiedGlobalSigil(
                        vecFullTokens,
                        stHit,
                        reinterpret_cast<void*>(stHit.uGlobalAddr),
                        vecVarNibbles,
                        bUniqueVar);

                    std::vector<int> vecMidDummyNibbles;
                    std::vector<int> vecMidTokens;
                    AnalyzeMirrorFunction(this, stMirror, uFuncStartOff, uRelTarget, false, vecMidDummyNibbles, &vecMidTokens, nullptr, nullptr);
                    std::vector<int> vecMidNibbles;
                    stRes.strMidSigil = SelectUniqueTokenPrefix(vecMidTokens, stRes.pFunctionEntry, vecMidNibbles);

                    stRes.bSuccess = !strVarSigil.empty();
                    stRes.bPrimaryIsGlobal = true;
                    stRes.pExtractedGlobal = reinterpret_cast<void*>(stHit.uGlobalAddr);
                    stRes.strPrimarySigil = strVarSigil;
                    stRes.vecPrimaryDistances = std::move(vecVarNibbles);
                    return stRes;
                }
            }
        }

        if (stRes.bIsMidFunction)
        {
            std::vector<int> vecMidDummyNibbles;
            std::vector<int> vecMidTokens;
            AnalyzeMirrorFunction(this, stMirror, uFuncStartOff, uRelTarget, false, vecMidDummyNibbles, &vecMidTokens, nullptr, nullptr);
            std::vector<int> vecMidNibbles;
            stRes.strMidSigil = SelectUniqueTokenPrefix(vecMidTokens, stRes.pFunctionEntry, vecMidNibbles);

            if (!stRes.strMidSigil.empty())
            {
                stRes.bSuccess = true;
                stRes.bPrimaryIsGlobal = false;
                stRes.strPrimarySigil = stRes.strMidSigil;
                stRes.vecPrimaryDistances = std::move(vecMidNibbles);
            }
            else if (!stRes.strFuncSigil.empty())
            {
                stRes.bSuccess = true;
                stRes.bPrimaryIsGlobal = false;
                stRes.strPrimarySigil = stRes.strFuncSigil;
                stRes.vecPrimaryDistances = std::move(vecFuncNibbles);
            }
            return stRes;
        }
    }

    // Standard Function Entry Point
    stRes.bSuccess = !stRes.strFuncSigil.empty();
    stRes.bPrimaryIsGlobal = false;
    stRes.strPrimarySigil = stRes.strFuncSigil;
    stRes.vecPrimaryDistances = std::move(vecFuncNibbles);
    return stRes;
}

#ifdef ZEUS_DEBUG
void ZeusFunctionManager::RunVacuumTest(AMX* hPlugin)
{
    Zeus::ConsoleLog("[ZEUS TEST] 1. Starting Vacuum Hook Test...");

    ZeusFunction* pDummyFunc = new ZeusFunction();
    pDummyFunc->strName = "ZeusDummyTarget";
    pDummyFunc->strReturnType = "integer";
    pDummyFunc->vecArgumentTypes.push_back("integer");
    pDummyFunc->eCallConv = ZeusCall_Cdecl;
    pDummyFunc->pOriginalAddress = reinterpret_cast<void*>(ZeusDummyTarget);

    Zeus::ConsoleLog("[ZEUS TEST] 2. Dummy struct built. Target Base: {}", pDummyFunc->pOriginalAddress);

    // Pass hPlugin safely, and use a callback we know exists in the pawn plugin
    int iHookId = this->CreateHook(hPlugin, pDummyFunc, "Command_RunTest", ZeusHook_Pre);

    if (iHookId <= 0)
    {
        Zeus::ConsoleLog("[ZEUS TEST] 3. CreateHook failed instantly.");
        return;
    }

    Zeus::ConsoleLog("[ZEUS TEST] 4. Hook created successfully! ID: {}", iHookId);
    Zeus::ConsoleLog("[ZEUS TEST] 5. Firing the C++ target directly...");

    // Fire the target. If the CPU survives the E9 jump, it will print step 6.
    cell iResult = ZeusDummyTarget(50);

    Zeus::ConsoleLog("[ZEUS TEST] 7. Vacuum test complete. Final Return: {}", iResult);
}
#endif

// Static member-function thunks assigned to CBaseEntity::m_pfnThink/Touch/Use.
// MSVC calls member pointers via __thiscall (ECX = this, callee-cleaned stack),
// matching __fastcall with an ignored EDX dummy parameter.
// Linux GCC uses the Itanium x86 C++ ABI (cdecl with `this` as arg 0); 16-byte
// alignment keeps bit 0 clear so the ABI does not treat the address as a vtable offset.
#ifdef ZEUS_IS_WINDOWS
static void __fastcall Zeus_EntityThinkThunk(void* pThis, int) noexcept
#else
static __attribute__((noinline, aligned(16))) void __cdecl Zeus_EntityThinkThunk(void* pThis) noexcept
#endif
{
    if (g_pFunctionManager != nullptr)
    {
        g_pFunctionManager->DispatchEntityThink(pThis);
    }
}

#ifdef ZEUS_IS_WINDOWS
static void __fastcall Zeus_EntityTouchThunk(void* pThis, int, void* pOther) noexcept
#else
static __attribute__((noinline, aligned(16))) void __cdecl Zeus_EntityTouchThunk(void* pThis, void* pOther) noexcept
#endif
{
    if (g_pFunctionManager != nullptr)
    {
        g_pFunctionManager->DispatchEntityTouch(pThis, pOther);
    }
}

#ifdef ZEUS_IS_WINDOWS
static void __fastcall Zeus_EntityUseThunk(void* pThis, int, void* pActivator, void* pCaller, int iUseType, float flValue) noexcept
#else
static __attribute__((noinline, aligned(16))) void __cdecl Zeus_EntityUseThunk(void* pThis, void* pActivator, void* pCaller, int iUseType, float flValue) noexcept
#endif
{
    if (g_pFunctionManager != nullptr)
    {
        g_pFunctionManager->DispatchEntityUse(pThis, pActivator, pCaller, iUseType, flValue);
    }
}

// Verifies that pCandidate points precisely to a slot in the engine's edict
// array before any fields inside the edict_t are read.
bool ZeusFunctionManager::IsValidEngineEdictPointer(const edict_t* pCandidate, int* piOutIndex) noexcept
{
    if (piOutIndex != nullptr)
    {
        *piOutIndex = ZeusInvalidEntity;
    }

    if (pCandidate == nullptr || gpGlobals == nullptr || gpGlobals->maxEntities <= 0)
    {
        return false;
    }

    edict_t* pFirst = INDEXENT(0);
    if (pFirst == nullptr)
    {
        return false;
    }

    size_t uStride = sizeof(edict_t);
    if (gpGlobals->maxEntities > 1)
    {
        edict_t* pSecond = INDEXENT(1);
        if (pSecond != nullptr && reinterpret_cast<uintptr_t>(pSecond) > reinterpret_cast<uintptr_t>(pFirst))
        {
            uStride = static_cast<size_t>(reinterpret_cast<uintptr_t>(pSecond) - reinterpret_cast<uintptr_t>(pFirst));
        }
    }

    if (uStride == 0)
    {
        return false;
    }

    uintptr_t uBase = reinterpret_cast<uintptr_t>(pFirst);
    uintptr_t uTarget = reinterpret_cast<uintptr_t>(pCandidate);
    if (uTarget < uBase)
    {
        return false;
    }

    uintptr_t uDiff = uTarget - uBase;
    if ((uDiff % uStride) != 0)
    {
        return false;
    }

    uintptr_t uIndex = uDiff / uStride;
    if (uIndex >= static_cast<uintptr_t>(gpGlobals->maxEntities))
    {
        return false;
    }

    if (piOutIndex != nullptr)
    {
        *piOutIndex = static_cast<int>(uIndex);
    }

    return true;
}

// Resolves an arbitrary CBaseEntity* back to its entity index (including 0
// for worldspawn), cross-checking pev->pContainingEntity and pvPrivateData.
int ZeusFunctionManager::SafePrivateToEntIndex(void* pPrivateData) noexcept
{
    if (pPrivateData == nullptr || gpGlobals == nullptr || gpGlobals->maxEntities <= 0)
    {
        return ZeusInvalidEntity;
    }

    auto itKnown = m_mapPrivateToEdict.find(pPrivateData);
    if (itKnown != m_mapPrivateToEdict.end())
    {
        edict_t* pKnownEdict = itKnown->second;
        int iKnownIdx = ZeusInvalidEntity;
        if (this->IsValidEngineEdictPointer(pKnownEdict, &iKnownIdx) &&
            pKnownEdict->free == 0 &&
            pKnownEdict->pvPrivateData == pPrivateData)
        {
            return iKnownIdx;
        }
    }

    m_TypeConversion.Init();
    size_t uPevOff = m_TypeConversion.GetPevOffset();
    if (uPevOff == 0)
    {
        uPevOff = (g_iPevOffset > 0) ? static_cast<size_t>(g_iPevOffset) : sizeof(void*);
    }

    const void* pPevSlot = reinterpret_cast<const uint8_t*>(pPrivateData) + uPevOff;
    #ifdef ZEUS_IS_WINDOWS
    // On Linux, heap allocations are not tracked by dl_iterate_phdr, so IsAddressMapped is Windows-only here.
    if (!this->IsAddressMapped(const_cast<void*>(pPevSlot), sizeof(void*)))
    {
        return ZeusInvalidEntity;
    }
    #endif

    entvars_t* pPev = *reinterpret_cast<entvars_t* const*>(pPevSlot);
    if (pPev == nullptr)
    {
        return ZeusInvalidEntity;
    }

    edict_t* pEdict = pPev->pContainingEntity;
    int iEntIndex = ZeusInvalidEntity;
    if (!this->IsValidEngineEdictPointer(pEdict, &iEntIndex))
    {
        return ZeusInvalidEntity;
    }

    if (pEdict->free != 0 || &pEdict->v != pPev || pEdict->pvPrivateData != pPrivateData)
    {
        return ZeusInvalidEntity;
    }

    return iEntIndex;
}

// Writes an entity callback slot at iByteOffset. Offsets below 8 bytes are
// rejected to avoid clobbering the CBaseEntity vptr or pev pointer.
bool ZeusFunctionManager::WriteEntityMemberCallback(void* pPrivateData, int iByteOffset, void* pCallbackFn) noexcept
{
    if (pPrivateData == nullptr || iByteOffset < 8 || (iByteOffset & 3) != 0)
    {
        return false;
    }

    uint8_t* pSlot = reinterpret_cast<uint8_t*>(pPrivateData) + iByteOffset;

    #ifdef ZEUS_IS_WINDOWS
    std::memcpy(pSlot, &pCallbackFn, sizeof(void*));
    #else
    // Itanium x86 C++ ABI pointer-to-member-function representation: { callable_ptr, this_adjustment }
    struct ZeusLinuxMemberFuncPtr
    {
        uintptr_t uCallable;
        ptrdiff_t iThisDelta;
    };

    ZeusLinuxMemberFuncPtr stMemberPtr;
    stMemberPtr.uCallable = reinterpret_cast<uintptr_t>(pCallbackFn);
    stMemberPtr.iThisDelta = 0;
    std::memcpy(pSlot, &stMemberPtr, sizeof(stMemberPtr));
    #endif

    return true;
}

// If an entity disables or removes itself from within its own callback, defer
// MF_UnregisterSPForward until the active forward frame returns.
void ZeusFunctionManager::UnregisterEntityForwardSafely(int iForward) noexcept
{
    if (iForward < 0)
    {
        return;
    }

    for (int iActive : m_vecActiveEntityForwards)
    {
        if (iActive == iForward)
        {
            if (std::find(m_vecDeferredFreeForwards.begin(), m_vecDeferredFreeForwards.end(), iForward) == m_vecDeferredFreeForwards.end())
            {
                m_vecDeferredFreeForwards.push_back(iForward);
            }
            return;
        }
    }

    MF_UnregisterSPForward(iForward);
}

void ZeusFunctionManager::FlushDeferredEntityForwards() noexcept
{
    if (m_vecDeferredFreeForwards.empty())
    {
        return;
    }

    for (size_t i = 0; i < m_vecDeferredFreeForwards.size(); )
    {
        int iForward = m_vecDeferredFreeForwards[i];
        bool bStillActive = false;

        for (int iActive : m_vecActiveEntityForwards)
        {
            if (iActive == iForward)
            {
                bStillActive = true;
                break;
            }
        }

        if (!bStillActive)
        {
            MF_UnregisterSPForward(iForward);
            m_vecDeferredFreeForwards.erase(m_vecDeferredFreeForwards.begin() + static_cast<ptrdiff_t>(i));
        }
        else
        {
            ++i;
        }
    }
}

void ZeusFunctionManager::DispatchEntityThink(void* pThis) noexcept
{
    if (pThis == nullptr)
    {
        return;
    }

    auto itPriv = m_mapPrivateToEdict.find(pThis);
    if (itPriv == m_mapPrivateToEdict.end())
    {
        return;
    }

    edict_t* pEdict = itPriv->second;
    auto itRec = m_mapEntityCallbacks.find(pEdict);
    if (itRec == m_mapEntityCallbacks.end())
    {
        return;
    }

    const ZeusEntityCallbackRecord& stRec = itRec->second;
    if (pEdict == nullptr ||
        pEdict->free != 0 ||
        pEdict->pvPrivateData != pThis ||
        pEdict->serialnumber != stRec.iSerialNumber)
    {
        return;
    }

    int iForward = stRec.rgSlots[ZeusEntCallback_Think].iForward;
    int iEntIndex = stRec.iEntIndex;
    if (iForward < 0 || iEntIndex <= 0)
    {
        return;
    }

    m_vecActiveEntityForwards.push_back(iForward);
    MF_ExecuteForward(iForward, static_cast<cell>(iEntIndex));
    m_vecActiveEntityForwards.pop_back();
    this->FlushDeferredEntityForwards();
}

void ZeusFunctionManager::DispatchEntityTouch(void* pThis, void* pOther) noexcept
{
    if (pThis == nullptr)
    {
        return;
    }

    auto itPriv = m_mapPrivateToEdict.find(pThis);
    if (itPriv == m_mapPrivateToEdict.end())
    {
        return;
    }

    edict_t* pEdict = itPriv->second;
    auto itRec = m_mapEntityCallbacks.find(pEdict);
    if (itRec == m_mapEntityCallbacks.end())
    {
        return;
    }

    const ZeusEntityCallbackRecord& stRec = itRec->second;
    if (pEdict == nullptr ||
        pEdict->free != 0 ||
        pEdict->pvPrivateData != pThis ||
        pEdict->serialnumber != stRec.iSerialNumber ||
        (pEdict->v.flags & FL_KILLME) != 0)
    {
        return;
    }

    int iForward = stRec.rgSlots[ZeusEntCallback_Touch].iForward;
    int iEntIndex = stRec.iEntIndex;
    if (iForward < 0 || iEntIndex <= 0)
    {
        return;
    }

    int iOtherIndex = this->SafePrivateToEntIndex(pOther);

    m_vecActiveEntityForwards.push_back(iForward);
    MF_ExecuteForward(iForward, static_cast<cell>(iEntIndex), static_cast<cell>(iOtherIndex));
    m_vecActiveEntityForwards.pop_back();
    this->FlushDeferredEntityForwards();
}

void ZeusFunctionManager::DispatchEntityUse(void* pThis, void* pActivator, void* pCaller, int iUseType, float flValue) noexcept
{
    if (pThis == nullptr)
    {
        return;
    }

    auto itPriv = m_mapPrivateToEdict.find(pThis);
    if (itPriv == m_mapPrivateToEdict.end())
    {
        return;
    }

    edict_t* pEdict = itPriv->second;
    auto itRec = m_mapEntityCallbacks.find(pEdict);
    if (itRec == m_mapEntityCallbacks.end())
    {
        return;
    }

    const ZeusEntityCallbackRecord& stRec = itRec->second;
    if (pEdict == nullptr ||
        pEdict->free != 0 ||
        pEdict->pvPrivateData != pThis ||
        pEdict->serialnumber != stRec.iSerialNumber ||
        (pEdict->v.flags & FL_KILLME) != 0)
    {
        return;
    }

    int iForward = stRec.rgSlots[ZeusEntCallback_Use].iForward;
    int iEntIndex = stRec.iEntIndex;
    if (iForward < 0 || iEntIndex <= 0)
    {
        return;
    }

    int iActivatorIndex = this->SafePrivateToEntIndex(pActivator);
    int iCallerIndex = this->SafePrivateToEntIndex(pCaller);

    // AMXX reads FP_FLOAT arguments from varargs as 32-bit cells (amx_ftoc),
    // not as C-promoted doubles.
    m_vecActiveEntityForwards.push_back(iForward);
    MF_ExecuteForward(
        iForward,
        static_cast<cell>(iEntIndex),
        static_cast<cell>(iActivatorIndex),
        static_cast<cell>(iCallerIndex),
        static_cast<cell>(iUseType),
        amx_ftoc(flValue));
    m_vecActiveEntityForwards.pop_back();
    this->FlushDeferredEntityForwards();
}

bool ZeusFunctionManager::CanUseEntityCallback(ZeusEntityCallbackKind eKind) const
{
    if (!m_bEntityCleanupReady)
    {
        return false;
    }

    switch (eKind)
    {
        case ZeusEntCallback_Think: return m_bCanSetThink;
        case ZeusEntCallback_Touch: return m_bCanSetTouch;
        case ZeusEntCallback_Use:   return m_bCanSetUse;
        default:                    return false;
    }
}

bool ZeusFunctionManager::SetEntityCallback(
    AMX* hPlugin,
    int iEnt,
    ZeusEntityCallbackKind eKind,
    const char* pszCallback,
    bool bDisable,
    float fNextThink)
{
    const char* szNativeName = "Zeus_SetThink";
    const char* szMemberName = "m_pfnThink";
    int iOffset = -1;
    bool bFeatureEnabled = false;
    void* pThunk = nullptr;

    switch (eKind)
    {
        case ZeusEntCallback_Think:
        {
            szNativeName = "Zeus_SetThink";
            szMemberName = "m_pfnThink";
            iOffset = m_iOffsetThink;
            bFeatureEnabled = m_bCanSetThink;
            pThunk = reinterpret_cast<void*>(Zeus_EntityThinkThunk);
            break;
        }
        case ZeusEntCallback_Touch:
        {
            szNativeName = "Zeus_SetTouch";
            szMemberName = "m_pfnTouch";
            iOffset = m_iOffsetTouch;
            bFeatureEnabled = m_bCanSetTouch;
            pThunk = reinterpret_cast<void*>(Zeus_EntityTouchThunk);
            break;
        }
        case ZeusEntCallback_Use:
        {
            szNativeName = "Zeus_SetUse";
            szMemberName = "m_pfnUse";
            iOffset = m_iOffsetUse;
            bFeatureEnabled = m_bCanSetUse;
            pThunk = reinterpret_cast<void*>(Zeus_EntityUseThunk);
            break;
        }
        default:
        {
            return false;
        }
    }

    if (!m_bEntityCleanupReady)
    {
        if (hPlugin != nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "%s is disabled: missing pfnOnFreeEntPrivateData / pfnFreeEntPrivateData gamedata.", szNativeName);
        }
        return false;
    }

    if (!bFeatureEnabled || iOffset < 8)
    {
        if (hPlugin != nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "%s is disabled: missing '%s' pdata offset in CBaseEntity gamedata.", szNativeName, szMemberName);
        }
        return false;
    }

    if (gpGlobals == nullptr || iEnt <= 0 || iEnt >= gpGlobals->maxEntities)
    {
        if (hPlugin != nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "%s: invalid entity index %d.", szNativeName, iEnt);
        }
        return false;
    }

    edict_t* pEdict = INDEXENT2(iEnt);
    if (pEdict == nullptr || pEdict->free != 0 || pEdict->pvPrivateData == nullptr || !this->IsValidEngineEdictPointer(pEdict))
    {
        if (hPlugin != nullptr)
        {
            MF_LogError(hPlugin, AMX_ERR_NATIVE, "%s: entity %d is invalid or has no private data.", szNativeName, iEnt);
        }
        return false;
    }

    // Empty callback strings or NULL_STRING clear the forward, member pointer, and Think timer.
    if (bDisable || pszCallback == nullptr || pszCallback[0] == '\0')
    {
        auto itRec = m_mapEntityCallbacks.find(pEdict);
        if (itRec != m_mapEntityCallbacks.end())
        {
            ZeusEntityForwardSlot& stSlot = itRec->second.rgSlots[eKind];
            if (stSlot.iForward >= 0)
            {
                this->UnregisterEntityForwardSafely(stSlot.iForward);
            }
            stSlot = ZeusEntityForwardSlot();

            bool bAnyRemaining = false;
            for (int k = 0; k < ZeusEntCallback_Count; ++k)
            {
                if (itRec->second.rgSlots[k].iForward >= 0)
                {
                    bAnyRemaining = true;
                    break;
                }
            }

            if (!bAnyRemaining)
            {
                auto itPriv = m_mapPrivateToEdict.find(itRec->second.pPrivateData);
                if (itPriv != m_mapPrivateToEdict.end() && itPriv->second == pEdict)
                {
                    m_mapPrivateToEdict.erase(itPriv);
                }
                m_mapEntityCallbacks.erase(itRec);
            }
        }

        this->WriteEntityMemberCallback(pEdict->pvPrivateData, iOffset, nullptr);

        if (eKind == ZeusEntCallback_Think)
        {
            pEdict->v.nextthink = 0.0f;
        }

        return true;
    }

    if (hPlugin == nullptr || (pEdict->v.flags & FL_KILLME) != 0)
    {
        return false;
    }

    auto itExisting = m_mapEntityCallbacks.find(pEdict);
    if (itExisting != m_mapEntityCallbacks.end())
    {
        ZeusEntityCallbackRecord& stExisting = itExisting->second;
        if (stExisting.pPrivateData != pEdict->pvPrivateData || stExisting.iSerialNumber != pEdict->serialnumber)
        {
            this->ClearEntityCallbacks(pEdict, false);
        }
        else
        {
            // Reuse the existing SP forward when rescheduling the same callback (e.g. a repeating Think).
            const ZeusEntityForwardSlot& stCurSlot = stExisting.rgSlots[eKind];
            if (stCurSlot.iForward >= 0 && stCurSlot.pPlugin == hPlugin && stCurSlot.strCallback == pszCallback)
            {
                this->WriteEntityMemberCallback(pEdict->pvPrivateData, iOffset, pThunk);
                if (eKind == ZeusEntCallback_Think && std::isfinite(fNextThink) && fNextThink > 0.0f)
                {
                    pEdict->v.nextthink = gpGlobals->time + fNextThink;
                }
                return true;
            }
        }
    }

    int iNewForward = -1;
    switch (eKind)
    {
        case ZeusEntCallback_Think:
        {
            iNewForward = MF_RegisterSPForwardByName(hPlugin, pszCallback, FP_CELL, FP_DONE);
            break;
        }
        case ZeusEntCallback_Touch:
        {
            iNewForward = MF_RegisterSPForwardByName(hPlugin, pszCallback, FP_CELL, FP_CELL, FP_DONE);
            break;
        }
        case ZeusEntCallback_Use:
        {
            iNewForward = MF_RegisterSPForwardByName(hPlugin, pszCallback, FP_CELL, FP_CELL, FP_CELL, FP_CELL, FP_FLOAT, FP_DONE);
            break;
        }
        default:
        {
            break;
        }
    }

    if (iNewForward < 0)
    {
        MF_LogError(hPlugin, AMX_ERR_NATIVE, "%s: public function '%s' was not found.", szNativeName, pszCallback);
        return false;
    }

    ZeusEntityCallbackRecord& stRec = m_mapEntityCallbacks[pEdict];
    if (stRec.rgSlots[eKind].iForward >= 0)
    {
        this->UnregisterEntityForwardSafely(stRec.rgSlots[eKind].iForward);
    }

    stRec.pEdict = pEdict;
    stRec.pPrivateData = pEdict->pvPrivateData;
    stRec.iSerialNumber = pEdict->serialnumber;
    stRec.iEntIndex = iEnt;
    stRec.rgSlots[eKind].iForward = iNewForward;
    stRec.rgSlots[eKind].pPlugin = hPlugin;
    stRec.rgSlots[eKind].strCallback = pszCallback;

    m_mapPrivateToEdict[pEdict->pvPrivateData] = pEdict;
    this->WriteEntityMemberCallback(pEdict->pvPrivateData, iOffset, pThunk);

    if (eKind == ZeusEntCallback_Think && std::isfinite(fNextThink) && fNextThink > 0.0f)
    {
        pEdict->v.nextthink = gpGlobals->time + fNextThink;
    }

    return true;
}

// Removes all entity callback entries for pEdict. bResetMemberPointers is kept
// false inside FreeEntPrivateData because engine teardown may already be freeing pvPrivateData.
void ZeusFunctionManager::ClearEntityCallbacks(edict_t* pEdict, bool bResetMemberPointers)
{
    if (pEdict == nullptr)
    {
        return;
    }

    auto itRec = m_mapEntityCallbacks.find(pEdict);
    if (itRec == m_mapEntityCallbacks.end())
    {
        return;
    }

    ZeusEntityCallbackRecord stCopy = itRec->second;

    auto itPriv = m_mapPrivateToEdict.find(stCopy.pPrivateData);
    if (itPriv != m_mapPrivateToEdict.end() && itPriv->second == pEdict)
    {
        m_mapPrivateToEdict.erase(itPriv);
    }

    m_mapEntityCallbacks.erase(itRec);

    if (bResetMemberPointers &&
        this->IsValidEngineEdictPointer(pEdict) &&
        pEdict->free == 0 &&
        pEdict->pvPrivateData != nullptr &&
        pEdict->pvPrivateData == stCopy.pPrivateData &&
        pEdict->serialnumber == stCopy.iSerialNumber)
    {
        if (stCopy.rgSlots[ZeusEntCallback_Think].iForward >= 0 && m_iOffsetThink >= 8)
        {
            this->WriteEntityMemberCallback(pEdict->pvPrivateData, m_iOffsetThink, nullptr);
            pEdict->v.nextthink = 0.0f;
        }
        if (stCopy.rgSlots[ZeusEntCallback_Touch].iForward >= 0 && m_iOffsetTouch >= 8)
        {
            this->WriteEntityMemberCallback(pEdict->pvPrivateData, m_iOffsetTouch, nullptr);
        }
        if (stCopy.rgSlots[ZeusEntCallback_Use].iForward >= 0 && m_iOffsetUse >= 8)
        {
            this->WriteEntityMemberCallback(pEdict->pvPrivateData, m_iOffsetUse, nullptr);
        }
    }

    for (int k = 0; k < ZeusEntCallback_Count; ++k)
    {
        if (stCopy.rgSlots[k].iForward >= 0)
        {
            this->UnregisterEntityForwardSafely(stCopy.rgSlots[k].iForward);
        }
    }
}

void ZeusFunctionManager::ClearAllEntityCallbacks(bool bResetMemberPointers)
{
    while (!m_mapEntityCallbacks.empty())
    {
        edict_t* pEdict = m_mapEntityCallbacks.begin()->first;
        this->ClearEntityCallbacks(pEdict, bResetMemberPointers);
    }

    m_mapPrivateToEdict.clear();
    this->FlushDeferredEntityForwards();
}

// Invoked automatically when the game or engine releases an entity's private data.
void CxxPost_OnFreeEntPrivateData(std::vector<std::uint32_t>& vecArgs, cell cEngineReturn)
{
    (void)cEngineReturn;

    if (vecArgs.empty() || g_pFunctionManager == nullptr)
    {
        return;
    }

    edict_t* pEdict = reinterpret_cast<edict_t*>(static_cast<uintptr_t>(vecArgs[0]));
    if (pEdict != nullptr && g_pFunctionManager->IsValidEngineEdictPointer(pEdict))
    {
        g_pFunctionManager->ClearEntityCallbacks(pEdict, false);
    }
}

// Resolves CBaseEntity::m_pfn* offsets from pdata and disables each callback
// native individually if its gamedata entry is missing or malformed.
void ZeusFunctionManager::RefreshEntityCallbackOffsets(bool bSilent)
{
    m_iOffsetThink = -1;
    m_iOffsetTouch = -1;
    m_iOffsetUse = -1;
    m_bCanSetThink = false;
    m_bCanSetTouch = false;
    m_bCanSetUse = false;

    if (!m_bEntityCleanupReady || g_pPrivateData == nullptr)
    {
        g_bCanUseEntityHooks = false;
        return;
    }

    int iRawThink = g_pPrivateData->ResolvePlatformOffset("CBaseEntity", "m_pfnThink");
    int iRawTouch = g_pPrivateData->ResolvePlatformOffset("CBaseEntity", "m_pfnTouch");
    int iRawUse = g_pPrivateData->ResolvePlatformOffset("CBaseEntity", "m_pfnUse");

    auto ValidateMemberPtrOffset = [&](int iCandidate, const char* szMember) -> int
        {
            if (iCandidate < 0)
            {
                return -1;
            }
            if (iCandidate < 8 || (iCandidate & 3) != 0)
            {
                if (!bSilent)
                {
                    Zeus::AmxxLogEx("Zeus Warning: Invalid CBaseEntity::{} offset ({}); disabling callback.", szMember, iCandidate);
                }
                return -1;
            }
            return iCandidate;
        };

    m_iOffsetThink = ValidateMemberPtrOffset(iRawThink, "m_pfnThink");
    m_iOffsetTouch = ValidateMemberPtrOffset(iRawTouch, "m_pfnTouch");
    m_iOffsetUse = ValidateMemberPtrOffset(iRawUse, "m_pfnUse");

    #ifndef ZEUS_IS_WINDOWS
    // Linux Itanium C++ ABI member function pointers occupy 8 bytes; guard against overlapping offsets.
    if (m_iOffsetThink >= 8 && m_iOffsetTouch >= 8 && std::abs(m_iOffsetThink - m_iOffsetTouch) < 8)
    {
        if (!bSilent)
        {
            Zeus::AmxxLogEx("Zeus Warning: Overlapping Linux offsets for m_pfnThink ({}) and m_pfnTouch ({}); disabling both.", m_iOffsetThink, m_iOffsetTouch);
        }
        m_iOffsetThink = -1;
        m_iOffsetTouch = -1;
    }
    if (m_iOffsetThink >= 8 && m_iOffsetUse >= 8 && std::abs(m_iOffsetThink - m_iOffsetUse) < 8)
    {
        if (!bSilent)
        {
            Zeus::AmxxLogEx("Zeus Warning: Overlapping Linux offsets for m_pfnThink ({}) and m_pfnUse ({}); disabling both.", m_iOffsetThink, m_iOffsetUse);
        }
        m_iOffsetThink = -1;
        m_iOffsetUse = -1;
    }
    if (m_iOffsetTouch >= 8 && m_iOffsetUse >= 8 && std::abs(m_iOffsetTouch - m_iOffsetUse) < 8)
    {
        if (!bSilent)
        {
            Zeus::AmxxLogEx("Zeus Warning: Overlapping Linux offsets for m_pfnTouch ({}) and m_pfnUse ({}); disabling both.", m_iOffsetTouch, m_iOffsetUse);
        }
        m_iOffsetTouch = -1;
        m_iOffsetUse = -1;
    }
    #endif

    m_bCanSetThink = (m_iOffsetThink >= 8);
    m_bCanSetTouch = (m_iOffsetTouch >= 8);
    m_bCanSetUse = (m_iOffsetUse >= 8);
    g_bCanUseEntityHooks = (m_bCanSetThink || m_bCanSetTouch || m_bCanSetUse);

    if (!bSilent)
    {
        if (!m_bCanSetThink)
        {
            Zeus::ConsoleLog("Zeus Notice: CBaseEntity::m_pfnThink pdata gamedata missing; Zeus_SetThink disabled.");
        }
        if (!m_bCanSetTouch)
        {
            Zeus::ConsoleLog("Zeus Notice: CBaseEntity::m_pfnTouch pdata gamedata missing; Zeus_SetTouch disabled.");
        }
        if (!m_bCanSetUse)
        {
            Zeus::ConsoleLog("Zeus Notice: CBaseEntity::m_pfnUse pdata gamedata missing; Zeus_SetUse disabled.");
        }
    }
}

// Arms the post-hook on pfnOnFreeEntPrivateData / pfnFreeEntPrivateData so stale
// entity callbacks are always purged before an edict slot can be recycled.
void ZeusFunctionManager::InitializeNativeEntityCleanup(bool bSilent)
{
    if (m_iEntityCleanupHookId > 0)
    {
        auto itExisting = m_mapHooks.find(m_iEntityCleanupHookId);
        if (itExisting != m_mapHooks.end() && itExisting->second != nullptr && itExisting->second->bIsActive)
        {
            itExisting->second->pfnCxxPostCallback = CxxPost_OnFreeEntPrivateData;
            m_bEntityCleanupReady = true;
            this->RefreshEntityCallbackOffsets(bSilent);
            return;
        }
    }

    m_iEntityCleanupHookId = 0;
    m_bEntityCleanupReady = false;

    ZeusFunction* pFunc = this->GetFunctionHandle("pfnOnFreeEntPrivateData", "");
    if (pFunc == nullptr || pFunc->pOriginalAddress == nullptr)
    {
        pFunc = this->GetFunctionHandle("pfnFreeEntPrivateData", "");
    }

    if (pFunc != nullptr && pFunc->pOriginalAddress != nullptr)
    {
        // Guarantee the single edict_t* stack parameter is captured even if omitted in the JSON file.
        if (pFunc->vecArgumentTypes.empty())
        {
            pFunc->vecArgumentTypes.push_back("void*");
            pFunc->vecArgumentArrays.push_back(ZeusArraySpec());
            pFunc->vecStackOffsets.push_back(0);
        }

        int iHookId = this->CreateHook(nullptr, pFunc, "", ZeusHook_Post, CxxPost_OnFreeEntPrivateData);
        if (iHookId > 0)
        {
            auto itHook = m_mapHooks.find(iHookId);
            if (itHook != m_mapHooks.end() && itHook->second != nullptr && itHook->second->bIsActive)
            {
                itHook->second->pfnCxxPostCallback = CxxPost_OnFreeEntPrivateData;
                m_iEntityCleanupHookId = iHookId;
                m_bEntityCleanupReady = true;

                if (!bSilent)
                {
                    Zeus::ConsoleLog("Zeus: Native entity cleanup hooked ({}).", pFunc->strName);
                }

                this->RefreshEntityCallbackOffsets(bSilent);
                return;
            }
        }
    }

    g_bCanUseEntityHooks = false;
    m_bCanSetThink = false;
    m_bCanSetTouch = false;
    m_bCanSetUse = false;

    if (!bSilent)
    {
        Zeus::ConsoleLog("Zeus Warning: pfnOnFreeEntPrivateData / pfnFreeEntPrivateData gamedata missing or invalid.");
        Zeus::ConsoleLog("Zeus_SetThink, Zeus_SetTouch, and Zeus_SetUse are disabled.");
    }
}