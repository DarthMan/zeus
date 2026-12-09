#include "amxxsdk/amxxmodule.h"
#include "utils/ZeusLogger.h"
#include "utils/ZeusPath.h"
#include "utils/ZeusTypeParser.h"
#include "utils/ZeusFunctionManager.h"
#include "utils/ZeusStructManager.h"
#include "utils/ZeusEnvironment.h"
#include "utils/ZeusPrivateData.h"
#include "utils/ZeusTraceManager.h"
#include "utils/ZeusTraceHull.h"
#include "utils/ZeusPatcher.h"
#include "utils/ZeusPlatform.h"
#include "utils/ZeusNatives.h"
#ifndef ZEUS_IS_WINDOWS
#include <cerrno> // Required for 'errno' and 'ERANGE'
#endif

// Define the globals
ZeusTypeParser* g_pTypeParser = ZeusTypeParser::ZeusNullParser;
ZeusFunctionManager* g_pFunctionManager = ZeusFunctionManager::ZeusNullFunction;
extern ZeusStructManager* g_pStructManager;
extern ZeusEngineFlavor g_eEngineFlavor;
ZeusPrivateData* g_pPrivateData = nullptr;
std::string g_strEngineName{ };
uint8 g_iMaxPlayers{ };
int g_iZeusSpoofedSlots = -1;
int g_iZeusSpoofedDeathmatch = -1;
std::string g_strLogDir{ };
std::string g_strBaseDir{ };
std::vector<std::string> g_vecEntityClassNames{ };

bool g_bIsZeusActive = false;
static bool g_bExtraFunctionsLoaded = false;

static bool IsValidEntityExport(const char* pszExportName)
{
    if (pszExportName == nullptr || pszExportName[0] == '\0')
    {
        return false;
    }
    if (pszExportName[0] == '?' || pszExportName[0] == '_')
    {
        return false;
    }

    static const char* rgSzIgnoredExports[] =
    {
        "GiveFnptrsToDll", "GetEntityAPI", "GetEntityAPI2",
        "GetNewDllFunctions", "Server_GetBlendingInterface",
        "Meta_Init", "Meta_Query", "Meta_Attach", "Meta_Detach"
    };

    for (const char* szIgnored : rgSzIgnoredExports)
    {
        if (strcmp(pszExportName, szIgnored) == 0)
        {
            return false;
        }
    }
    return true;
}

void ExtractEntityClassNames()
{
    g_vecEntityClassNames.clear();

    #ifdef ZEUS_IS_WINDOWS
    void* pBaseAddress = nullptr;
    size_t uModuleSize = 0;

    if (g_pFunctionManager == nullptr || !g_pFunctionManager->GetLibraryInfo("mod", pBaseAddress, uModuleSize) || pBaseAddress == nullptr)
    {
        return;
    }

    BYTE* pBaseBytes = reinterpret_cast<BYTE*>(pBaseAddress);
    PIMAGE_DOS_HEADER pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(pBaseBytes);
    if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        return;
    }

    PIMAGE_NT_HEADERS pNtHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(pBaseBytes + pDosHeader->e_lfanew);
    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE)
    {
        return;
    }

    IMAGE_DATA_DIRECTORY stExportDirData = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (stExportDirData.VirtualAddress == 0)
    {
        return;
    }

    PIMAGE_EXPORT_DIRECTORY pExportDir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(pBaseBytes + stExportDirData.VirtualAddress);
    DWORD* pdwNameRvas = reinterpret_cast<DWORD*>(pBaseBytes + pExportDir->AddressOfNames);

    for (DWORD dwIndex = 0; dwIndex < pExportDir->NumberOfNames; ++dwIndex)
    {
        const char* pszFuncName = reinterpret_cast<const char*>(pBaseBytes + pdwNameRvas[dwIndex]);
        if (IsValidEntityExport(pszFuncName))
        {
            g_vecEntityClassNames.push_back(pszFuncName);
        }
    }
    #else
    if (g_strZeusModDll.empty())
    {
        return;
    }

    FILE* pBinaryFile = fopen(g_strZeusModDll.c_str(), "rb");
    if (pBinaryFile == nullptr)
    {
        return;
    }

    Elf32_Ehdr stElfHeader;
    if (fread(&stElfHeader, sizeof(Elf32_Ehdr), 1, pBinaryFile) != 1 || memcmp(stElfHeader.e_ident, ELFMAG, SELFMAG) != 0)
    {
        fclose(pBinaryFile);
        return;
    }

    std::vector<Elf32_Shdr> vecSectionHeaders(stElfHeader.e_shnum);
    fseek(pBinaryFile, stElfHeader.e_shoff, SEEK_SET);
    if (fread(vecSectionHeaders.data(), sizeof(Elf32_Shdr), stElfHeader.e_shnum, pBinaryFile) != stElfHeader.e_shnum)
    {
        fclose(pBinaryFile);
        return;
    }

    for (int iSecIdx = 0; iSecIdx < stElfHeader.e_shnum; ++iSecIdx)
    {
        if (vecSectionHeaders[iSecIdx].sh_type != SHT_DYNSYM)
        {
            continue;
        }

        const Elf32_Shdr& stSymSection = vecSectionHeaders[iSecIdx];
        const Elf32_Shdr& stStrSection = vecSectionHeaders[stSymSection.sh_link];

        std::vector<char> vecStrTab(stStrSection.sh_size);
        fseek(pBinaryFile, stStrSection.sh_offset, SEEK_SET);
        fread(vecStrTab.data(), 1, stStrSection.sh_size, pBinaryFile);

        size_t uSymCount = stSymSection.sh_size / sizeof(Elf32_Sym);
        std::vector<Elf32_Sym> vecSymbols(uSymCount);
        fseek(pBinaryFile, stSymSection.sh_offset, SEEK_SET);
        fread(vecSymbols.data(), sizeof(Elf32_Sym), uSymCount, pBinaryFile);

        for (size_t iSymIdx = 0; iSymIdx < uSymCount; ++iSymIdx)
        {
            const Elf32_Sym& stSymEntry = vecSymbols[iSymIdx];
            if (ELF32_ST_TYPE(stSymEntry.st_info) == STT_FUNC &&
                ELF32_ST_BIND(stSymEntry.st_info) == STB_GLOBAL &&
                stSymEntry.st_shndx != SHN_UNDEF &&
                stSymEntry.st_name < vecStrTab.size())
            {
                const char* pszFuncName = &vecStrTab[stSymEntry.st_name];
                if (IsValidEntityExport(pszFuncName))
                {
                    g_vecEntityClassNames.push_back(pszFuncName);
                }
            }
        }
    }
    fclose(pBinaryFile);
    #endif
}

static bool ZeusParseHex(const std::string& strInput, uintptr_t& uOutValue)
{
    #ifdef ZEUS_IS_WINDOWS
    try
    {
        uOutValue = static_cast<uintptr_t>(std::stoull(strInput, nullptr, 16));
        return true;
    }
    catch (...)
    {
        return false;
    }
    #else
    // Linux method: Use strtoull with strict validation
    if (strInput.empty())
    {
        return false;
    }

    char* pEnd = nullptr;

    // Reset errno before the call to ensure we don't read a previous error
    errno = 0;

    unsigned long long ullResult = std::strtoull(strInput.c_str(), &pEnd, 16);

    // 1. Check if the value was too large (out of range)
    if (errno == ERANGE)
    {
        return false;
    }

    // 2. Check if no conversion could be performed (e.g., input was "ZZZ")
    if (pEnd == strInput.c_str())
    {
        return false;
    }

    // 3. Check if there is trailing garbage (e.g., "0x1A4XYZ")
    if (pEnd != nullptr && *pEnd != '\0')
    {
        return false;
    }

    uOutValue = static_cast<uintptr_t>(ullResult);
    return true;
    #endif
}

static void LoadStructs()
{
    g_pStructManager = ZeusStructManager::Create();

    if (!g_pStructManager->LoadStructDefinitions(g_strBaseDir))
    {
        Zeus::AmxxLogEx("Zeus Warning: No struct members were loaded.");

        ZeusStructManager::Destroy(g_pStructManager);
    }
}

static void LoadPdataMembers()
{
    g_pPrivateData = ZeusPrivateData::Create(g_pTypeParser, g_pFunctionManager);

    g_pPrivateData->LoadPrivateDataOffsets(g_strZeusModName);
}

void InitializePaths()
{
    // 1. Establish the Mod Identity immediately from the OS Command Line
    g_strZeusModName = GetZeusModName();

    // 2. Resolve the Base Gamedata Path
    g_strLogDir = GetZeusLogDir();
    if (g_strLogDir.empty())
    {
        Zeus::ConsoleLog("Critical Failure: Zeus logs directory not found.");
        return;
    }

    g_strBaseDir = GetZeusBaseDir();

    if (g_strBaseDir.empty())
    {
        Zeus::AmxxLogEx("Critical Failure: Zeus gamedata directory not found. The King cannot rule an empty throne.");
        return;
    }

    // 3. Parse the Config
    ZeusReadConfigIni(g_strBaseDir, "maxplayers");

    Zeus::AmxxLogEx("Zeus is awakening for mod: {} and awaits metamod initialization.", g_strZeusModName);
}

#ifdef ZEUS_IS_WINDOWS
// Windows Native Entry Point
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ulReasonForCall, LPVOID lpReserved)
{
    // A static guard persists across thread calls. 
    // It ensures our patcher only ever runs exactly ONE time.
    static bool bHasInitialized = false;

    switch (ulReasonForCall)
    {
        case DLL_PROCESS_ATTACH:
        {
            // 1. Disable thread library calls for optimization
            DisableThreadLibraryCalls(hModule);

            // 2. The Execution Guard
            if (!bHasInitialized)
            {
                bHasInitialized = true; // Lock the gate forever

                InitializePaths(); // Initialize the paths
            }

            break;
        }
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DETACH:
        {
            // We strictly ignore all of these. Do absolutely nothing.
            break;
        }
    }

    return TRUE;
}
#else
// Linux Native Entry Point
// The constructor attribute tells GCC to run this the moment the .so is mapped into memory
__attribute__((constructor)) static void ZeusLibraryLoad()
{
    InitializePaths();
}
#endif

void OnAmxxAttach(void)
{
    // Native Integration
    // This calls the logic inside ZeusNatives.cpp

    if (g_bIsZeusActive)
    {
        ZeusRegisterNatives();

        Zeus::AmxxLogEx("Zeus is fully attached and natives are registered.");
    }
}

static void ShutdownZeus()
{
    bool bWasInitialized = g_bIsZeusActive ||
        g_pFunctionManager != ZeusFunctionManager::ZeusNullFunction ||
        g_pTypeParser != ZeusTypeParser::ZeusNullParser ||
        g_pStructManager != nullptr ||
        g_pPrivateData != nullptr ||
        g_pTraceManager != nullptr;

    g_bIsZeusActive = false;
    g_bExtraFunctionsLoaded = false;

    // Graceful shutdown in reverse order
    if (g_pFunctionManager != ZeusFunctionManager::ZeusNullFunction)
    {
        g_pFunctionManager->ClearAllEntityCallbacks(false);
        g_pFunctionManager->ClearAllHooks();
    }

    ZeusFunctionManager::Remove(g_pFunctionManager);
    ZeusTypeParser::Remove(g_pTypeParser);

    ZeusStructManager::Destroy(g_pStructManager);
    ZeusPrivateData::Delete(g_pPrivateData);
    ZeusTraceManager::Destroy(g_pTraceManager);
    ZeusTraceHull::ResetHullBoundsCache();

    if (bWasInitialized)
    {
        Zeus::AmxxLogEx("Zeus has departed from the engine.");
    }
}

void OnAmxxDetach(void)
{
    ShutdownZeus();
}

void OnMetaDetach(void)
{
    ShutdownZeus();
}

void OnPluginsLoaded(void)
{
    if (g_bIsZeusActive && g_pFunctionManager != nullptr)
    {
        if (!g_bExtraFunctionsLoaded)
        {
            g_bExtraFunctionsLoaded = true;

            bool bExtraFuncs = g_pFunctionManager->LoadExtraFunctions(g_strBaseDir);
            bool bExtraVars = g_pFunctionManager->LoadExtraVariables(g_strBaseDir);

            if (bExtraFuncs || bExtraVars)
            {
                Zeus::AmxxLogEx("Zeus Function Manager loaded Metamod and AMXX module definitions.");
            }
        }

        // Re-arm entity cleanup before plugins invoke plugin_precache on a new or restarted map.
        g_pFunctionManager->InitializeNativeEntityCleanup(true);
    }
}

void OnPluginsUnloading(void)
{
    // Restore modified m_pfn* fields and release entity forwards before scripts unload.
    if (g_bIsZeusActive && g_pFunctionManager != ZeusFunctionManager::ZeusNullFunction)
    {
        g_pFunctionManager->ClearAllEntityCallbacks(true);
    }
}

void CommandZeus(void)
{
    if (!g_bIsZeusActive)
    {
        return;
    }

    static std::string s_strLastSearchSigil = "";
    static std::string s_strLastSearchLibrary = "mod";
    int iArgc = CMD_ARGC();

    if (iArgc < 2)
    {
        Zeus::ConsoleLog("Usage: zeus <command>");
        Zeus::ConsoleLog(" Commands:");
        Zeus::ConsoleLog("   version    - Display some informations about the module and where to get a support.");
        Zeus::ConsoleLog("   game       - Display the name of the mod.");
        Zeus::ConsoleLog("   engine     - Display the name of the engine.");
        Zeus::ConsoleLog("   basecount  - Display the total amount of known CBaseEntity pointers that Zeus found.");
        Zeus::ConsoleLog("   sigilscan  - Generate function, mid-function, or global variable sigil.");
        Zeus::ConsoleLog("   sigscan    - Generate unique byte signature from address.");
        Zeus::ConsoleLog("   search     - Validate Signature/Sigil uniqueness.");
        Zeus::ConsoleLog("   reload     - Hot-reload new JSON database files.");
        return;
    }

    const char* pszCmd = CMD_ARGV(1);

    if (!strcasecmp(pszCmd, "version"))
    {
        Zeus::ConsoleLog("{}           : v{}", Plugin_info.name, ZEUS_VERSION);
        Zeus::ConsoleLog("Build ID     : {}", ZEUS_BUILD_ID);
        Zeus::ConsoleLog("Support      : {}", Plugin_info.url);
        Zeus::ConsoleLog("Author       : {}", Plugin_info.author);
        Zeus::ConsoleLog("Compiled on  : {}", ZEUS_BUILD_TIME);
        return;
    }
    else if (!strcasecmp(pszCmd, "game"))
    {
        Zeus::ConsoleLog("ModName      : {}", g_strZeusModName);
        Zeus::ConsoleLog("Gamedll      : {}", g_strZeusModDll);
        return;
    }
    else if (!strcasecmp(pszCmd, "engine"))
    {
        Zeus::ConsoleLog("Engine       : {}", g_strEngineName);
        return;
    }
    else if (!strcasecmp(pszCmd, "basecount"))
    {
        size_t uCount = (g_pFunctionManager != nullptr) ? g_pFunctionManager->GetEntityClassCount() : 0;
        Zeus::ConsoleLog("CBase count  : {}", uCount);
        return;
    }
    else if (!strcasecmp(pszCmd, "sigilscan") || !strcasecmp(pszCmd, "sigscan"))
    {
        bool bIsSigscan = !strcasecmp(pszCmd, "sigscan");

        if (iArgc < 3)
        {
            Zeus::ConsoleLog("Usage: zeus {} [library] <hex_address_or_offset> [var|#index|<global_rva>]", bIsSigscan ? "sigscan" : "sigilscan");
            return;
        }

        std::string strArgument2 = CMD_ARGV(2);
        std::string strLibrary = "";
        std::string strHexInput = "";
        std::string strVarFilter = "";

        void* pTestLibBase = nullptr;
        size_t uTestLibSize = 0;
        bool bArg2IsLib = (iArgc >= 4 && g_pFunctionManager != nullptr &&
            g_pFunctionManager->GetLibraryInfo(strArgument2, pTestLibBase, uTestLibSize));

        if (bArg2IsLib || iArgc >= 4)
        {
            if (bArg2IsLib)
            {
                strLibrary = strArgument2;
                strHexInput = CMD_ARGV(3);
                if (iArgc >= 5)
                {
                    strVarFilter = CMD_ARGV(4);
                }
            }
            else
            {
                uintptr_t uCheckArg2 = 0;
                if (ZeusParseHex(strArgument2, uCheckArg2))
                {
                    strHexInput = strArgument2;
                    strVarFilter = CMD_ARGV(3);
                }
                else
                {
                    strLibrary = strArgument2;
                    strHexInput = CMD_ARGV(3);
                    if (iArgc >= 5)
                    {
                        strVarFilter = CMD_ARGV(4);
                    }
                }
            }
        }
        else
        {
            strHexInput = strArgument2;
        }

        if (strHexInput.empty())
        {
            Zeus::ConsoleLog("Zeus Error: Missing address or offset.");
            return;
        }

        void* pTargetAddress = nullptr;
        void* pBase = nullptr;
        size_t uSize = 0;
        uintptr_t uParsed = 0;

        // Use our cross-platform helper instead of raw try-catch
        if (!ZeusParseHex(strHexInput, uParsed))
        {
            Zeus::ConsoleLog("Error: Invalid hexadecimal format for '{}'.", strHexInput);
            return;
        }

        if (!strLibrary.empty())
        {
            if (g_pFunctionManager != nullptr && g_pFunctionManager->GetLibraryInfo(strLibrary, pBase, uSize))
            {
                g_pFunctionManager->CaptureLibraryMirror(strLibrary);
                uintptr_t uLiveBase = reinterpret_cast<uintptr_t>(pBase);

                if (uParsed < uSize)
                {
                    pTargetAddress = reinterpret_cast<void*>(uLiveBase + uParsed);
                }
                else if (uParsed >= uLiveBase && uParsed < (uLiveBase + uSize))
                {
                    pTargetAddress = reinterpret_cast<void*>(uParsed);
                }
                else if (uParsed >= 0x10000000u && (uParsed - 0x10000000u) < uSize)
                {
                    // Auto-rebase default IDA Windows PE ImageBase (0x10000000) when DLL is relocated
                    pTargetAddress = reinterpret_cast<void*>(uLiveBase + (uParsed - 0x10000000u));
                }
                else
                {
                    pTargetAddress = reinterpret_cast<void*>(uParsed);
                }
            }
            else
            {
                Zeus::ConsoleLog("Error: Could not resolve base address for library '{}'.", strLibrary);
                return;
            }
        }
        else
        {
            pTargetAddress = reinterpret_cast<void*>(uParsed);
            if (g_pFunctionManager != nullptr)
            {
                for (const char* szCandLib : { "mod", "engine", "metamod", "amxx" })
                {
                    void* pCandBase = nullptr;
                    size_t uCandSize = 0;
                    if (g_pFunctionManager->GetLibraryInfo(szCandLib, pCandBase, uCandSize) && pCandBase != nullptr)
                    {
                        uintptr_t uB = reinterpret_cast<uintptr_t>(pCandBase);
                        if (uParsed >= uB && uParsed < (uB + uCandSize))
                        {
                            strLibrary = szCandLib;
                            pBase = pCandBase;
                            uSize = uCandSize;
                            g_pFunctionManager->CaptureLibraryMirror(strLibrary);
                            break;
                        }
                    }
                }
            }
        }

        if (g_pFunctionManager != nullptr && pTargetAddress != nullptr)
        {
            auto EscapeForJson = [](const std::string& strIn) -> std::string
                {
                    std::string strOut;
                    strOut.reserve(strIn.size());
                    for (char c : strIn)
                    {
                        if (c == '\\')
                        {
                            strOut += "\\\\";
                        }
                        else
                        {
                            strOut += c;
                        }
                    }
                    return strOut;
                };

            auto DescribeAccessKind = [](int iKind) -> const char*
                {
                    switch (iKind)
                    {
                        case 1:  return "call->write";
                        case 2:  return "write imm";
                        case 3:  return "write";
                        case 4:  return "read";
                        case 5:  return "address";
                        default: return "operand";
                    }
                };

            if (bIsSigscan)
            {
                if (pBase == nullptr || uSize == 0)
                {
                    Zeus::ConsoleLog("Zeus Error: Library bounds required for sigscan. Specify library (e.g. 'zeus sigscan mod 0x...').");
                    return;
                }

                std::string strJsonSig = "";
                std::string strIdaSig = g_pFunctionManager->GenerateUniqueSignature(pTargetAddress, pBase, uSize, strJsonSig);

                if (strIdaSig.empty() || strJsonSig.empty() || strIdaSig.find("FAILURE_") == 0)
                {
                    Zeus::ConsoleLog("Zeus Error: Could not generate a unique signature.");
                }
                else
                {
                    ZeusSigilScanResult stInfo = g_pFunctionManager->AnalyzeSigilTarget(strLibrary, pTargetAddress);

                    Zeus::ConsoleLog("########## ZEUS SIGNATURE ##########");
                    if (stInfo.bIsMidFunction && stInfo.pFunctionEntry != nullptr)
                    {
                        Zeus::ConsoleLog("Match   : {:p}", pTargetAddress);
                        Zeus::ConsoleLog("Function: {:p} (Offset: {})", stInfo.pFunctionEntry, stInfo.iEntryOffset);
                    }
                    else
                    {
                        Zeus::ConsoleLog("Function: {:p}", pTargetAddress);
                    }
                    Zeus::ConsoleLog("IDA Sig : {}", strIdaSig);
                    Zeus::ConsoleLog("JSON Sig: {}", strJsonSig);
                    Zeus::ConsoleLog("####################################");

                    s_strLastSearchSigil = strJsonSig;
                    s_strLastSearchLibrary = strLibrary.empty() ? "mod" : strLibrary;
                    g_pFunctionManager->CopyToClipboard(strJsonSig);
                    Zeus::ConsoleLog("-> JSON Signature copied to clipboard. Run 'zeus search' to validate uniqueness.");
                }
            }
            else
            {
                std::string strEffectiveLib = strLibrary.empty() ? "mod" : strLibrary;
                ZeusSigilScanResult stScan = g_pFunctionManager->AnalyzeSigilTarget(strEffectiveLib, pTargetAddress, strVarFilter);

                if (!stScan.bSuccess || stScan.strPrimarySigil.empty())
                {
                    Zeus::ConsoleLog("Zeus Error: Could not generate a valid Sigil at {:p}.", pTargetAddress);
                    return;
                }

                std::string strEscapedPrimary = EscapeForJson(stScan.strPrimarySigil);
                std::string strMapOutput = "Map values {";
                for (size_t i = 0; i < stScan.vecPrimaryDistances.size(); i++)
                {
                    strMapOutput += std::to_string(stScan.vecPrimaryDistances[i]);
                    if (i + 1 < stScan.vecPrimaryDistances.size())
                    {
                        strMapOutput += ", ";
                    }
                }
                strMapOutput += "}";

                if (stScan.bPrimaryIsGlobal)
                {
                    size_t uGlobalRva = (pBase != nullptr && stScan.pExtractedGlobal != nullptr)
                        ? (reinterpret_cast<uintptr_t>(stScan.pExtractedGlobal) - reinterpret_cast<uintptr_t>(pBase))
                        : 0;

                    Zeus::ConsoleLog("########## ZEUS Sigil (Global Variable) ##########");
                    Zeus::ConsoleLog("Global  : {:p} (RVA 0x{:X})", stScan.pExtractedGlobal, uGlobalRva);
                    if (stScan.bIsDataTarget && stScan.pFunctionEntry != nullptr)
                    {
                        Zeus::ConsoleLog("XREF Fn : {:p}", stScan.pFunctionEntry);
                    }
                    else if (stScan.pFunctionEntry != nullptr)
                    {
                        Zeus::ConsoleLog("Location: {:p} (Function {:p})", pTargetAddress, stScan.pFunctionEntry);
                    }
                    Zeus::ConsoleLog("Sigil: \"{}\"", strEscapedPrimary);
                    Zeus::ConsoleLog("{}", strMapOutput);
                    Zeus::ConsoleLog("##################################################");
                }
                else if (stScan.bIsMidFunction)
                {
                    Zeus::ConsoleLog("########## ZEUS Sigil (Mid-Function) ##########");
                    Zeus::ConsoleLog("Match   : {:p}", pTargetAddress);
                    Zeus::ConsoleLog("Function: {:p} (Entry offset: {})", stScan.pFunctionEntry, stScan.iEntryOffset);
                    Zeus::ConsoleLog("Sigil: \"{}\"", strEscapedPrimary);
                    Zeus::ConsoleLog("{}", strMapOutput);
                    Zeus::ConsoleLog("###############################################");
                }
                else
                {
                    Zeus::ConsoleLog("########## ZEUS Sigil ##########");
                    Zeus::ConsoleLog("Function: {:p}", pTargetAddress);
                    Zeus::ConsoleLog("Sigil: \"{}\"", strEscapedPrimary);
                    Zeus::ConsoleLog("{}", strMapOutput);
                    if (!stScan.vecGlobals.empty())
                    {
                        Zeus::ConsoleLog("--- Global Variable Sigils ---");
                        for (size_t g = 0; g < stScan.vecGlobals.size(); g++)
                        {
                            const ZeusGlobalSigilInfo& stG = stScan.vecGlobals[g];
                            Zeus::ConsoleLog(
                                "[{}] {:p} (RVA 0x{:X} @ +0x{:X}, {}): \"{}\"",
                                g + 1,
                                stG.pGlobalAddress,
                                stG.uGlobalRva,
                                stG.uInstOffsetInFunc,
                                DescribeAccessKind(stG.iAccessKind),
                                EscapeForJson(stG.strSigil));
                        }
                    }
                    Zeus::ConsoleLog("##################################");
                }

                s_strLastSearchSigil = stScan.strPrimarySigil;
                s_strLastSearchLibrary = strEffectiveLib;
                g_pFunctionManager->CopyToClipboard(strEscapedPrimary);
                Zeus::ConsoleLog("-> Sigil copied to clipboard. Run 'zeus search' to validate uniqueness.");
            }
        }
    }
    else if (!strcasecmp(pszCmd, "search"))
    {
        std::string strSigil = "";
        std::string strLibrary = s_strLastSearchLibrary;

        if (iArgc == 2)
        {
            if (s_strLastSearchSigil.empty())
            {
                Zeus::ConsoleLog("Error: No string in buffer.");
                return;
            }
            strSigil = s_strLastSearchSigil;
            Zeus::ConsoleLog("Validating buffered string in '{}'...", strLibrary);
        }
        else
        {
            std::string strArgument2 = CMD_ARGV(2);
            void* pTestBase = nullptr;
            size_t uTestSize = 0;

            if (g_pFunctionManager != nullptr && g_pFunctionManager->GetLibraryInfo(strArgument2, pTestBase, uTestSize))
            {
                strLibrary = strArgument2;

                if (iArgc >= 4)
                {
                    strSigil = CMD_ARGV(3);
                }
            }
            else
            {
                strSigil = strArgument2;

                if (iArgc >= 4)
                {
                    strLibrary = CMD_ARGV(3);
                }
            }

            if (!strSigil.empty())
            {
                size_t uLast = strSigil.find_last_not_of(" \n\r\t\"");
                if (uLast != std::string::npos)
                {
                    strSigil.erase(uLast + 1);
                    strSigil.erase(0, strSigil.find_first_not_of(" \n\r\t\""));
                }
                else
                {
                    strSigil.clear();
                }
            }
        }

        if (g_pFunctionManager != nullptr)
        {
            std::vector<void*> vecResults;
            bool bIsSignature = (strSigil.find("\\x") != std::string::npos ||
                strSigil.find("\\X") != std::string::npos ||
                strSigil.find('?') != std::string::npos ||
                strSigil.find(' ') != std::string::npos);

            if (bIsSignature)
            {
                vecResults = g_pFunctionManager->FindAllSignatures(strLibrary, strSigil);
            }
            else
            {
                vecResults = g_pFunctionManager->FindAllSigils(strLibrary, strSigil);
            }

            bool bIsGlobalSigil = (!bIsSignature && g_pFunctionManager->IsGlobalVarSigil(strSigil));

            if (vecResults.empty())
            {
                Zeus::ConsoleLog("[Validator] Failure: No match found in library '{}'.", strLibrary);
            }
            else if (vecResults.size() == 1)
            {
                Zeus::ConsoleLog("[Validator] SUCCESS: PERFECT UNIQUE MATCH!");
                if (bIsSignature)
                {
                    void* pResolved = g_pFunctionManager->ResolveSigilTarget(strLibrary, strSigil);
                    Zeus::ConsoleLog("-> Signature matched at: {:p}", vecResults[0]);
                    if (pResolved != nullptr && pResolved != vecResults[0])
                    {
                        Zeus::ConsoleLog("-> Target resolved to  : {:p}", pResolved);
                    }
                }
                else if (bIsGlobalSigil)
                {
                    Zeus::ConsoleLog("-> Global variable isolated at: {:p}", vecResults[0]);
                }
                else
                {
                    Zeus::ConsoleLog("-> Function isolated at: {:p}", vecResults[0]);
                }
                Zeus::ConsoleLog("-> This {} is stable and safe for JSON usage.", bIsSignature ? "signature" : "sigil");
            }
            else
            {
                Zeus::ConsoleLog("[Validator] WARNING: STRING IS NOT UNIQUE!");
                Zeus::ConsoleLog("-> Found {} matches.", vecResults.size());
                for (size_t i = 0; i < vecResults.size(); i++)
                {
                    Zeus::ConsoleLog("   Match {}: {:p}", i + 1, vecResults[i]);
                }
            }
        }
    }
    else if (!strcasecmp(pszCmd, "reload"))
    {
        if (g_pFunctionManager != nullptr)
        {
            Zeus::ConsoleLog("Hot-reloading new JSON files...");
            size_t uCountBefore = g_pFunctionManager->GetFunctionCount();
            size_t uVarBefore = g_pFunctionManager->GetVariableCount();

            g_pFunctionManager->ClearAllEntityCallbacks(true);

            if (g_pTypeParser != nullptr)
            {
                g_pTypeParser->LoadLongTypes(g_strBaseDir + "/long/");
            }

            // Reload derivatives and structs first so newly added struct pointer types resolve in functions/vars/pdata
            g_pFunctionManager->LoadDerivatives(g_strBaseDir);

            ZeusPrivateData::Delete(g_pPrivateData);
            ZeusTraceHull::ResetHullBoundsCache();

            if (g_pStructManager != nullptr)
            {
                if (!g_pStructManager->LoadStructDefinitions(g_strBaseDir))
                {
                    Zeus::AmxxLogEx("Zeus Warning: No struct members were loaded.");
                }
            }
            else
            {
                LoadStructs();
            }

            g_pFunctionManager->LoadFunctions(g_strBaseDir, true);
            g_pFunctionManager->LoadVariables(g_strBaseDir, true);
            g_pFunctionManager->LoadExtraFunctions(g_strBaseDir, true);
            g_pFunctionManager->LoadExtraVariables(g_strBaseDir, true);

            LoadPdataMembers();
            g_pFunctionManager->InitializeNativeEntityCleanup();

            size_t uNow = g_pFunctionManager->GetFunctionCount();
            size_t uVarNow = g_pFunctionManager->GetVariableCount();
            size_t uAdded = (uNow >= uCountBefore) ? (uNow - uCountBefore) : 0;
            size_t uVarAdded = (uVarNow >= uVarBefore) ? (uVarNow - uVarBefore) : 0;
            Zeus::ConsoleLog("Reload complete. Added {} new functions and {} new variables.", uAdded, uVarAdded);
        }

        ZeusTraceManager::Destroy(g_pTraceManager);
        g_pTraceManager = ZeusTraceManager::Create();
        if (g_pTraceManager != nullptr)
        {
            g_pTraceManager->LoadEntityBounds(g_strBaseDir);
            g_pTraceManager->LoadBspData();
        }
    }
}

C_DLLEXPORT void Meta_Init(void)
{
	/* This function exists just so metamod will not throw any warnings in the console.
    We don't need to do anything here.*/
}

void OnMetaAttach()
{
    // 1. Detect engine and mod dlls
    g_strZeusModDll = Zeus_GetLibraryFileName("mod");

    Zeus::AmxxLogEx("Zeus, the king of Gods was loaded by metamod.");

    #ifdef ZEUS_IS_WINDOWS
    ZeusPatcher iPatcher{ };
    iPatcher.ApplyUniversalMapPatch(g_iZeusSpoofedSlots);
    iPatcher.ApplyUniversalDeathmatchPatch(g_iZeusSpoofedDeathmatch);
    #endif
    g_iMaxPlayers = g_iZeusSpoofedSlots > 0 ? (uint8)g_iZeusSpoofedSlots : (uint8)gpGlobals->maxClients;

    // 2. Initialize the Type Parser (The Dictionary)
    g_pTypeParser = ZeusTypeParser::Create();
    std::string strTypesPath = g_strBaseDir + "/types.json";

    if (!g_pTypeParser->LoadTypes(strTypesPath))
    {
        Zeus::AmxxLogEx("Critical Error: Failed to load type definitions from {}.", strTypesPath);

        // Cleanup the broken parser
        ZeusTypeParser::Remove(g_pTypeParser);
        return;
    }

    // Load all enums/longs and inject them into the same map
    g_pTypeParser->LoadLongTypes(g_strBaseDir + "/long/");

    // 3. Initialize the Function Manager (The Muscle) and pev members
    // Create the manager before flavor detection so the Factor 3 .rdata fallback scan is active.
    g_pFunctionManager = ZeusFunctionManager::Create(g_pTypeParser);

    g_eEngineFlavor = ZeusEnvironment::DetectEngineFlavor();
    g_strEngineName = ZeusEnvironment::GetFlavorString(g_eEngineFlavor);

    if (!g_pFunctionManager->LoadDerivatives(g_strBaseDir))
    {
        Zeus::AmxxLogEx("Zeus Warning: Failed to load CBase/edict/entvars class derivatives! Pointers may be raw.");
        ZeusFunctionManager::Remove(g_pFunctionManager);
        ZeusTypeParser::Remove(g_pTypeParser);

        return;
    }
    else
    {
        Zeus::AmxxLogEx("Zeus: Successfully loaded {} entity classes.", g_pFunctionManager->GetEntityClassCount());
    }

    Zeus::AmxxLogEx("Successfully loaded basic type definitions.");

    LoadStructs();

    // PRISTINE CACHE LOCK: LoadFunctions & LoadVariables recursively scan the folders for the current mod.
    // This runs exactly ONCE at boot, before any other plugins can corrupt the memory space.
    bool bLoadedFunctions = g_pFunctionManager->LoadFunctions(g_strBaseDir);
    bool bLoadedVariables = g_pFunctionManager->LoadVariables(g_strBaseDir);

    if (!bLoadedFunctions && !bLoadedVariables)
    {
        Zeus::AmxxLogEx("Warning: Zeus Function Manager found no symbols/signatures/Sigils to load in {}.", g_strBaseDir);
    }
    else
    {
        Zeus::AmxxLogEx("Zeus Function Manager is fully synchronized with pristine memory.");
    }

    ExtractEntityClassNames();
    LoadPdataMembers();
    g_pFunctionManager->InitializeNativeEntityCleanup();

    g_pTraceManager = ZeusTraceManager::Create();
    if (g_pTraceManager != nullptr)
    {
        g_pTraceManager->LoadEntityBounds(g_strBaseDir);
    }

    if (!g_bIsZeusActive)
    {
        g_bIsZeusActive = true;
    }

    REG_SVR_COMMAND((char*)"zeus", CommandZeus);
}

void ServerActivate(edict_t* pEdictList, int edictCount, int clientMax)
{
    // Static variables preserve their state across function calls.
    // It initializes to 'true' when the server boots.
    static bool bIsFirstMap = true;

    if (g_bIsZeusActive)
    {
        if (bIsFirstMap)
        {
            // The server just booted. OnMetaAttach literally just loaded the
            // derivatives and applied the hook milliseconds ago. Skip it!
            bIsFirstMap = false;
        }
        else if (g_pFunctionManager != nullptr)
        {
            // We only reload derivatives here to update map-specific entity sizes
            // LoadFunctions is intentionally OMITTED here to preserve the boot-time signature cache
            g_pFunctionManager->LoadDerivatives(g_strBaseDir);
        }

        // Runs at the start of every map.
        if (g_pFunctionManager != nullptr)
        {
            // Re-initialize engine pointers for the current map heap and ensure entity cleanup is armed.
            g_pFunctionManager->InitTypeConversion();
            g_pFunctionManager->InitializeNativeEntityCleanup(true);
        }

		// Load BSP data for trace rays
        if (g_pTraceManager != nullptr)
        {
            g_pTraceManager->LoadBspData();
        }
    }

    #ifdef ZEUS_IS_LINUX
    static bool bPatcherExecuted = false;

    if (!bPatcherExecuted)
    {
        ZeusPatcher iPatcher{ };
        iPatcher.ApplyUniversalMapPatch(g_iZeusSpoofedSlots);
        iPatcher.ApplyUniversalDeathmatchPatch(g_iZeusSpoofedDeathmatch);

        bPatcherExecuted = true;
    }
    #endif

    RETURN_META(MRES_IGNORED);
}

void ServerDeactivate()
{
    if (g_bIsZeusActive)
    {
        if (g_pFunctionManager != ZeusFunctionManager::ZeusNullFunction)
        {
            // Release all map-level callbacks/hooks and type-conversion state before HLDS frees old entities.
            // The entity-cleanup detour is re-armed cleanly on the next map in OnPluginsLoaded / ServerActivate.
            g_pFunctionManager->ClearAllEntityCallbacks(false);
            g_pFunctionManager->ClearAllHooks();
            g_pFunctionManager->ClearMapCaches();
            g_pFunctionManager->ReleaseTypeConversion();
        }

        // 4. Release map-scoped struct allocations and clear trace BSP data
        if (g_pStructManager != nullptr)
        {
            g_pStructManager->FreeAllAllocatedStructs();
        }

        if (g_pTraceManager != nullptr)
        {
            g_pTraceManager->ClearMapData();
        }
    }

    RETURN_META(MRES_IGNORED);
}