#include "ZeusEnvironment.h"
#include "ZeusLogger.h"
#include "ZeusPlatform.h"
#include "ZeusFunctionManager.h"
#include <algorithm>

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#else
#include <dlfcn.h>
#include <link.h>
#endif
#include <cstring>

// Grab the global manager so we can use GetLibraryInfo outside the class
extern ZeusFunctionManager* g_pFunctionManager;

ZeusEngineFlavor g_eEngineFlavor = ZeusEngineFlavor::VanillaHLDS; // Default fallback

namespace ZeusEnvironment
{
    static bool ScanReadableRangeForEngineMarker(const char* szMemory, size_t uRegionSize, ZeusEngineFlavor& eOutFlavor)
    {
        if (szMemory == nullptr || uRegionSize < 12)
        {
            return false;
        }

        const char* pszRehlds = "VREHLDS_HLDS";
        const char* pszXash = "Xash3D";

        for (size_t i = 0; i <= uRegionSize - 6; ++i)
        {
            if (i <= uRegionSize - 12 && std::memcmp(&szMemory[i], pszRehlds, 12) == 0)
            {
                Zeus::AmxxLogEx("Engine Detected: ReHLDS (Via Deep Memory Scan)");
                eOutFlavor = ZeusEngineFlavor::ReHLDS;
                return true;
            }

            if (std::memcmp(&szMemory[i], pszXash, 6) == 0)
            {
                Zeus::AmxxLogEx("Engine Detected: Xash3D (Via Deep Memory Scan)");
                eOutFlavor = ZeusEngineFlavor::Xash3D;
                return true;
            }
        }

        return false;
    }

    #ifndef ZEUS_IS_WINDOWS
    struct ZeusLinuxFlavorScanCtx
    {
        uintptr_t uAnchor;
        bool bFound;
        ZeusEngineFlavor eFlavor;
    };

    static int DetectLinuxEngineSegmentCallback(struct dl_phdr_info* pInfo, size_t, void* pData)
    {
        ZeusLinuxFlavorScanCtx* pCtx = static_cast<ZeusLinuxFlavorScanCtx*>(pData);
        uintptr_t uLibBase = pInfo->dlpi_addr;
        bool bMatchesEngine = false;

        for (int i = 0; i < pInfo->dlpi_phnum; ++i)
        {
            if (pInfo->dlpi_phdr[i].p_type == PT_LOAD && pInfo->dlpi_phdr[i].p_memsz > 0)
            {
                uintptr_t uStart = uLibBase + pInfo->dlpi_phdr[i].p_vaddr;
                uintptr_t uEnd = uStart + pInfo->dlpi_phdr[i].p_memsz;
                if (pCtx->uAnchor >= uStart && pCtx->uAnchor < uEnd)
                {
                    bMatchesEngine = true;
                    break;
                }
            }
        }

        if (!bMatchesEngine)
        {
            return 0;
        }

        for (int i = 0; i < pInfo->dlpi_phnum; ++i)
        {
            const auto& stPh = pInfo->dlpi_phdr[i];
            if (stPh.p_type == PT_LOAD && stPh.p_memsz >= 12 && (stPh.p_flags & PF_R) != 0)
            {
                const char* szSeg = reinterpret_cast<const char*>(uLibBase + stPh.p_vaddr);
                if (ScanReadableRangeForEngineMarker(szSeg, static_cast<size_t>(stPh.p_memsz), pCtx->eFlavor))
                {
                    pCtx->bFound = true;
                    return 1;
                }
            }
        }

        return 1;
    }
    #endif

    ZeusEngineFlavor DetectEngineFlavor()
    {
        // --- FACTOR 1: The True ReHLDS API Check (Structural) ---
        #ifdef ZEUS_IS_WINDOWS
        // swds.dll is for Dedicated Servers. hw.dll is for Listen Servers (Client UI)
        HMODULE hEngine = GetModuleHandle("swds.dll");
        if (!hEngine) hEngine = GetModuleHandle("hw.dll");
        #else
        void* hEngine = dlopen("engine_i486.so", RTLD_NOW | RTLD_NOLOAD);
        #endif

        if (hEngine != nullptr)
        {
            typedef void* (*CreateInterfaceFn_t)(const char*, int*);

            #ifdef ZEUS_IS_WINDOWS
            CreateInterfaceFn_t pfnFactory = reinterpret_cast<CreateInterfaceFn_t>(GetProcAddress(hEngine, "CreateInterface"));
            #else
            CreateInterfaceFn_t pfnFactory = reinterpret_cast<CreateInterfaceFn_t>(dlsym(hEngine, "CreateInterface"));
            #endif

            if (pfnFactory != nullptr)
            {
                // The ultimate proof: Ask the engine to hand over the ReHLDS interface
                if (pfnFactory("VREHLDS_HLDS_API_VERSION001", nullptr) != nullptr)
                {
                    Zeus::AmxxLogEx("Engine Detected: ReHLDS (Via CreateInterface API)");
                    #ifndef ZEUS_IS_WINDOWS
                    dlclose(hEngine);
                    #endif
                    return ZeusEngineFlavor::ReHLDS;
                }
            }
            #ifndef ZEUS_IS_WINDOWS
            dlclose(hEngine);
            #endif
        }

        // --- FACTOR 2: The CVAR Check (Now catches ReHLDS too) ---
        if (g_engfuncs.pfnCVarGetString != nullptr)
        {
            const char* szVersion = g_engfuncs.pfnCVarGetString("sv_version");
            if (szVersion != nullptr)
            {
                std::string strVersion(szVersion);

                // Convert to lowercase to avoid case-sensitivity bugs (ReHLDS vs rehlds vs Rehlds)
                std::transform(strVersion.begin(), strVersion.end(), strVersion.begin(),
                    [](unsigned char c) { return std::tolower(c); });

                if (strVersion.find("rehlds") != std::string::npos)
                {
                    Zeus::AmxxLogEx("Engine Detected: ReHLDS (Via sv_version CVAR)");
                    return ZeusEngineFlavor::ReHLDS;
                }

                if (strVersion.find("xash3d") != std::string::npos)
                {
                    Zeus::AmxxLogEx("Engine Detected: Xash3D (Via sv_version CVAR)");
                    return ZeusEngineFlavor::Xash3D;
                }
            }
        }

        if (g_engfuncs.pfnCVarGetPointer != nullptr)
        {
            // Sven Co-op Detection: The legendary mp_banana check
            if (g_engfuncs.pfnCVarGetPointer("mp_banana") != nullptr)
            {
                Zeus::AmxxLogEx("Engine Detected: Svengine (Via mp_banana CVAR)");
                return ZeusEngineFlavor::Svengine;
            }
        }

        // --- FACTOR 3: The Deep Memory Scan Fallback ---
        #ifdef ZEUS_IS_WINDOWS
        void* pBase = nullptr;
        size_t uSize = 0;

        if (g_pFunctionManager != nullptr &&
            g_pFunctionManager->GetLibraryInfo("engine", pBase, uSize) &&
            pBase != nullptr &&
            uSize >= 12)
        {
            uintptr_t uCursor = reinterpret_cast<uintptr_t>(pBase);
            uintptr_t uEnd = uCursor + uSize;

            while (uCursor < uEnd)
            {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery(reinterpret_cast<LPCVOID>(uCursor), &mbi, sizeof(mbi)) == 0 || mbi.RegionSize == 0)
                {
                    break;
                }

                uintptr_t uRegionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                uintptr_t uScanEnd = std::min(uEnd, uRegionEnd);
                const DWORD dwReadableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

                if (mbi.State == MEM_COMMIT &&
                    (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 &&
                    (mbi.Protect & dwReadableMask) != 0 &&
                    uScanEnd > uCursor)
                {
                    ZeusEngineFlavor eScanned = ZeusEngineFlavor::VanillaHLDS;
                    if (ScanReadableRangeForEngineMarker(
                        reinterpret_cast<const char*>(uCursor),
                        static_cast<size_t>(uScanEnd - uCursor),
                        eScanned))
                    {
                        return eScanned;
                    }
                }

                uCursor = uScanEnd;
            }
        }
        #else
        if (g_engfuncs.pfnServerPrint != nullptr)
        {
            ZeusLinuxFlavorScanCtx stScanCtx{
                reinterpret_cast<uintptr_t>(g_engfuncs.pfnServerPrint),
                false,
                ZeusEngineFlavor::VanillaHLDS
            };
            dl_iterate_phdr(DetectLinuxEngineSegmentCallback, &stScanCtx);
            if (stScanCtx.bFound)
            {
                return stScanCtx.eFlavor;
            }
        }
        #endif

        // If all else fails, it's original 1998 Valve architecture
        Zeus::AmxxLogEx("Engine Detected: Vanilla HLDS");
        return ZeusEngineFlavor::VanillaHLDS;
    }

    std::string GetFlavorString(ZeusEngineFlavor eFlavor)
    {
        switch (eFlavor)
        {
            case ZeusEngineFlavor::ReHLDS:
            {
                return "rehlds";
            }
            case ZeusEngineFlavor::Xash3D:
            {
                return "xash3d";
            }
            case ZeusEngineFlavor::Svengine:
            {
                return "sven";
            }
            case ZeusEngineFlavor::VanillaHLDS:
            default:
            {
                return "hlds";
            }
        }
    }
}