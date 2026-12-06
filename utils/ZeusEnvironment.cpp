#include "ZeusEnvironment.h"
#include "ZeusLogger.h"
#include "ZeusPlatform.h"
#include "ZeusFunctionManager.h"
#include <algorithm>

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#else
#include <dlfcn.h>
#endif

// Grab the global manager so we can use GetLibraryInfo outside the class
extern ZeusFunctionManager* g_pFunctionManager;

ZeusEngineFlavor g_eEngineFlavor = ZeusEngineFlavor::VanillaHLDS; // Default fallback

namespace ZeusEnvironment
{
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
        void* pBase = nullptr;
        size_t uSize = 0;

        if (g_pFunctionManager != nullptr && g_pFunctionManager->GetLibraryInfo("engine", pBase, uSize))
        {
            const char* szMemory = reinterpret_cast<const char*>(pBase);

            // We use the exact macro prefix we know exists in .rdata, ignoring the unreliable "ReHLDS" branding
            const std::string strRehlds = "VREHLDS_HLDS";
            const std::string strXash = "Xash3D";

            for (size_t i = 0; i < uSize - 12; ++i)
            {
                if (memcmp(&szMemory[i], strRehlds.c_str(), 12) == 0)
                {
                    Zeus::AmxxLogEx("Engine Detected: ReHLDS (Via Deep Memory Scan)");
                    return ZeusEngineFlavor::ReHLDS;
                }

                if (memcmp(&szMemory[i], strXash.c_str(), 6) == 0)
                {
                    Zeus::AmxxLogEx("Engine Detected: Xash3D (Via Deep Memory Scan)");
                    return ZeusEngineFlavor::Xash3D;
                }
            }
        }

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