#include "../amxxsdk/amxxmodule.h"
#include "ZeusPlatform.h"
#include "ZeusPatcher.h"
#include "ZeusLogger.h"

#include <string>
#include <cstdint>
#include <format>
#include <vector>
#include <cstring>

#ifdef ZEUS_IS_LINUX
#include <unistd.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include "../resdk/engine/rehlds_api.h"
#endif

// Internal module state
static int* g_piInternalMaxClients = nullptr;

// ============================================================================
// MEMORY SAFETY PROBES
// ============================================================================
static bool IsSafeToRead(void* p_vAddress)
{
	if (p_vAddress == nullptr)
	{
		return false;
	}

#ifdef ZEUS_IS_WINDOWS
	MEMORY_BASIC_INFORMATION mbi;
	if (VirtualQuery(p_vAddress, &mbi, sizeof(mbi)))
	{
		return (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)));
	}
	return false;
#else
	int p_iPipe[2];
	if (pipe(p_iPipe) != 0)
	{
		return false;
	}
	ssize_t iResult = write(p_iPipe[1], p_vAddress, 4);
	close(p_iPipe[0]);
	close(p_iPipe[1]);
	return (iResult == 4);
#endif
}

static bool IsSafeToWrite(void* p_vAddress)
{
	if (!IsSafeToRead(p_vAddress))
	{
		return false;
	}

#ifdef ZEUS_IS_WINDOWS
	MEMORY_BASIC_INFORMATION mbi;
	if (VirtualQuery(p_vAddress, &mbi, sizeof(mbi)))
	{
		return (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)));
	}
	return false;
#else
	int p_iPipe[2];
	if (pipe(p_iPipe) != 0)
	{
		return false;
	}

	char cOrig = *reinterpret_cast<char*>(p_vAddress);
	if (write(p_iPipe[1], &cOrig, 1) != 1)
	{
		close(p_iPipe[0]);
		close(p_iPipe[1]);
		return false;
	}

	ssize_t iResult = read(p_iPipe[0], p_vAddress, 1);
	close(p_iPipe[0]);
	close(p_iPipe[1]);
	return (iResult == 1);
#endif
}

// ============================================================================
// UNIVERSAL RESOLUTION ENGINE
// ============================================================================
qboolean ZeusPatcher::ZeusResolveServerStatic()
{
	if (g_piInternalMaxClients != nullptr)
	{
		return TRUE;
	}

	if (g_engfuncs.pfnGetPlayerUserId == nullptr)
	{
		return FALSE;
	}

	// 1. DYNAMIC CVAR EXTRACTION: Get the exact boot limit safely
	int iExpectedMax = 0;
	cvar_t* p_cMaxPlayersCvar = g_engfuncs.pfnCVarGetPointer("maxplayers");

	if (p_cMaxPlayersCvar != nullptr)
	{
		iExpectedMax = static_cast<int>(p_cMaxPlayersCvar->value);
	}
	else if (gpGlobals != nullptr)
	{
		iExpectedMax = gpGlobals->maxClients;
	}

	if (iExpectedMax < 1 || iExpectedMax > 32)
	{
		return FALSE;
	}

#ifndef ZEUS_IS_WINDOWS
	// ============================================================================
	// LINUX: LIVE PIC (Position Independent Code) DECOMPILER
	// Bypasses ASLR, Stripped ELFs, and Anonymous Memory by decoding the CPU!
	// ============================================================================
	Dl_info info;

	if (dladdr(reinterpret_cast<void*>(g_engfuncs.pfnGetPlayerUserId), &info))
	{
		void* hEngine = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);

		if (hEngine != nullptr)
		{
			typedef void* (*CreateInterfaceFn)(const char*, int*);
			CreateInterfaceFn pfnCreateInterface = reinterpret_cast<CreateInterfaceFn>(dlsym(hEngine, "CreateInterface"));

			if (pfnCreateInterface != nullptr)
			{
				IRehldsApi* p_Api = static_cast<IRehldsApi*>(pfnCreateInterface("VREHLDS_HLDS_API_VERSION001", nullptr));

				if (p_Api != nullptr)
				{
					IRehldsServerStatic* p_RehldsSvs = p_Api->GetServerStatic();

					if (p_RehldsSvs != nullptr)
					{
						void** p_vTable = *reinterpret_cast<void***>(p_RehldsSvs);

						// Scan the VTable functions for the exact PIC offset signature
						for (int iIndex = 0; iIndex < 15; iIndex++)
						{
							uint8_t* p_uiFuncBytes = reinterpret_cast<uint8_t*>(p_vTable[iIndex]);

							if (IsSafeToRead(p_uiFuncBytes))
							{
								// Match signature: E8 (CALL) ... 05 (ADD EAX) ... 8D 80 (LEA EAX, [EAX + disp32])
								if (p_uiFuncBytes[0] == 0xE8 && p_uiFuncBytes[5] == 0x05 && p_uiFuncBytes[10] == 0x8D && p_uiFuncBytes[11] == 0x80)
								{
									// 1. Calculate the Return Address of the get_pc_thunk CALL
									uintptr_t uReturnAddress = reinterpret_cast<uintptr_t>(p_uiFuncBytes) + 5;

									// 2. Extract the GOT Offset from the ADD instruction
									uint32_t uGotOffset = *reinterpret_cast<uint32_t*>(p_uiFuncBytes + 6);
									uintptr_t uGotBase = uReturnAddress + uGotOffset;

									// 3. Extract the Struct Offset from the LEA instruction
									uint32_t uSvsOffset = *reinterpret_cast<uint32_t*>(p_uiFuncBytes + 12);

									// 4. Resolve the exact physical memory pointer to the global 'svs' struct
									uintptr_t uSvsBase = uGotBase + uSvsOffset;

									if (uSvsBase > 0x01000000 && IsSafeToRead(reinterpret_cast<void*>(uSvsBase)))
									{
										int* p_iSvsInts = reinterpret_cast<int*>(uSvsBase);

										// Micro-scan the struct to securely locate the limit
										for (int i = 0; i < 15; i++)
										{
											if (p_iSvsInts[i] == iExpectedMax && p_iSvsInts[i + 1] >= iExpectedMax && p_iSvsInts[i + 1] <= 34)
											{
												if (IsSafeToWrite(&p_iSvsInts[i]))
												{
													g_piInternalMaxClients = &p_iSvsInts[i];
													Zeus::AmxxLogEx("maxclients ({}) located flawlessly via Live PIC CPU Decompiler!", iExpectedMax);
													dlclose(hEngine);
													return TRUE;
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}

			// Vanilla OS Fallback
			void* p_SvsBase = dlsym(hEngine, "svs");

			if (p_SvsBase != nullptr && IsSafeToWrite(p_SvsBase))
			{
				int* p_iStructInts = reinterpret_cast<int*>(p_SvsBase);

				for (int i = 0; i < 15; i++)
				{
					if (p_iStructInts[i] == iExpectedMax && p_iStructInts[i + 1] >= iExpectedMax && p_iStructInts[i + 1] <= 34)
					{
						g_piInternalMaxClients = &p_iStructInts[i];
						Zeus::AmxxLogEx("maxclients located natively via Vanilla OS Symbols.");
						dlclose(hEngine);
						return TRUE;
					}
				}
			}

			dlclose(hEngine);
		}
	}
#else
	// ============================================================================
	// WINDOWS: Absolute Assembly Heuristic
	// ============================================================================
	uint8_t* p_uiFuncAddress = reinterpret_cast<uint8_t*>(g_engfuncs.pfnGetPlayerUserId);

	if (p_uiFuncAddress[0] == 0xE9)
	{
		p_uiFuncAddress += 5 + *reinterpret_cast<int32_t*>(p_uiFuncAddress + 1);
	}

	for (int iOffset = 0; iOffset < 200; iOffset++)
	{
		int* p_iExtracted = nullptr;

		if (p_uiFuncAddress[iOffset] == 0x3B && (p_uiFuncAddress[iOffset + 1] & 0xC7) == 0x05)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 2]);
		}
		else if (p_uiFuncAddress[iOffset] == 0x39 && (p_uiFuncAddress[iOffset + 1] & 0xC7) == 0x05)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 2]);
		}
		else if (p_uiFuncAddress[iOffset] == 0xA1)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 1]);
		}
		else if (p_uiFuncAddress[iOffset] == 0x8B && (p_uiFuncAddress[iOffset + 1] & 0xC7) == 0x05)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 2]);
		}
		else if (p_uiFuncAddress[iOffset] == 0x83 && p_uiFuncAddress[iOffset + 1] == 0x3D)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 2]);
		}
		else if (p_uiFuncAddress[iOffset] == 0x81 && p_uiFuncAddress[iOffset + 1] == 0x3D)
		{
			p_iExtracted = *reinterpret_cast<int**>(&p_uiFuncAddress[iOffset + 2]);
		}

		if (p_iExtracted != nullptr && reinterpret_cast<uintptr_t>(p_iExtracted) > 0x10000 && reinterpret_cast<uintptr_t>(p_iExtracted) < 0x7FFFFFFF)
		{
			if (IsSafeToWrite(p_iExtracted) && *p_iExtracted == iExpectedMax)
			{
				g_piInternalMaxClients = p_iExtracted;
				Zeus::AmxxLogEx("maxclients located via Assembly Absolute Address Scan");
				return TRUE;
			}
		}
	}
#endif

	return FALSE;
}

// ============================================================================
// UNIVERSAL NO-REBOOT EXECUTION
// ============================================================================
void ZeusPatcher::ApplyUniversalMapPatch(const int iSpoofedSlots)
{
	if (iSpoofedSlots < 1 || iSpoofedSlots > 32)
	{
		return;
	}

	if (ZeusResolveServerStatic())
	{
		if (g_piInternalMaxClients != nullptr)
		{
			if (*g_piInternalMaxClients != iSpoofedSlots)
			{
				*g_piInternalMaxClients = iSpoofedSlots; // Strictly patch maxclients only.
				Zeus::AmxxLogEx("Engine limits universally clamped to {} slots (Signature-Free).", iSpoofedSlots);
			}
		}
	}
	else
	{
		static bool bHasPrintedError = false;
		if (!bHasPrintedError)
		{
			bHasPrintedError = true;
			Zeus::AmxxLogEx("ERROR: Failed to heuristically locate maxclients in engine memory.");
		}
	}

	if (gpGlobals != nullptr)
	{
		gpGlobals->maxClients = iSpoofedSlots;
	}

	static std::string sSpoofed = std::format("{}", iSpoofedSlots);

	static cvar_t* p_cVisibleMaxPlayers = g_engfuncs.pfnCVarGetPointer("sv_visiblemaxplayers");
	if (p_cVisibleMaxPlayers != nullptr)
	{
		g_engfuncs.pfnCvar_DirectSet(p_cVisibleMaxPlayers, const_cast<char*>(sSpoofed.c_str()));
		p_cVisibleMaxPlayers->value = static_cast<float>(iSpoofedSlots);
	}

	static cvar_t* p_cMaxPlayersCvar = g_engfuncs.pfnCVarGetPointer("maxplayers");
	if (p_cMaxPlayersCvar != nullptr)
	{
		g_engfuncs.pfnCvar_DirectSet(p_cMaxPlayersCvar, const_cast<char*>(sSpoofed.c_str()));
		p_cMaxPlayersCvar->value = static_cast<float>(iSpoofedSlots);
	}
}

// ============================================================================
// UNIVERSAL DEATHMATCH CLAMP
// ============================================================================
template <typename T>
static auto ZeusGetDeathmatchField(T* pGlobals, int) -> decltype(&pGlobals->deathmatch)
{
	return &pGlobals->deathmatch;
}

template <typename T>
static auto ZeusGetDeathmatchField(T* pGlobals, long) -> decltype(&pGlobals->deathmatch_)
{
	return &pGlobals->deathmatch_;
}

void ZeusPatcher::ApplyUniversalDeathmatchPatch(const int iDeathmatch)
{
	if (iDeathmatch < 0 || iDeathmatch > 1)
	{
		return;
	}

	float fDeathmatch = static_cast<float>(iDeathmatch);
	bool bStateChanged = false;

	if (gpGlobals != nullptr)
	{
		float* pDeathmatch = ZeusGetDeathmatchField(gpGlobals, 0);
		if (pDeathmatch != nullptr && *pDeathmatch != fDeathmatch)
		{
			*pDeathmatch = fDeathmatch;
			bStateChanged = true;
		}
	}

	static cvar_t* p_cDeathmatchCvar = g_engfuncs.pfnCVarGetPointer("deathmatch");

	if (p_cDeathmatchCvar != nullptr)
	{
		if (p_cDeathmatchCvar->value != fDeathmatch)
		{
			static std::string sDeathmatch = std::format("{}", iDeathmatch);
			g_engfuncs.pfnCvar_DirectSet(p_cDeathmatchCvar, const_cast<char*>(sDeathmatch.c_str()));
			p_cDeathmatchCvar->value = fDeathmatch;
			bStateChanged = true;
		}
	}

	if (bStateChanged)
	{
		Zeus::AmxxLogEx("Universal Deathmatch state forcefully clamped to {}.", iDeathmatch);
	}
}