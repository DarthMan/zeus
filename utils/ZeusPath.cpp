#include <algorithm>
#include "ZeusPlatform.h"
#include "ZeusLogger.h"
#include "ZeusPath.h"
#include <filesystem>

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#else
#include <dlfcn.h>
#include <link.h>
#endif
#include <string>
#include <fstream>     // Needed for std::ifstream
#include "ZeusHlSdk.h"
#include "../amxxsdk/amxxmodule.h"
#undef close

namespace fs = std::filesystem;

static void ZeusMemoryAnchor(){}

// The global definition lives here now.
std::string g_strZeusModName = "";
std::string g_strZeusModDll = "";

extern int g_iZeusSpoofedSlots;
extern int g_iZeusSpoofedDeathmatch;

// --- Helper Functions ---
// Trims leading and trailing whitespace/tabs from a std::string
static void TrimString(std::string& strInput)
{
	// Trim leading whitespace
	strInput.erase(0, strInput.find_first_not_of(" \t\r\n"));
	// Trim trailing whitespace
	strInput.erase(strInput.find_last_not_of(" \t\r\n") + 1);
}

// Physically locates the running engine executable
fs::path Zeus_GetServerRoot()
{
	#ifdef ZEUS_IS_WINDOWS
	std::string strPath;
	strPath.resize(260); // Initial reasonable guess (Standard MAX_PATH)

	while (true)
	{
		// Write DIRECTLY into the std::string's physical memory
		DWORD dwSize = GetModuleFileNameA(NULL, strPath.data(), strPath.size());

		if (dwSize == 0)
		{
			// The OS failed to give us the path
			return fs::current_path();
		}

		// If dwSize is strictly less than the buffer size, the path fit perfectly
		if (dwSize < strPath.size())
		{
			strPath.resize(dwSize); // Shrink the string exactly to the path length
			break;
		}

		// If dwSize equals the buffer size, it means the path was truncated.
		// Double the string capacity and ask the OS to try again.
		strPath.resize(strPath.size() * 2);
	}

	return fs::path(strPath).parent_path();

	#else
	// Linux: C++17 native symlink reader completely eliminates readlink() and char buffers
	std::error_code ecError;
	fs::path pathExe = fs::read_symlink("/proc/self/exe", ecError);

	if (!ecError)
	{
		return pathExe.parent_path();
	}

	// Ultimate fallback if the OS denies access
	return fs::current_path();
	#endif
}

std::string GetAmxxBinaryPath()
{
	std::string strResult = "";

	#ifdef ZEUS_IS_WINDOWS
	// Look for the AMXX Metamod binary in the process memory
	HMODULE hAmxx = GetModuleHandleA("amxmodx_mm.dll");

	if (hAmxx != nullptr)
	{
		char szBuffer[MAX_PATH];
		if (GetModuleFileNameA(hAmxx, szBuffer, sizeof(szBuffer)))
		{
			strResult = szBuffer;
		}
	}
	#else
	// On Linux, we check the proc maps or use dlopen with RTLD_NOLOAD
	void* pHandle = dlopen("amxmodx_mm_i386.so", RTLD_NOW | RTLD_NOLOAD);

	if (pHandle != nullptr)
	{
		struct link_map* pMap = nullptr;
		if (dlinfo(pHandle, RTLD_DI_LINKMAP, &pMap) == 0 && pMap != nullptr && pMap->l_name != nullptr)
		{
			strResult = pMap->l_name;
		}
		dlclose(pHandle);
	}
	#endif

	if (!strResult.empty())
	{
		fs::path pathAmxx(strResult);

		// Remove the filename (amxmodx_mm.dll) and the /dlls/ or /bin/ folder
		// to get back to the root /amxmodx/ folder.
		return pathAmxx.parent_path().parent_path().string();
	}

	return "";
}

std::string ReadAmxxCoreConfig(const std::string& strTargetKey, const std::string& strDefaultValue)
{
	std::string strAmxxBase = GetAmxxBinaryPath();

	if (strAmxxBase.empty())
	{
		return strDefaultValue;
	}

	fs::path pathCoreIni(strAmxxBase);
	pathCoreIni /= "configs";
	pathCoreIni /= "core.ini";
	pathCoreIni.make_preferred();

	std::ifstream hFile(pathCoreIni);

	if (!hFile.is_open())
	{
		return strDefaultValue;
	}

	std::string strLine;
	std::string strFoundValue = strDefaultValue;

	while (std::getline(hFile, strLine))
	{
		size_t uCommentPos = strLine.find(';');
		if (uCommentPos != std::string::npos)
		{
			strLine = strLine.substr(0, uCommentPos);
		}

		TrimString(strLine);

		if (strLine.empty())
		{
			continue;
		}

		if (strLine.compare(0, strTargetKey.length(), strTargetKey) == 0)
		{
			std::string strValue = strLine.substr(strTargetKey.length());
			TrimString(strValue);

			if (!strValue.empty())
			{
				strFoundValue = strValue;
			}

			break;
		}
	}

	hFile.close();
	hFile.clear();

	// std::ifstream safely closes itself here
	return strFoundValue;
}

std::string GetZeusModName()
{
	std::string strModulePath = "";

	// --- 1. Ask the OS for our exact running memory path ---
	#ifdef ZEUS_IS_WINDOWS
	HMODULE hModule = NULL;
	if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		reinterpret_cast<LPCSTR>(&ZeusMemoryAnchor), &hModule))
	{
		char szPath[MAX_PATH];
		if (GetModuleFileNameA(hModule, szPath, sizeof(szPath)))
		{
			strModulePath = szPath;
		}
	}
	#else
	Dl_info info;
	if (dladdr(reinterpret_cast<void*>(&ZeusMemoryAnchor), &info))
	{
		strModulePath = info.dli_fname;
	}
	#endif

	// --- 2. Extract the mod folder via Reverse Iteration ---
	if (!strModulePath.empty())
	{
		fs::path stPath(strModulePath);
		std::string strModName = "valve";

		// We use a reverse iterator to start at "zeus.dll" and walk backwards
		// Example: zeus.dll <- dlls <- zeus <- addons <- cstrike
		auto it = stPath.end();
		while (it != stPath.begin())
		{
			--it; // Step back one component

			if (*it == "addons")
			{
				// We found the correct "addons". The directory immediately before it is our mod!
				if (it != stPath.begin())
				{
					--it;
					strModName = it->string();
				}
				break;
			}
		}

		return strModName;
	}

	return "valve";
}

std::string GetZeusBaseDir()
{
	// 1. Ask our new core.ini parser for the data directory
	std::string strDataDir = ReadAmxxCoreConfig("amxx_datadir", "addons/amxmodx/data");

	// 2. Construct the absolute path
	fs::path pathBase = Zeus_GetServerRoot();
	pathBase /= g_strZeusModName;
	pathBase /= strDataDir;

	// 3. Inject the Zeus-specific subdirectories
	pathBase /= "gamedata";
	pathBase /= "zeus";

	pathBase.make_preferred();

	// 4. Verify the fully constructed path actually exists on the drive
	if (fs::exists(pathBase))
	{
		return pathBase.string();
	}

	return "";
}

std::string GetZeusLogDir()
{
	// 1. Ask our new core.ini parser for the log directory
	std::string strLogDir = ReadAmxxCoreConfig("amxx_logs", "addons/amxmodx/logs");

	// 2. Construct the absolute path
	fs::path pathResult = Zeus_GetServerRoot();
	pathResult /= g_strZeusModName;
	pathResult /= strLogDir;

	pathResult.make_preferred();

	return pathResult.string();
}

bool ZeusReadConfigIni(const std::string& strFilePath, const std::string& strTargetKey)
{
	// 1. Construct the absolute path
	fs::path pathResult = strFilePath;
	pathResult /= "zeus_config.ini";
	pathResult.make_preferred();

	// open the file and read it's contents
	std::ifstream hFile(pathResult);

	if (!hFile.is_open())
	{
		return false;
	}

	std::string strLine;

	while (std::getline(hFile, strLine))
	{
		size_t uCommentPos = strLine.find(';');
		if (uCommentPos != std::string::npos)
		{
			strLine = strLine.substr(0, uCommentPos);
		}

		TrimString(strLine);

		if (strLine.empty())
		{
			continue;
		}

		if (strLine.compare(0, strTargetKey.length(), strTargetKey) == 0)
		{
			std::string strValue = strLine.substr(strTargetKey.length());
			TrimString(strValue);

			if (!strValue.empty())
			{
				if (strTargetKey == "maxplayers")
				{
					try
					{
						int iParsedSlots = std::stoi(strValue);
						iParsedSlots = std::clamp(iParsedSlots, 1, 32);

						// Store it globally so the OS/Engine hooks can use it instantly
						g_iZeusSpoofedSlots = iParsedSlots;

						Zeus::AmxxLogEx("maxplayers read from INI. Prepared to spoof to: " + std::to_string(g_iZeusSpoofedSlots));
					}
					catch (...)
					{
						Zeus::AmxxLogEx("Invalid maxplayers integer format in INI file.");
					}
				}
				else if (strTargetKey == "deathmatch")
				{
					try
					{
						int iNewDeathmatchValue = std::stoi(strValue);
						iNewDeathmatchValue = std::clamp(iNewDeathmatchValue, 0, 1);

						// Store it globally so the OS/Engine hooks can use it instantly
						g_iZeusSpoofedDeathmatch = iNewDeathmatchValue;

						Zeus::AmxxLogEx("deathmatch read from INI. Prepared to spoof to: " + std::to_string(g_iZeusSpoofedDeathmatch));
					}
					catch (...)
					{
						Zeus::AmxxLogEx("Invalid deathmatch integer format in INI file.");
					}
				}
			}

			break;
		}
	}

	hFile.close();
	hFile.clear();

	return true;
}

std::string Zeus_GetLibraryFileName(const std::string& strLibrary)
{
	void* pAnchor = nullptr;

	if (strLibrary == "engine")
	{
		pAnchor = (void*)g_engfuncs.pfnServerPrint;
	}
	else
	{
		// 1. Use the AMXX global for the original Game DLL functions
		// This is defined in amxxmodule.h and is the "Gold Standard"
		if (gpGamedllFuncs && gpGamedllFuncs->dllapi_table->pfnSpawn)
		{
			pAnchor = (void*)gpGamedllFuncs->dllapi_table->pfnSpawn;
		}
	}

	// 2. Diagnostic Logging
	if (pAnchor == nullptr)
	{
		Zeus::ConsoleLog("Error: No valid anchor found for {}. ({})",
			strLibrary, (void*)gpGamedllFuncs);
		return "Unknown (No Anchor)";
	}

	#ifdef ZEUS_IS_WINDOWS
	HMODULE hMod = NULL;
	char szPath[MAX_PATH] = { 0 };

	if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
		GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCSTR)pAnchor, &hMod))
	{
		if (GetModuleFileNameA(hMod, szPath, MAX_PATH))
		{
			return fs::path(szPath).filename().string();
		}
	}
	#else
	Dl_info stInfo;
	if (dladdr(pAnchor, &stInfo) && stInfo.dli_fname)
	{
		return fs::path(stInfo.dli_fname).filename().string();
	}
	#endif

	return "Unknown (OS Error)";
}