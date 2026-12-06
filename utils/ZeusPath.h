#ifndef ZEUS_PATH_H
#define ZEUS_PATH_H

#include <string>

// The King's Identity: Locked during OnAmxxAttach
// We use extern here so every file knows the Mod Name without re-calculating it.
extern std::string g_strZeusModName;
extern std::string g_strZeusModDll;

// Function to resolve the mod folder name from the OS Command Line
std::string GetZeusModName();

// Function to resolve the absolute path to the AMXX gamedata/zeus folder
std::string GetZeusBaseDir();

// Function to resolve the absolute path to the AMXX logs folder
std::string GetZeusLogDir();

bool ZeusReadConfigIni(const std::string& strFilePath, const std::string& strTargetKey);

// Function to get the name of the library dll
std::string Zeus_GetLibraryFileName(const std::string& strLib);

#endif // ZEUS_PATH_H