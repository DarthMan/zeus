#include "ZeusLogger.h"
#include "ZeusPlatform.h"
#include "ZeusPath.h"
#include <format>
#include <fstream>
#include <ostream>
#include <chrono>
#include <filesystem>

#ifdef ZEUS_IS_WINDOWS
#include <windows.h>
#else
#include <unistd.h>
#include <iostream>
#include <iomanip>  // For std::put_time
#include <sstream>  // For std::ostringstream
#endif

extern std::string g_strLogDir;
extern std::string g_strZeusModName;
namespace fs = std::filesystem;

#include <format>
#include <system_error>
#include <string>

void Zeus_GetTime(std::string& strOutput, const std::string& strInput)
{
    // 1. Universally capture the raw, high-precision system time via chrono
    auto tpHighPrecision = std::chrono::system_clock::now();

    // 2. Floor the time point strictly down to whole seconds
    auto tpNow = std::chrono::floor<std::chrono::seconds>(tpHighPrecision);

#ifdef ZEUS_IS_WINDOWS
    try
    {
        // 3. Windows C++20 Path: Wrap it in the timezone engine
        std::chrono::zoned_time ztLocal{ std::chrono::current_zone(), tpNow };

        std::string strFormat = strInput;

        // 4. The Unix Time Interceptor (Using the 64-bit safe value)
        size_t nPos = 0;
        while ((nPos = strFormat.find("{:%s}", nPos)) != std::string::npos)
        {
            auto dSeconds = std::chrono::duration_cast<std::chrono::seconds>(tpNow.time_since_epoch());
            std::string strUnix = std::to_string(dSeconds.count());

            strFormat.replace(nPos, 6, strUnix);
            nPos += strUnix.length();
        }

        // 5. Output the flawlessly formatted text
        strOutput += std::vformat(strFormat, std::make_format_args(ztLocal));
    }
    catch (...)
    {
        strOutput += "19700101";
    }
#else
    // --- LINUX C++11 POSIX FALLBACK ---

    // 3. Extract the guaranteed 64-bit Unix Timestamp directly from chrono
    auto dSeconds = std::chrono::duration_cast<std::chrono::seconds>(tpNow.time_since_epoch());
    int64_t i64UnixTime = static_cast<int64_t>(dSeconds.count());

    // 4. Downcast to time_t strictly for the localtime_r formatting requirement
    std::time_t tNow = static_cast<std::time_t>(i64UnixTime);
    std::tm tmLocal;
    localtime_r(&tNow, &tmLocal);

    std::string strFormat = strInput;

    // 5. The Unix Time Interceptor (Writing the immune 64-bit string)
    size_t nPos = 0;
    while ((nPos = strFormat.find("{:%s}")) != std::string::npos)
    {
        std::string strUnix = std::to_string(i64UnixTime);
        strFormat.replace(nPos, 6, strUnix);
    }

    // 6. Dynamically extract and convert std::format tags via std::ostringstream
    nPos = 0;
    while ((nPos = strFormat.find("{:")) != std::string::npos)
    {
        size_t nEnd = strFormat.find("}", nPos);
        if (nEnd != std::string::npos)
        {
            // Extract everything inside {: and } (e.g., "%Y%m%d")
            std::string strTimeFormat = strFormat.substr(nPos + 2, nEnd - nPos - 2);

            // Generate the formatted string automatically without arbitrary buffer limits
            std::ostringstream ossBuffer;
            ossBuffer << std::put_time(&tmLocal, strTimeFormat.c_str());
            std::string strFormatted = ossBuffer.str();

            if (!strFormatted.empty())
            {
                // Seamlessly swap the {:%Y%m%d} block with the finalized time string
                strFormat.replace(nPos, nEnd - nPos + 1, strFormatted);
            }
            else
            {
                // Safe failure fallback
                strFormat.replace(nPos, nEnd - nPos + 1, "19700101");
            }
        }
        else
        {
            break; // Malformed string safety exit
        }
    }

    strOutput += strFormat;
#endif
}

inline int Zeus_FileExists(const std::string strFile)
{
    return (std::filesystem::exists(strFile) && !std::filesystem::is_directory(strFile));
}

void Zeus::OutputInternal(const std::string& strMessage)
{
    std::string strFinalOutput = "[Zeus] " + strMessage;

    // Ensure a newline exists
    if (strFinalOutput.empty() || strFinalOutput.back() != '\n')
    {
        strFinalOutput += "\n";
    }

    #ifdef ZEUS_IS_WINDOWS
    // Windows: Direct Write to Console Host
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hConsole != INVALID_HANDLE_VALUE)
    {
        DWORD dwWritten = 0;
        WriteConsoleA(hConsole, strFinalOutput.data(), (DWORD)strFinalOutput.length(), &dwWritten, NULL);
    }
    #else
    // Linux: Write directly to File Descriptor 1 (stdout)
    // This is the most reliable way to hit the Linux terminal early.
    write(1, strFinalOutput.c_str(), strFinalOutput.length());

    // Optional: Force a flush to ensure it appears immediately
    std::cout.flush();
    #endif
}

void Zeus::AmxxLogImpl(const std::string& strMessage)
{
    std::string strLogFile{ };

    // This now works flawlessly. std::vformat parses it dynamically.
    Zeus_GetTime(strLogFile, "zeus_{:%Y%m%d}.log");

    std::string strSafeLogDir = g_strLogDir.empty() ? "addons/amxmodx/logs" : g_strLogDir;
    std::string strSafeModName = g_strZeusModName.empty() ? "unknown_mod" : g_strZeusModName;

    // Build the path safely using the filesystem library
    fs::path pathLog = strSafeLogDir;
    pathLog /= strLogFile; // Automatically injects a slash if needed
    pathLog.make_preferred(); // Converts to '\' on Windows, keeps '/' on Linux

    std::string strLogPath = pathLog.string();
    bool bFileExists = Zeus_FileExists(strLogPath);

    std::ofstream hFile(strLogPath, std::ios::out | std::ios::app);

    if (hFile.is_open())
    {
        std::string strDate;
        Zeus_GetTime(strDate, "{:%m/%d/%Y - %H:%M:%S}");

        if (!bFileExists)
        {
            std::string strHeader = std::format("L {}: Log file started (file \"{}\") (game \"{}\")\n", strDate, strLogPath, strSafeModName);
            hFile << strHeader;
        }

        std::string strLogLine = std::format("L {}: [Zeus] {}\n", strDate, strMessage);
        hFile << strLogLine;

        hFile.flush();
        hFile.close();
        hFile.clear();
    }
}