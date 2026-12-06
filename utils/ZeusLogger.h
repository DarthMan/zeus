#ifndef ZEUS_LOGGER_H
#define ZEUS_LOGGER_H

#include <string>
#include <format>

void Zeus_GetTime(std::string& strOutput, const std::string& strInput);
inline int Zeus_FileExists(const std::string strFile);

// The King's Logger - Supports {} for any type, including std::string
namespace Zeus
{
	// Internal function to handle the final output
	void OutputInternal(const std::string& strMessage);

	template <typename... Args>
	void ConsoleLog(const std::string& strFormat, Args&&... args)
	{
		// std::format parses the string and automatically handles std::string objects
		// It replaces the old %s, %d, %f with a universal {}
		std::string strFormatted = std::vformat(strFormat, std::make_format_args(args...));

		OutputInternal(strFormatted);
		strFormatted.clear();
	}

	// The actual worker function (Non-Template).
	// std::format_args allows it to accept ANY pre-packed arguments.
	void AmxxLogImpl(const std::string& strFormat);

	// The transparent bridge.
	template <typename... Args>
	inline void AmxxLog(const std::string& strFormat, Args&&... args)
	{
		// Packs the arguments safely and fires them into the .cpp file
		std::string strFormatted = std::vformat(strFormat, std::make_format_args(args...));

		AmxxLogImpl(strFormatted);
		strFormatted.clear();
	}

	template <typename... Args>
	inline void AmxxLogEx(const std::string& strFormat, Args&&... args)
	{
		// Packs the arguments safely and fires them into the .cpp file
		std::string strFormatted = std::vformat(strFormat, std::make_format_args(args...));

		AmxxLogImpl(strFormatted);
		OutputInternal(strFormatted);
		strFormatted.clear();
	}
}

#endif // ZEUS_LOGGER_H