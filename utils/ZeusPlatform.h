#ifndef ZEUS_PLATFORM_H
#define ZEUS_PLATFORM_H

// Preprocessor Macro for #if checks
#if defined(_WIN32) || defined(__WIN32__) || defined(WIN32)
#define ZEUS_IS_WINDOWS
#else
#define ZEUS_IS_LINUX
#endif

#ifdef ZEUS_IS_WINDOWS
#define ZEUS_PLATFORM_KEY "windows"
#else
#define ZEUS_PLATFORM_KEY "linux"
#endif

#endif // ZEUS_PLATFORM_H