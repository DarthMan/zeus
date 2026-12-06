#ifndef _ZEUS_HLSDK_H_
#define _ZEUS_HLSDK_H_

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif

// Pre-include standard headers before HLSDK <extdll.h> defines min/max macros,
// then clean up those macros so C++20 STL headers and std::min/std::max compile cleanly.
#include <cmath>
#include <limits>
#include <algorithm>
#include <extdll.h>

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

#endif // _ZEUS_HLSDK_H_

