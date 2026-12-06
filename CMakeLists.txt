cmake_minimum_required(VERSION 3.12)
project(zeus CXX)

option(DEBUG "Build with debug information." ON)
option(USE_STATIC_LIBSTDC "Enables static linking libstdc++." OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Avoid -rdynamic -fPIC options
set(CMAKE_SHARED_LIBRARY_LINK_CXX_FLAGS "")

set(COMPILE_FLAGS "-m32 -U_FORTIFY_SOURCE")
set(LINK_FLAGS "-m32")

# Removed -fno-exceptions to allow try/catch blocks
set(COMPILE_FLAGS "${COMPILE_FLAGS} -Wall -fno-builtin -Wno-unknown-pragmas")

# Remove noxref code and data
set(COMPILE_FLAGS "${COMPILE_FLAGS} -ffunction-sections -fdata-sections")

if (DEBUG)
    set(COMPILE_FLAGS "${COMPILE_FLAGS} -g3 -O3 -ggdb")
else()
    set(COMPILE_FLAGS "${COMPILE_FLAGS} -g0 -O3 -fno-stack-protector")
endif()

set(COMPILE_FLAGS "${COMPILE_FLAGS} -msse2 -fno-rtti -fvisibility=hidden -fvisibility-inlines-hidden -ffunction-sections -fdata-sections")

# Check Intel C++ compiler
if ("$ENV{CXX}" MATCHES "icpc")
    set(COMPILE_FLAGS "${COMPILE_FLAGS} \
        -fp-model=strict\
        -fasm-blocks\
        -fomit-frame-pointer\
        -Qoption,cpp,--treat_func_as_string_literal_cpp")

    set(LINK_FLAGS "${LINK_FLAGS} \
        -static-intel\
        -no-intel-extensions")

    if (NOT DEBUG)
        set(COMPILE_FLAGS "${COMPILE_FLAGS} -ipo")
        set(LINK_FLAGS "${LINK_FLAGS} -ipo")
    endif()
else()
    # Produce code optimized for the most common IA32/AMD64/EM64T processors.
    # As new processors are deployed in the marketplace, the behavior of this option will change.
    set(COMPILE_FLAGS "${COMPILE_FLAGS} -fpermissive -fno-sized-deallocation")

    # Check if not Clang compiler
    if (NOT "$ENV{CXX}" MATCHES "clang" AND NOT "$ENV{CXX}" MATCHES "zig")
        set(COMPILE_FLAGS "${COMPILE_FLAGS} -fno-gnu-unique")
    endif()
endif()

# GCC >= 8.3
if (CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 8.0)
    set(COMPILE_FLAGS "${COMPILE_FLAGS} -fcf-protection=none")
endif()

if (NOT DEBUG)
    set(LINK_FLAGS "${LINK_FLAGS} \
        -s -Wl,-gc-sections -Wl,--version-script=\"${PROJECT_SOURCE_DIR}/version_script.lds\"")
endif()

set(PROJECT_PUBLIC_DIR
    "$ENV{HLSDK}/common"
    "$ENV{HLSDK}/dlls"
    "$ENV{HLSDK}/engine"
    "$ENV{HLSDK}/pm_shared"
    "$ENV{METAMOD}"
    "$ENV{AMXX}"
)

file(GLOB_RECURSE MAIN_SRCS 
    "*.cpp" 
    "amxxsdk/*.cpp"
)

add_library(zeus SHARED)

if(UNIX)
    # Force 32-bit architecture
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -m32")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m32")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -m32")
    
    # Force static linking of the C++ standard library into the .so file
    target_link_options(zeus PRIVATE -static-libgcc -static-libstdc++)
endif()

target_include_directories(zeus PRIVATE
	${PROJECT_SOURCE_DIR}/compat
    ${PROJECT_PUBLIC_DIR}
)

target_compile_definitions(zeus PRIVATE
    _LINUX
    LINUX
    _GLIBCXX_USE_CXX11_ABI=0
)

target_sources(zeus PRIVATE
    ${MAIN_SRCS}
)

target_link_libraries(zeus PRIVATE
    rt
    m
    dl
)

if (USE_STATIC_LIBSTDC)
    target_compile_definitions(zeus PRIVATE BUILD_STATIC_LIBSTDC)
    set(LINK_FLAGS "${LINK_FLAGS} -static-libgcc -static-libstdc++")
endif()

# Ensure Position Independent Code is ON to prevent DT_TEXTREL warnings
set_target_properties(zeus PROPERTIES
    OUTPUT_NAME zeus_amxx_i386
    PREFIX ""
    COMPILE_FLAGS ${COMPILE_FLAGS}
    LINK_FLAGS ${LINK_FLAGS}
    POSITION_INDEPENDENT_CODE ON
)

# Force 64-bit Time Symbols on 32-bit compilation (Requires GLIBC 2.34+)
# target_compile_definitions(zeus PRIVATE
#     _FILE_OFFSET_BITS=64
#     _TIME_BITS=64
# )

# Add compiler options
target_compile_options(zeus PRIVATE -fpermissive)