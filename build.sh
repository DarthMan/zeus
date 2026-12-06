#!/bin/bash

main()
{
    CC=gcc
    CXX=g++
    ZIG_FLAGS=""

    if [[ "$*" =~ "--help" ]]; then
        help
        exit 0;
    fi

    n=0
    args=()
    for i in "$@"
    do
    case $i in
        -j=*|--jobs=*)
            jobs="-j${i#*=}"
            shift
        ;;
        -c=*|--compiler=*)
            C="${i#*=}"
            shift
        ;;
        *)
        args[$n]="$i"
        ((++n))
        ;;
    esac
    done

    case "$C" in
        ("intel"|"icc")    CC=icc CXX=icpc ;;
        ("gcc"|"g++")      CC=gcc CXX=g++ ;;
        ("clang"|"llvm")   CC=clang CXX=clang++ ;;
        ("zig")            CC="$HOME/zig-linux-x86_64-0.13.0/zig cc" 
                           CXX="$HOME/zig-linux-x86_64-0.13.0/zig c++"
                           ZIG_FLAGS="-target x86-linux-gnu.2.31" ;;
        *)
        ;;
    esac

    rm -rf build
    mkdir build
    pushd build &> /dev/null
    
    # Injecting ZIG_FLAGS directly into CMake variables so they can never be dropped
    CC="$CC" CXX="$CXX" cmake "${args[@]}" \
        -DCMAKE_C_FLAGS="$ZIG_FLAGS" \
        -DCMAKE_CXX_FLAGS="$ZIG_FLAGS" \
        -DCMAKE_SHARED_LINKER_FLAGS="$ZIG_FLAGS" \
        ..
        
    make ${jobs}
    popd > /dev/null
}

help()
{
    printf "Usage: ./build.sh <options>\n\n"
    printf "  -c= | --compiler=<icc|gcc|clang|zig> - Select preferred C/C++ compiler to build\n"
    printf "  -j= | --jobs=<N>                     - Specifies the number of jobs to run simultaneously\n\n"
}

# Initialize
main "$@"

# Exit normally
exit 0