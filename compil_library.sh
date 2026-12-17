#!/bin/bash

set -e

TOOLCHAIN="$1"

CONFIGURATION="Release"

if [ $# -gt 1 ]
then
  if [ $2 == "debug" ]
  then
    CONFIGURATION="Debug"
  fi
fi

if [ -z "$TOOLCHAIN" ]
then
    echo "Usage: $0 {linux|mingw|msvc|android}"
    exit 1
fi

source "env/${TOOLCHAIN}.env"

if [ -z "$BUILD_DIR" -o -z "$DELIVERY_DIR" ]
then
    echo "Invalid toolchain"
    exit 1
fi

CRYPTOSTREAM_LIBRARY_TYPE=${CRYPTOSTREAM_LIBRARY_TYPE:-SHARED}

CMAKE_ARGS=(
    -S .
    -B "$BUILD_DIR"
    -DBUILD_TESTS=OFF
    -G "$CMAKE_GENERATOR"
    -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TYPE"
    -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR" \
    -DOPENSSL_INCLUDE_DIR="$OPENSSL_INCLUDE_DIR" \
    -DOPENSSL_CRYPTO_LIBRARY="$OPENSSL_CRYPTO_LIBRARY" \
    -DCRYPTOSTREAM_LIBRARY_TYPE="$CRYPTOSTREAM_LIBRARY_TYPE"
)

# ------------------------------------------------------------
# Cross compilation
# ------------------------------------------------------------

if [ -n "$CMAKE_TOOLCHAIN_FILE" ]; then
    CMAKE_ARGS+=(
        "-DCMAKE_TOOLCHAIN_FILE=$CMAKE_TOOLCHAIN_FILE"
    )
fi

# ------------------------------------------------------------
# Android
# ------------------------------------------------------------

if [ -n "$ANDROID_ABI" ]; then
    CMAKE_ARGS+=(
        "-DANDROID_ABI=$ANDROID_ABI"
    )
fi

if [ -n "$ANDROID_PLATFORM" ]; then
    CMAKE_ARGS+=(
        "-DANDROID_PLATFORM=$ANDROID_PLATFORM"
    )
fi

if [ -n "$ANDROID_NDK" ]; then
    CMAKE_ARGS+=(
        "-DANDROID_NDK=$ANDROID_NDK"
    )
fi

CMAKE_ARGS+=(
  #    "--debug-find"
)
cmake "${CMAKE_ARGS[@]}"

#cmake \
#    -S . \
#    -B "$BUILD_DIR" \
#    -DBUILD_TESTS=OFF \
#    -G "$CMAKE_GENERATOR" \
#    -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TYPE"

cmake --build "$BUILD_DIR" --config "$CONFIGURATION"
cmake --install "$BUILD_DIR" --config "$CONFIGURATION" --prefix "$DELIVERY_DIR"
