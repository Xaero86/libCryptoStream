#!/bin/bash

set -e

TOOLCHAIN="$1"

if [ -z "$TOOLCHAIN" ]
then
    echo "Usage: $0 {linux|mingw|msvc}"
    exit 1
fi

source "env/${TOOLCHAIN}.env"

if [ -z "$BUILD_DIR" -o -z "$DELIVERY_DIR" ]
then
    echo "Invalid toolchain"
    exit 1
fi

cmake \
    -S . \
    -B "$BUILD_DIR" \
    -DBUILD_TESTS=OFF \
    -G "$CMAKE_GENERATOR" \
    -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TYPE"

cmake --build "$BUILD_DIR" --config Release
cmake --install "$BUILD_DIR" --config Release --prefix "$DELIVERY_DIR"
