#!/bin/bash

set -e

TOOLCHAIN="$1"

if [ -z "$TOOLCHAIN" ]
then
    echo "Usage: $0 {linux|mingw|msvc|android}"
    exit 1
fi

source "env/${TOOLCHAIN}.env"

if [ -z "$BUILD_DIR" -o -z "$DELIVERY_TESTS_DIR" ]
then
    echo "Invalid toolchain"
    exit 1
fi

cmake \
    -S . \
    -B "$BUILD_DIR" \
    -DBUILD_TESTS=ON \
    -G "$CMAKE_GENERATOR" \
    -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TYPE" \
    -DDELIVERY_DIR="$DELIVERY_DIR" \
    -DIMPORT_LIB_NAME="$IMPORT_LIB_NAME" \
    -DRUNTIME_LIB_NAME="$RUNTIME_LIB_NAME"

cmake --build "$BUILD_DIR" --config Release
cmake --install "$BUILD_DIR" --config Release --prefix "$DELIVERY_DIR"
