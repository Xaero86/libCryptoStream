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

if [ -d $BUILD_DIR ]
then
    rm -r $BUILD_DIR
fi

if [ -d $DELIVERY_DIR ]
then
    rm -r $DELIVERY_DIR
fi
