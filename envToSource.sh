#!/bin/bash

export OPENSSL_LIB=crypto
export LIB_NAME=cryptostream
export DELIVERY_DIR=./delivery
export DELIVERY_LIB_DIR=$DELIVERY_DIR/lib
export DELIVERY_INC_DIR=$DELIVERY_DIR/include

if [[ "$OSTYPE" == "linux-gnu"* ]]; then
  export GCC_HOME=""
  export LIB_INC=""
  export LIB_LD=""
  export LIB_SUFFIX=".so"
  export LIB_FILE=lib${LIB_NAME}${LIB_SUFFIX}
  export EXE_INC=" -I$DELIVERY_INC_DIR "
  export EXE_LD=" -L$DELIVERY_LIB_DIR -l$LIB_NAME -l$OPENSSL_LIB "
  export EXE_SUFFIX=""
  export LD_LIBRARY_PATH=$DELIVERY_LIB_DIR
else
  export GCC_HOME=/drives/c/Program\ Files/mingw-w64/x86_64-7.2.0-posix-seh-rt_v5-rev1/mingw64/bin/
  export OPENSSL_HOME_DIR=E:/Applications/OpenSSL/OpenSSL-3.5.0/Windows
  export OPENSSL_HOME_DIR_BASH=/drives/e/Applications/OpenSSL/OpenSSL-3.5.0/Windows
  export OPENSSL_INC_DIR=$OPENSSL_HOME_DIR/include
  export OPENSSL_LIB_DIR=$OPENSSL_HOME_DIR/lib
  export OPENSSL_BIN_DIR=$OPENSSL_HOME_DIR_BASH/bin
  export LIB_INC=" -I$OPENSSL_INC_DIR "
  export LIB_LD=" -L$OPENSSL_LIB_DIR -llibcrypto -lws2_32 "
  export LIB_SUFFIX=".dll"
  export LIB_FILE=lib${LIB_NAME}${LIB_SUFFIX}
  export EXE_INC=" -I$OPENSSL_INC_DIR -I$DELIVERY_INC_DIR "
  export EXE_LD=" -L$OPENSSL_LIB_DIR -llib$OPENSSL_LIB -L$DELIVERY_LIB_DIR -llib$LIB_NAME "
  export EXE_SUFFIX=".exe"
  export PATH=$PATH:$GCC_HOME:$OPENSSL_BIN_DIR:$DELIVERY_LIB_DIR
fi