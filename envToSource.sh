#!/bin/bash

if [[ "$OSTYPE" == "linux-gnu"* ]]; then
  export GCC_INC=""
  export LD_LIB=" -lcrypto "
  export EXE_SUFFIX=""
else
  export PATH=$PATH:__PATH_TO_GCC__:__PATH_TO_OPENSSL_BINARIES__
  export OPENSSL_INC=__PATH_TO_OPENSSL_INCLUDES__
  export OPENSSL_LIB_DIR=__PATH_TO_OPENSSL_LIB__
  export GCC_INC=" -I$OPENSSL_INC "
  export LD_LIB=" -L$OPENSSL_LIB_DIR -llibcrypto -lWs2_32 "
  export EXE_SUFFIX=".exe"
fi