#!/bin/bash

if [[ "$OSTYPE" == "linux-gnu"* ]]; then
  export GCC_INC=""
  export LD_LIB=" -lcrypto "
  export EXE_SUFFIX=""
else
  export PATH=$PATH:/drives/c/Program\ Files/mingw-w64/x86_64-7.2.0-posix-seh-rt_v5-rev1/mingw64/bin/:/drives/e/Applications/OpenSSL/OpenSSL-3.5.0/Windows/bin/
  export OPENSSL_INC=E:/Applications/OpenSSL/OpenSSL-3.5.0/Windows/include
  export OPENSSL_LIB_DIR=E:/Applications/OpenSSL/OpenSSL-3.5.0/Windows/lib
  export GCC_INC=" -I$OPENSSL_INC "
  export LD_LIB=" -L$OPENSSL_LIB_DIR -llibcrypto -lWs2_32 "
  export EXE_SUFFIX=".exe"
fi