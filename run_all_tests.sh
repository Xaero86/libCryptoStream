#!/bin/bash

TOOLCHAIN="$1"

if [ -z "$TOOLCHAIN" ]
then
  echo "Usage: $0 {linux|mingw|msvc}"
  exit 1
fi

GLOBAL_STATUS="OK"

for file in ./test_*.sh; do 
  if [ -f "$file" ]; then 
    $file $TOOLCHAIN
    if [ $? -ne 0 ]
    then
      GLOBAL_STATUS="OK"
    fi
  fi 
done

echo "Global status=$GLOBAL_STATUS"
