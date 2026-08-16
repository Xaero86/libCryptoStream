#!/bin/bash

. envToSource.sh

rm -r $DELIVERY_DIR

mkdir -p $DELIVERY_LIB_DIR
mkdir -p $DELIVERY_INC_DIR

g++ -shared -std=c++17 -fPIC -o $DELIVERY_LIB_DIR/$LIB_FILE src/*.cpp -Isrc -IpublicInc $LIB_INC $LIB_LD

if [ $? -ne 0 ]
then
  exit 1
fi

cp publicInc/*.h $DELIVERY_INC_DIR/
