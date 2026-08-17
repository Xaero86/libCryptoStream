#!/bin/bash

set -e

TOOLCHAIN="$1"

if [ -z "$TOOLCHAIN" ]
then
    echo "Usage: $0 {linux|mingw|msvc}"
    exit 1
fi

source "env/${TOOLCHAIN}.env"

if [ -z "$DELIVERY_LIB_DIR" -o -z "$DELIVERY_TESTS_DIR" ]
then
    echo "Invalid toolchain"
    exit 1
fi

if [ ! -d $DELIVERY_LIB_DIR -o ! -d $DELIVERY_TESTS_DIR ]
then
    echo "Compile library first"
    exit 1
fi

export PATH=$PATH:$DELIVERY_LIB_DIR/bin

EXE_TEST_EVP=testsimpleevpstream
BIN_DIR=./$DELIVERY_TESTS_DIR

TEST_DATA_DIR=./testData
REF_DIR=$TEST_DATA_DIR/ref
OUT_DIR=$TEST_DATA_DIR/out

rm -r $TEST_DATA_DIR/

mkdir -p $REF_DIR
mkdir -p $OUT_DIR

EVP_CLEAR_REF_1=evpClearRef1.bin
EVP_CLEAR_REF_2=evpClearRef2.bin
EVP_SEAL_SEEK_REF=evpSealSeek.bin
EVP_OPEN_SEEK_REF=evpOpenSeek.bin

EVP_KEY_PEM_REF=evpKeyRefPem.key
EVP_KEY_DER_REF=evpKeyRefDer.key
EVP_PUB_PEM_REF=evpPubRefPem.pub
EVP_PUB_DER_REF=evpPubRefDer.pub

EVP_SEAL_OUT=evpSealOut.cip
EVP_SEAL_IN=evpSealIn.cip

LOG_FILE=test.log

GLOBAL_STATUS="OK"

setFailStatus() {
  GLOBAL_STATUS="BAD"
}

compareFile() {
  if [[ "$(md5sum $1 | cut -f 1 -d ' ')" = "$(md5sum $2 | cut -f 1 -d ' ')" ]]
  then
    echo "OK"
  else
    echo "BAD !!!"
    setFailStatus
  fi
}

compareFileDiff() {
  if [[ "$(md5sum $1 | cut -f 1 -d ' ')" != "$(md5sum $2 | cut -f 1 -d ' ')" ]]
  then
    echo "OK"
  else
    echo "BAD !!!"
    setFailStatus
  fi
}

write_u16_be() {
  local v=$1
  local s=

  for shift in 8 0; do
    printf -v s '%s\\x%02x' "$s" $(( (v >> shift) & 0xff ))
  done

  printf '%b' "$s"
}

testSeal() {
  rm -f $OUT_DIR/*
  
  local type=$1
  shift
  local mode=$1
  shift
  local clearRef=$1
  shift
  local keyFile=$REF_DIR/$1
  shift
  local nbPub=$#
  local pubs=()
  for pub in "${@}"; do
    pubs+=($REF_DIR/$pub)
  done
  local title="Test seal$type $mode $clearRef (nb pub=$nbPub)"
  
  local refFile=$REF_DIR/$clearRef
  local outSealFile=$OUT_DIR/$EVP_SEAL_OUT
  
  local keyEncFile=$OUT_DIR/keyEnc.cip
  local keyDecFile=$OUT_DIR/keyDec.bin
  local encDataFile=$OUT_DIR/data.cip
  local decDataFile=$OUT_DIR/data.bin
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  local nbKeyPos=0
  local nbKeyLen=1
  local firstkeyLenPos=$(($nbKeyPos + $nbKeyLen))
  local keyLenLen=2
  local firstKeyPos=$(($firstkeyLenPos + $keyLenLen))
  local keyLen=256
  local ivLenPos=$(($firstkeyLenPos + $nbPub * ($keyLenLen + $keyLen)))
  local ivLenLen=2
  local ivPos=$(($ivLenPos + $ivLenLen))
  local ivLen=16
  local dataPos=$(($ivPos + $ivLen))
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_EVP $mode seal$type $refFile $outSealFile ${pubs[@]} 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outSealFile ]
    then
      echo -n "$title - open sealed: "
      NB_KEYS=$(dd if=$outSealFile bs=1 count=$nbKeyLen skip=$nbKeyPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ $NB_KEYS -ne $nbPub ]]
      then
        echo "BAD (nb keys=$NB_KEYS) !!!"
        setFailStatus
        return
      fi
      KEY_LEN=$(dd if=$outSealFile bs=1 count=$keyLenLen skip=$firstkeyLenPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ "0x$KEY_LEN" -ne $keyLen ]]
      then
        echo "BAD (key len=$KEY_LEN) !!!"
        setFailStatus
        return
      fi
      dd if=$outSealFile bs=1 count=$keyLen skip=$firstKeyPos 2>/dev/null > $keyEncFile
      IV_LEN=$(dd if=$outSealFile bs=1 count=$ivLenLen skip=$ivLenPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ "0x$IV_LEN" -ne 16 ]]
      then
        echo "BAD (iv len=$IV_LEN) !!!"
        setFailStatus
        return
      fi
      IV=$(dd if=$outSealFile bs=1 count=$ivLen skip=$ivPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      dd if=$outSealFile bs=1 skip=$dataPos 2>/dev/null > $encDataFile
      
      openssl pkeyutl -decrypt -in $keyEncFile -inkey $keyFile -out $keyDecFile 2>/dev/null
      if [ $? -ne 0 ]
      then
        echo "BAD (decrypt key) !!!"
        setFailStatus
        return
      fi
      KEY=$(hexdump -v -e '/1 "%02x"' $keyDecFile)
      openssl $mode -d -md sha256 -K $KEY -iv $IV -in $encDataFile -out $decDataFile
      if [ $? -ne 0 ]
      then
        echo "BAD (decrypt data) !!!"
        setFailStatus
        return
      fi
      echo "OK"
      echo -n "$title - Compare: "
      compareFile $refFile $decDataFile
    else
      echo "BAD !!!"
      setFailStatus
    fi
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testOpen() {
  rm -f $OUT_DIR/*
  
  local type=$1
  shift
  local mode=$1
  shift
  local testBAD=""
  if [ "$1" == "BAD" ]
  then
    testBAD=" BAD"
    shift
  fi
  local clearRef=$1
  shift
  local keyFile=$REF_DIR/$1
  shift
  local nbPub=$#
  local title="Test open$type $mode$testBAD $clearRef (nb pub=$nbPub)"
  
  local refFile=$REF_DIR/$clearRef
  local inSealFile=$OUT_DIR/$EVP_SEAL_IN
  
  local keyEncFile=$OUT_DIR/keyEnc.cip
  local keyDecFile=$OUT_DIR/keyDec.bin
  local encDataFile=$OUT_DIR/data.cip
  local decDataFile=$OUT_DIR/data.bin
  local ivFile=$OUT_DIR/iv.bin
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  head -c32 /dev/random > $keyDecFile
  head -c16 /dev/random > $ivFile
  KEY=$(hexdump -v -e '/1 "%02x"' $keyDecFile)
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)
  
  echo -n -e \\x$nbPub > $inSealFile
  
  for pub in $@
  do
    openssl pkeyutl -encrypt -in $keyDecFile -pubin -inkey $REF_DIR/$pub -out $keyEncFile 2>/dev/null
    if [ $? -ne 0 ]
    then
      echo "Prepare seal fail (encrypt key)"
      setFailStatus
      return
    fi
    local keyLen=$(wc -c < $keyEncFile)
    write_u16_be $keyLen >> $inSealFile
    cat $keyEncFile >> $inSealFile
  done
  
  local ivLen=$(wc -c < $ivFile)
  write_u16_be $ivLen >> $inSealFile
  cat $ivFile >> $inSealFile
  
  openssl $mode -e -md sha256 -K $KEY -iv $IV -in $refFile -out $encDataFile
  if [ $? -ne 0 ]
  then
    echo "Prepare seal fail (encrypt data)"
    setFailStatus
    return
  fi
  cat $encDataFile >> $inSealFile
  
  echo -n "$title: "
  if [ "X$testBAD" != "X BAD" ]
  then
    $BIN_DIR/$EXE_TEST_EVP $mode open$type $inSealFile $decDataFile $keyFile 2> $logFile
    if [ $? -eq 0 ]
    then
      echo "OK"
      echo -n "$title - Compare: "
      compareFile $refFile $decDataFile
    else
      echo "BAD !!!"
      cat $logFile
      setFailStatus
    fi
  else
    $BIN_DIR/$EXE_TEST_EVP $mode open$type $inSealFile $decDataFile $keyFile 2> $logFile
    if [ $? -ne 0 ]
    then
      echo "OK"
    else
      echo "BAD !!!"
      setFailStatus
    fi
  fi
}

testSealSeek() {
  rm -f $OUT_DIR/*
  
  local type=$1
  shift
  local mode=$1
  shift
  local clearRef=$1
  shift
  local seekSource=$1
  shift
  local keyFile=$REF_DIR/$1
  shift
  local nbPub=$#
  local pubs=()
  for pub in "${@}"; do
    pubs+=($REF_DIR/$pub)
  done
  local title="Test seal$type $mode $clearRef (nb pub=$nbPub)"
  
  local refFile=$REF_DIR/$clearRef
  local seekSourceFile=$REF_DIR/$seekSource
  local expectedFile=$REF_DIR/$EVP_SEAL_SEEK_REF
  local outSealFile=$OUT_DIR/$EVP_SEAL_OUT
  
  local keyEncFile=$OUT_DIR/keyEnc.cip
  local keyDecFile=$OUT_DIR/keyDec.bin
  local encDataFile=$OUT_DIR/data.cip
  local decDataFile=$OUT_DIR/data.bin
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  local nbKeyPos=0
  local nbKeyLen=1
  local firstkeyLenPos=$(($nbKeyPos + $nbKeyLen))
  local keyLenLen=2
  local firstKeyPos=$(($firstkeyLenPos + $keyLenLen))
  local keyLen=256
  local ivLenPos=$(($firstkeyLenPos + $nbPub * ($keyLenLen + $keyLen)))
  local ivLenLen=2
  local ivPos=$(($ivLenPos + $ivLenLen))
  local ivLen=16
  local dataPos=$(($ivPos + $ivLen))
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_EVP $mode sealSeek$type $refFile $outSealFile $seekSourceFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN ${pubs[@]} 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outSealFile ]
    then
      echo -n "$title - open sealed: "
      NB_KEYS=$(dd if=$outSealFile bs=1 count=$nbKeyLen skip=$nbKeyPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ $NB_KEYS -ne $nbPub ]]
      then
        echo "BAD (nb keys=$NB_KEYS) !!!"
        setFailStatus
        return
      fi
      KEY_LEN=$(dd if=$outSealFile bs=1 count=$keyLenLen skip=$firstkeyLenPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ "0x$KEY_LEN" -ne $keyLen ]]
      then
        echo "BAD (key len=$KEY_LEN) !!!"
        setFailStatus
        return
      fi
      dd if=$outSealFile bs=1 count=$keyLen skip=$firstKeyPos 2>/dev/null > $keyEncFile
      IV_LEN=$(dd if=$outSealFile bs=1 count=$ivLenLen skip=$ivLenPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [[ "0x$IV_LEN" -ne 16 ]]
      then
        echo "BAD (iv len=$IV_LEN) !!!"
        setFailStatus
        return
      fi
      IV=$(dd if=$outSealFile bs=1 count=$ivLen skip=$ivPos 2>/dev/null | hexdump -v -e '/1 "%02x"')
      dd if=$outSealFile bs=1 skip=$dataPos 2>/dev/null > $encDataFile
      
      openssl pkeyutl -decrypt -in $keyEncFile -inkey $keyFile -out $keyDecFile 2>/dev/null
      if [ $? -ne 0 ]
      then
        echo "BAD (decrypt key) !!!"
        setFailStatus
        return
      fi
      KEY=$(hexdump -v -e '/1 "%02x"' $keyDecFile)
      openssl $mode -d -md sha256 -K $KEY -iv $IV -in $encDataFile -out $decDataFile
      if [ $? -ne 0 ]
      then
        echo "BAD (decrypt data) !!!"
        setFailStatus
        return
      fi
      echo "OK"
      echo -n "$title - Compare: "
      compareFile $expectedFile $decDataFile
    else
      echo "BAD !!!"
      setFailStatus
    fi
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testOpenSeek() {
  rm -f $OUT_DIR/*
  
  local type=$1
  shift
  local mode=$1
  shift
  local clearRef=$1
  shift
  local keyFile=$REF_DIR/$1
  shift
  local nbPub=$#
  local title="Test openSeek$type $mode $clearRef (nb pub=$nbPub)"
  
  local refFile=$REF_DIR/$clearRef
  local expectedFile=$REF_DIR/$EVP_OPEN_SEEK_REF
  local inSealFile=$OUT_DIR/$EVP_SEAL_IN
  
  local keyEncFile=$OUT_DIR/keyEnc.cip
  local keyDecFile=$OUT_DIR/keyDec.bin
  local encDataFile=$OUT_DIR/data.cip
  local decDataFile=$OUT_DIR/data.bin
  local ivFile=$OUT_DIR/iv.bin
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  head -c32 /dev/random > $keyDecFile
  head -c16 /dev/random > $ivFile
  KEY=$(hexdump -v -e '/1 "%02x"' $keyDecFile)
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)
  
  echo -n -e \\x$nbPub > $inSealFile
  
  for pub in $@
  do
    openssl pkeyutl -encrypt -in $keyDecFile -pubin -inkey $REF_DIR/$pub -out $keyEncFile 2>/dev/null
    if [ $? -ne 0 ]
    then
      echo "Prepare seal fail (encrypt key)"
      setFailStatus
      return
    fi
    local keyLen=$(wc -c < $keyEncFile)
    write_u16_be $keyLen >> $inSealFile
    cat $keyEncFile >> $inSealFile
  done
  
  local ivLen=$(wc -c < $ivFile)
  write_u16_be $ivLen >> $inSealFile
  cat $ivFile >> $inSealFile
  
  openssl $mode -e -md sha256 -K $KEY -iv $IV -in $refFile -out $encDataFile
  if [ $? -ne 0 ]
  then
    echo "Prepare seal fail (encrypt data)"
    setFailStatus
    return
  fi
  cat $encDataFile >> $inSealFile
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_EVP $mode openSeek$type $inSealFile $decDataFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN $keyFile 2> $OUT_DIR/$LOG_FILE
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $expectedFile $decDataFile
  else
    echo "BAD !!!"
    cat $OUT_DIR/$LOG_FILE
    setFailStatus
  fi
}

# 1048847 is a prime number greater then 1024^2
head -c1048847 /dev/random > $REF_DIR/$EVP_CLEAR_REF_1
head -c102400 /dev/random > $REF_DIR/$EVP_CLEAR_REF_2

# Private key
openssl genpkey -quiet -out $REF_DIR/$EVP_KEY_PEM_REF -outform PEM -algorithm RSA -pkeyopt rsa_keygen_bits:2048
openssl genpkey -quiet -out $REF_DIR/$EVP_KEY_DER_REF -outform DER -algorithm RSA -pkeyopt rsa_keygen_bits:2048

# Public key
openssl rsa -pubout -in $REF_DIR/$EVP_KEY_PEM_REF -out $REF_DIR/$EVP_PUB_PEM_REF 2>/dev/null
openssl rsa -pubout -in $REF_DIR/$EVP_KEY_DER_REF -out $REF_DIR/$EVP_PUB_DER_REF -outform DER 2>/dev/null

# prepare seek test
SEEK_DEB_POS=45
SEEK_DEB_LEN=100
SEEK_CUR_POS=459
SEEK_CUR_LEN=30
SEEK_END_POS=-4000
SEEK_END_LEN=347

cp $REF_DIR/$EVP_CLEAR_REF_1 $REF_DIR/$EVP_SEAL_SEEK_REF

SEEK_FILE_LEN=$(wc -c < $REF_DIR/$EVP_CLEAR_REF_1)
dd if=$REF_DIR/$EVP_CLEAR_REF_2 bs=1 count=$SEEK_DEB_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$SEEK_DEB_POS count=$SEEK_DEB_LEN of=$REF_DIR/$EVP_SEAL_SEEK_REF 2>/dev/null
dd if=$REF_DIR/$EVP_CLEAR_REF_2 bs=1 count=$SEEK_CUR_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$(($SEEK_DEB_POS + $SEEK_DEB_LEN + $SEEK_CUR_POS)) count=$SEEK_CUR_LEN of=$REF_DIR/$EVP_SEAL_SEEK_REF 2>/dev/null
dd if=$REF_DIR/$EVP_CLEAR_REF_2 bs=1 count=$SEEK_END_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$(($SEEK_FILE_LEN + $SEEK_END_POS)) count=$SEEK_END_LEN of=$REF_DIR/$EVP_SEAL_SEEK_REF 2>/dev/null

dd if=$REF_DIR/$EVP_CLEAR_REF_1 bs=1 count=$SEEK_DEB_LEN skip=$SEEK_DEB_POS 2>/dev/null >$REF_DIR/$EVP_OPEN_SEEK_REF
dd if=$REF_DIR/$EVP_CLEAR_REF_1 bs=1 count=$SEEK_CUR_LEN skip=$(($SEEK_DEB_POS + $SEEK_DEB_LEN + $SEEK_CUR_POS)) 2>/dev/null >>$REF_DIR/$EVP_OPEN_SEEK_REF
dd if=$REF_DIR/$EVP_CLEAR_REF_1 bs=1 count=$SEEK_END_LEN skip=$(($SEEK_FILE_LEN + $SEEK_END_POS)) 2>/dev/null >>$REF_DIR/$EVP_OPEN_SEEK_REF

set +e

testSeal 1 aes-256-cbc $EVP_CLEAR_REF_1 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF
testSeal 2 aes-256-cbc $EVP_CLEAR_REF_2 $EVP_KEY_DER_REF $EVP_PUB_DER_REF
testSeal 2 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_KEY_DER_REF $EVP_PUB_DER_REF
testSeal 1 aes-256-ctr $EVP_CLEAR_REF_2 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF

testOpen 1 aes-256-cbc $EVP_CLEAR_REF_1 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF
testOpen 2 aes-256-cbc $EVP_CLEAR_REF_2 $EVP_KEY_DER_REF $EVP_PUB_DER_REF
testOpen 2 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_KEY_DER_REF $EVP_PUB_DER_REF
testOpen 1 aes-256-ctr $EVP_CLEAR_REF_2 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF

testSeal 1 aes-256-cbc $EVP_CLEAR_REF_1 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF $EVP_PUB_DER_REF
testSeal 1 aes-256-ctr $EVP_CLEAR_REF_2 $EVP_KEY_DER_REF $EVP_PUB_DER_REF $EVP_PUB_PEM_REF

testSealSeek 1 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_CLEAR_REF_2 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF
testSealSeek 2 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_CLEAR_REF_2 $EVP_KEY_DER_REF $EVP_PUB_DER_REF

testOpenSeek 1 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_KEY_DER_REF $EVP_PUB_DER_REF
testOpenSeek 2 aes-256-ctr $EVP_CLEAR_REF_1 $EVP_KEY_PEM_REF $EVP_PUB_PEM_REF

echo "evpStream status=$GLOBAL_STATUS"

[ "$GLOBAL_STATUS" == "OK" ]
