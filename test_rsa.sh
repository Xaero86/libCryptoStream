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

EXE_TEST_RSA=testrsa
BIN_DIR=./$DELIVERY_TESTS_DIR

TEST_DATA_DIR=./testData
REF_DIR=$TEST_DATA_DIR/ref
OUT_DIR=$TEST_DATA_DIR/out

rm -r $TEST_DATA_DIR/

mkdir -p $REF_DIR
mkdir -p $OUT_DIR

RSA_CLEAR_REF=rsaClearRef.bin
RSA_KEY_PEM_REF=rsaKeyRefPem.key
RSA_KEY_DER_REF=rsaKeyRefDer.key
RSA_PUB_PEM_REF=rsaPubRefPem.pub
RSA_PUB_DER_REF=rsaPubRefDer.pub
RSA_ENCRYPT_REF_PEM=rsaEncryptRefPem.cip
RSA_ENCRYPT_REF_DER=rsaEncryptRefDer.cip
RSA_SIG_DATA_REF=rsaSigDataRef.bin
RSA_KEY_PEM_REF_SIG=rsaKeyRefPem.sig
RSA_KEY_DER_REF_SIG=rsaKeyRefDer.sig

RSA_KEY_OUT=rsaKeyOut.key
RSA_PUB_OUT=rsaPubOut.pub
RSA_ENC_OUT=rsaEncryptOut.cip
RSA_DEC_OUT=rsaDecryptOut.bin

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

testGeneratePrivateKey() {
  rm -f $OUT_DIR/*
  
  local format=$1
  local genMode=$2
  local title="Test generate private key $genMode $format"
  
  local keyFile=$OUT_DIR/$RSA_KEY_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA genKey$genMode $format $keyFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $keyFile ]
    then
      echo -n "$title - Check: "
      openssl rsa -in $keyFile -noout 2>/dev/null
      if [ $? -eq 0 ]
      then
        echo "OK"
      else
        echo "BAD !!!"
        setFailStatus
      fi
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

testGeneratePublicKey() {
  rm -f $OUT_DIR/*
  
  local format=$1
  local genMode=$2
  local keyFile=$REF_DIR/$3
  local sigFile=$REF_DIR/$4
  local sigDataFile=$REF_DIR/$RSA_SIG_DATA_REF
  local title="Test generate public key $genMode $format"
  
  local outPubFile=$OUT_DIR/$RSA_PUB_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA genPub$genMode $format $keyFile $outPubFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outPubFile ]
    then
      echo -n "$title - Check: "
      openssl pkeyutl -verify -pubin -inkey $outPubFile -in $sigDataFile -sigfile $sigFile > /dev/null 2>&1
      if [ $? -eq 0 ]
      then
        echo "OK"
      else
        echo "BAD !!!"
        setFailStatus
      fi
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

testReadKey() {
  rm -f $OUT_DIR/*
  
  local keyFile=$REF_DIR/$1
  local title="Test read key"
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA readKey $keyFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testReadPub() {
  rm -f $OUT_DIR/*
  
  local pubFile=$REF_DIR/$1
  local title="Test read pub"
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA readPub $pubFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testRsaEncryptFile() {
  rm -f $OUT_DIR/*
  
  local keyFile=$REF_DIR/$1
  local pubFile=$REF_DIR/$2
  local refFile=$REF_DIR/$RSA_CLEAR_REF
  local outEncFile=$OUT_DIR/$RSA_ENC_OUT
  local outDecFile=$OUT_DIR/$RSA_DEC_OUT
  local title="Test encrypt $1"
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA enc $pubFile $refFile $outEncFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    openssl pkeyutl -pkeyopt rsa_padding_mode:oeap -decrypt -in $outEncFile -inkey $keyFile -out $outDecFile 2>/dev/null
    if [ $? -eq 0 ]
    then
      echo -n "$title - Compare: "
      compareFile $refFile $outDecFile
    else
      echo "$title - Cannot decrypt"
      setFailStatus
    fi
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testRsaDecryptFile() {
  rm -f $OUT_DIR/*
  
  local keyFile=$REF_DIR/$1
  local encFile=$REF_DIR/$2
  local refFile=$REF_DIR/$RSA_CLEAR_REF
  local outDecFile=$OUT_DIR/$RSA_DEC_OUT
  local title="Test decrypt $1"
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA dec $keyFile $encFile $outDecFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $refFile $outDecFile
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testRsaDecryptFileBAD() {
  rm -f $OUT_DIR/*
  
  local keyFile=$REF_DIR/$1
  local encFile=$REF_DIR/$2
  local refFile=$REF_DIR/$RSA_CLEAR_REF
  local outDecFile=$OUT_DIR/$RSA_DEC_OUT
  local title="Test decrypt BAD"
  
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_RSA decBAD $keyFile $encFile $outDecFile 2> $logFile
  if [ $? -ne 0 ]
  then
    echo "OK"
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

# 211 is a prime number lesser then 214
# 59 is a prime number lesser then 64
head -c211 /dev/random > $REF_DIR/$RSA_CLEAR_REF
head -c59 /dev/random > $REF_DIR/$RSA_SIG_DATA_REF
# Private key
openssl genpkey -quiet -out $REF_DIR/$RSA_KEY_PEM_REF -outform PEM -algorithm RSA -pkeyopt rsa_keygen_bits:2048
openssl genpkey -quiet -out $REF_DIR/$RSA_KEY_DER_REF -outform DER -algorithm RSA -pkeyopt rsa_keygen_bits:2048

# Public key
openssl rsa -pubout -in $REF_DIR/$RSA_KEY_PEM_REF -out $REF_DIR/$RSA_PUB_PEM_REF 2>/dev/null
openssl rsa -pubout -in $REF_DIR/$RSA_KEY_DER_REF -out $REF_DIR/$RSA_PUB_DER_REF -outform DER 2>/dev/null

# Signature
openssl pkeyutl -sign -inkey $REF_DIR/$RSA_KEY_PEM_REF -in $REF_DIR/$RSA_SIG_DATA_REF -out $REF_DIR/$RSA_KEY_PEM_REF_SIG
openssl pkeyutl -sign -inkey $REF_DIR/$RSA_KEY_DER_REF -in $REF_DIR/$RSA_SIG_DATA_REF -out $REF_DIR/$RSA_KEY_DER_REF_SIG

# Encrypted
openssl pkeyutl -pkeyopt rsa_padding_mode:oeap -encrypt -pubin -in $REF_DIR/$RSA_CLEAR_REF -inkey $REF_DIR/$RSA_PUB_PEM_REF -out $REF_DIR/$RSA_ENCRYPT_REF_PEM
openssl pkeyutl -pkeyopt rsa_padding_mode:oeap -encrypt -pubin -in $REF_DIR/$RSA_CLEAR_REF -inkey $REF_DIR/$RSA_PUB_DER_REF -out $REF_DIR/$RSA_ENCRYPT_REF_DER

set +e

testGeneratePrivateKey PEM 1
testGeneratePrivateKey PEM 2
testGeneratePrivateKey DER 1
testGeneratePrivateKey DER 2
testGeneratePublicKey PEM 1 $RSA_KEY_PEM_REF $RSA_KEY_PEM_REF_SIG
testGeneratePublicKey PEM 2 $RSA_KEY_PEM_REF $RSA_KEY_PEM_REF_SIG
testGeneratePublicKey DER 1 $RSA_KEY_DER_REF $RSA_KEY_DER_REF_SIG
testGeneratePublicKey DER 2 $RSA_KEY_DER_REF $RSA_KEY_DER_REF_SIG
testReadKey $RSA_KEY_PEM_REF
testReadKey $RSA_KEY_DER_REF
testReadPub $RSA_PUB_PEM_REF
testReadPub $RSA_PUB_DER_REF
testRsaEncryptFile $RSA_KEY_PEM_REF $RSA_PUB_PEM_REF
testRsaEncryptFile $RSA_KEY_DER_REF $RSA_PUB_DER_REF
testRsaDecryptFile $RSA_KEY_PEM_REF $RSA_ENCRYPT_REF_PEM
testRsaDecryptFile $RSA_KEY_DER_REF $RSA_ENCRYPT_REF_DER
testRsaDecryptFileBAD $RSA_KEY_DER_REF $RSA_ENCRYPT_REF_PEM

echo "rsa status=$GLOBAL_STATUS"

[ "$GLOBAL_STATUS" == "OK" ]
