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

EXE_TEST_AES=testaesstream
BIN_DIR=./$DELIVERY_TESTS_DIR

TEST_DATA_DIR=./testData
REF_DIR=$TEST_DATA_DIR/ref
OUT_DIR=$TEST_DATA_DIR/out

rm -r $TEST_DATA_DIR/

mkdir -p $REF_DIR
mkdir -p $OUT_DIR

AES_CLEAR_REF_1=aesClearRef1.bin
AES_CLEAR_REF_2=aesClearRef2.bin
AES_ENC_SEEK_REF=aesEncryptSeek.bin
AES_DEC_SEEK_REF=aesDecryptSeek.bin
AES_ENCRYPT_REF=aesEncryptRef.cip
AES_ENCRYPT_OUT=aesEncryptOut.cip
AES_DECRYPT_OUT=aesDecryptOut.bin

AES_SALT_FILE=aesSalt.bin
AES_IV_OUT=aesIv.bin
AES_TAG_OUT=aesTag.bin

LOG_FILE=test.log

PASSPHRASE="LongAndSecurePassword"
head -c16 /dev/random > $REF_DIR/$AES_SALT_FILE
SALT_BIN=$(hexdump -v -e '/1 "%02x"' $REF_DIR/$AES_SALT_FILE)

MASTER_KEY=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:$PASSPHRASE -kdfopt hexsalt:$SALT_BIN -kdfopt iter:100000 PBKDF2 | sed 's/[:\r\n]//g')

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

testEncrypt1() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test encrypt 1 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode e1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile $ivFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile -a -f $ivFile ]
    then
      IV=$(hexdump -v -e '/1 "%02x"' $ivFile)
      openssl $mode -d -md sha256 -K $MASTER_KEY -iv $IV -in $outEncFile -out $outDecFile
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
      setFailStatus
    fi
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testEncrypt2() {
  rm -f $OUT_DIR/*

  local mode=$1
  local clearRef=$2
  local title="Test encrypt 2 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode e2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile ]
    then
      tail -c +$((IV_SIZE+1)) $outEncFile > ${outEncFile}.truncated
      IV=$(hexdump -v -n$IV_SIZE -e '/1 "%02x"' $outEncFile)
      openssl $mode -d -md sha256 -K $MASTER_KEY -iv $IV -in ${outEncFile}.truncated -out $outDecFile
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
      setFailStatus
    fi
  else
    echo "BAD !!!"
    cat $logFile
    setFailStatus
  fi
}

testDecrypt1() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt 1 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  
  head -c$IV_SIZE /dev/random > $ivFile
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)

  openssl $mode -md sha256 -K $MASTER_KEY -iv $IV -in $refFile -out $outEncFile
  if [ $? -ne 0 ]
  then
    echo "$title - Cannot encrypt ref"
    setFailStatus
    return
  fi
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode d1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile $ivFile 2> $OUT_DIR/$LOG_FILE
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $refFile $outDecFile
  else
    echo "BAD !!!"
    cat $OUT_DIR/$LOG_FILE
    setFailStatus
  fi
}

testDecrypt2() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt 2 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile_temp=$OUT_DIR/${AES_ENCRYPT_OUT}_temp
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  
  head -c$IV_SIZE /dev/random > $ivFile
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)

  openssl $mode -md sha256 -K $MASTER_KEY -iv $IV -in $refFile -out $outEncFile_temp
  if [ $? -ne 0 ]
  then
    echo "$title - Cannot encrypt ref"
    setFailStatus
    return
  fi
  cat $ivFile $outEncFile_temp >> $outEncFile
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode d2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile 2> $OUT_DIR/$LOG_FILE
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $refFile $outDecFile
  else
    echo "BAD !!!"
    cat $OUT_DIR/$LOG_FILE
    setFailStatus
  fi
}

testEncrypt1Seek() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local seekSource=$3
  local title="Test encrypt Seek 1 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local seekSourceFile=$REF_DIR/$seekSource
  local expectedFile=$REF_DIR/$AES_ENC_SEEK_REF
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  local logFile=$OUT_DIR/$LOG_FILE
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode es1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile $ivFile $seekSourceFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile -a -f $ivFile ]
    then
      IV=$(hexdump -v -e '/1 "%02x"' $ivFile)
      openssl $mode -d -md sha256 -K $MASTER_KEY -iv $IV -in $outEncFile -out $outDecFile
      if [ $? -eq 0 ]
      then
        echo -n "$title - Compare: "
        compareFile $expectedFile $outDecFile
      else
        echo "$title - Cannot decrypt"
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

testEncrypt2Seek() {
  rm -f $OUT_DIR/*

  local mode=$1
  local clearRef=$2
  local seekSource=$3
  local title="Test encrypt Seek 2 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local seekSourceFile=$REF_DIR/$seekSource
  local expectedFile=$REF_DIR/$AES_ENC_SEEK_REF
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode es2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile $seekSourceFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile ]
    then
      tail -c +$((IV_SIZE+1)) $outEncFile > ${outEncFile}.truncated
      IV=$(hexdump -v -n$IV_SIZE -e '/1 "%02x"' $outEncFile)
      openssl $mode -d -md sha256 -K $MASTER_KEY -iv $IV -in ${outEncFile}.truncated -out $outDecFile
      if [ $? -eq 0 ]
      then
        echo -n "$title - Compare: "
        compareFile $expectedFile $outDecFile
      else
        echo "$title - Cannot decrypt"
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

testDecrypt1Seek() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt Seek 1 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local expectedFile=$REF_DIR/$AES_DEC_SEEK_REF
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  
  head -c$IV_SIZE /dev/random > $ivFile
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)

  openssl $mode -md sha256 -K $MASTER_KEY -iv $IV -in $refFile -out $outEncFile
  if [ $? -ne 0 ]
  then
    echo "$title - Cannot encrypt ref"
    setFailStatus
    return
  fi
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode ds1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile $ivFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN 2> $OUT_DIR/$LOG_FILE
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $expectedFile $outDecFile
  else
    echo "BAD !!!"
    cat $OUT_DIR/$LOG_FILE
    setFailStatus
  fi
}

testDecrypt2Seek() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt Seek 2 $mode (file: $clearRef)"
  
  local refFile=$REF_DIR/$clearRef
  local expectedFile=$REF_DIR/$AES_DEC_SEEK_REF
  local outEncFile_temp=$OUT_DIR/${AES_ENCRYPT_OUT}_temp
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  
  head -c$IV_SIZE /dev/random > $ivFile
  IV=$(hexdump -v -e '/1 "%02x"' $ivFile)

  openssl $mode -md sha256 -K $MASTER_KEY -iv $IV -in $refFile -out $outEncFile_temp
  if [ $? -ne 0 ]
  then
    echo "$title - Cannot encrypt ref"
    setFailStatus
    return
  fi
  cat $ivFile $outEncFile_temp >> $outEncFile
  
  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode ds2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile $SEEK_DEB_POS $SEEK_DEB_LEN $SEEK_CUR_POS $SEEK_CUR_LEN $SEEK_END_POS $SEEK_END_LEN 2> $OUT_DIR/$LOG_FILE
  if [ $? -eq 0 ]
  then
    echo "OK"
    echo -n "$title - Compare: "
    compareFile $expectedFile $outDecFile
  else
    echo "BAD !!!"
    cat $OUT_DIR/$LOG_FILE
    setFailStatus
  fi
}

# 1048847 is a prime number greater then 1024^2
head -c1048847 /dev/random > $REF_DIR/$AES_CLEAR_REF_1
head -c102400 /dev/random > $REF_DIR/$AES_CLEAR_REF_2

# prepare seek test
SEEK_DEB_POS=45
SEEK_DEB_LEN=100
SEEK_CUR_POS=459
SEEK_CUR_LEN=30
SEEK_END_POS=-4000
SEEK_END_LEN=347

cp $REF_DIR/$AES_CLEAR_REF_1 $REF_DIR/$AES_ENC_SEEK_REF

SEEK_FILE_LEN=$(wc -c < $REF_DIR/$AES_CLEAR_REF_1)
dd if=$REF_DIR/$AES_CLEAR_REF_2 bs=1 count=$SEEK_DEB_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$SEEK_DEB_POS count=$SEEK_DEB_LEN of=$REF_DIR/$AES_ENC_SEEK_REF 2>/dev/null
dd if=$REF_DIR/$AES_CLEAR_REF_2 bs=1 count=$SEEK_CUR_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$(($SEEK_DEB_POS + $SEEK_DEB_LEN + $SEEK_CUR_POS)) count=$SEEK_CUR_LEN of=$REF_DIR/$AES_ENC_SEEK_REF 2>/dev/null
dd if=$REF_DIR/$AES_CLEAR_REF_2 bs=1 count=$SEEK_END_LEN 2>/dev/null | dd conv=notrunc bs=1 seek=$(($SEEK_FILE_LEN + $SEEK_END_POS)) count=$SEEK_END_LEN of=$REF_DIR/$AES_ENC_SEEK_REF 2>/dev/null

dd if=$REF_DIR/$AES_CLEAR_REF_1 bs=1 count=$SEEK_DEB_LEN skip=$SEEK_DEB_POS 2>/dev/null >$REF_DIR/$AES_DEC_SEEK_REF
dd if=$REF_DIR/$AES_CLEAR_REF_1 bs=1 count=$SEEK_CUR_LEN skip=$(($SEEK_DEB_POS + $SEEK_DEB_LEN + $SEEK_CUR_POS)) 2>/dev/null >>$REF_DIR/$AES_DEC_SEEK_REF
dd if=$REF_DIR/$AES_CLEAR_REF_1 bs=1 count=$SEEK_END_LEN skip=$(($SEEK_FILE_LEN + $SEEK_END_POS)) 2>/dev/null >>$REF_DIR/$AES_DEC_SEEK_REF

set +e

#######################
## CBC ENCRYPT
IV_SIZE=16
testEncrypt1 aes-256-cbc $AES_CLEAR_REF_1
testEncrypt2 aes-256-cbc $AES_CLEAR_REF_1
testEncrypt1 aes-256-cbc $AES_CLEAR_REF_2
testEncrypt2 aes-256-cbc $AES_CLEAR_REF_2

#######################
## CTR ENCRYPT
IV_SIZE=16
testEncrypt1 aes-256-ctr $AES_CLEAR_REF_1
testEncrypt2 aes-256-ctr $AES_CLEAR_REF_1
testEncrypt1 aes-256-ctr $AES_CLEAR_REF_2
testEncrypt2 aes-256-ctr $AES_CLEAR_REF_2

#######################
## CBC DECRYPT
IV_SIZE=16
testDecrypt1 aes-256-cbc $AES_CLEAR_REF_1
testDecrypt2 aes-256-cbc $AES_CLEAR_REF_1
testDecrypt1 aes-256-cbc $AES_CLEAR_REF_2
testDecrypt2 aes-256-cbc $AES_CLEAR_REF_2

#######################
## CTR DECRYPT
IV_SIZE=16
testDecrypt1 aes-256-ctr $AES_CLEAR_REF_1
testDecrypt2 aes-256-ctr $AES_CLEAR_REF_1
testDecrypt1 aes-256-ctr $AES_CLEAR_REF_2
testDecrypt2 aes-256-ctr $AES_CLEAR_REF_2

#######################
## CTR ENCRYPT SEEK
IV_SIZE=16
testEncrypt1Seek aes-256-ctr $AES_CLEAR_REF_1 $AES_CLEAR_REF_2
testEncrypt2Seek aes-256-ctr $AES_CLEAR_REF_1 $AES_CLEAR_REF_2

#######################
## CTR DECRYPT SEEK
IV_SIZE=16
testDecrypt1Seek aes-256-ctr $AES_CLEAR_REF_1
testDecrypt2Seek aes-256-ctr $AES_CLEAR_REF_1

echo "aesStream status=$GLOBAL_STATUS"

[ "$GLOBAL_STATUS" == "OK" ]
