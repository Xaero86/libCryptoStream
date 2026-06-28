#!/bin/bash

. envToSource.sh

EXE_TEST_AES=testAes$EXE_SUFFIX
BIN_DIR=./bin

mkdir $BIN_DIR

g++ src/aestool.cpp test/testaes.cpp -Isrc $GCC_INC $LD_LIB -o $BIN_DIR/$EXE_TEST_AES

if [ $? -ne 0 ]
then
  exit 1
fi

TEST_DATA_DIR=./testData
REF_DIR=$TEST_DATA_DIR/ref
OUT_DIR=$TEST_DATA_DIR/out

rm -r $TEST_DATA_DIR/

mkdir -p $REF_DIR
mkdir -p $OUT_DIR

AES_CLEAR_REF_1=aesClearRef1.bin
AES_CLEAR_REF_2=aesClearRef2.bin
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

compareFile() {
  [[ "$(md5sum $1 | cut -f 1 -d ' ')" = "$(md5sum $2 | cut -f 1 -d ' ')" ]] && echo "OK" || echo "KO !!!"
}

compareFileDiff() {
  [[ "$(md5sum $1 | cut -f 1 -d ' ')" != "$(md5sum $2 | cut -f 1 -d ' ')" ]] && echo "OK" || echo "KO !!!"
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
  if [ "$mode" != "aes-256-gcm" ]
  then
    local tagFile=
    local modeOpenssl=$mode
  else
    local tagFile=$OUT_DIR/$AES_TAG_OUT
    local modeOpenssl="aes-256-ctr"
  fi
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode e1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile $ivFile $tagFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile -a -f $ivFile ]
    then
      if [ "$mode" != "aes-256-gcm" ]
      then
        IV=$(hexdump -v -e '/1 "%02x"' $ivFile)
      else
        IV=$(hexdump -v -e '/1 "%02x"' $ivFile)"00000002"
      fi
      openssl $modeOpenssl -d -md sha256 -K $MASTER_KEY -iv $IV -in $outEncFile -out $outDecFile
      if [ $? -eq 0 ]
      then
        echo -n "$title - Compare: "
        compareFile $refFile $outDecFile
      else
        echo "$title - Cannot decrypt"
      fi
    fi
  else
    echo "KO !!!"
    cat $logFile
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
  local ivFile=$OUT_DIR/$AES_IV_OUT
  if [ "$mode" != "aes-256-gcm" ]
  then
    local tagFile=
    local modeOpenssl=$mode
  else
    local tagFile=$OUT_DIR/$AES_TAG_OUT
    local modeOpenssl="aes-256-ctr"
  fi
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES $mode e2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile 2> $logFile
  if [ $? -eq 0 ]
  then
    echo "OK"
    if [ -f $outEncFile ]
    then
      if [ "$mode" != "aes-256-gcm" ]
      then
        tail -c +$((IV_SIZE+1)) $outEncFile > ${outEncFile}.truncated
        IV=$(hexdump -v -n$IV_SIZE -e '/1 "%02x"' $outEncFile)
      else
        tail -c +$((IV_SIZE+1)) $outEncFile | head -c -$TAG_SIZE > ${outEncFile}.truncated
        IV=$(hexdump -v -n$IV_SIZE -e '/1 "%02x"' $outEncFile)"00000002"
      fi
      openssl $modeOpenssl -d -md sha256 -K $MASTER_KEY -iv $IV -in ${outEncFile}.truncated -out $outDecFile
      if [ $? -eq 0 ]
      then
        echo -n "$title - Compare: "
        compareFile $refFile $outDecFile
      else
        echo "$title - Cannot decrypt"
      fi
    fi
  else
    echo "KO !!!"
    cat $logFile
  fi
}

testDecrypt1() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt 1 $mode (file: $clearRef)"
  
  if [ "$mode" == "aes-256-gcm" ]
  then
    echo "Test decrypt 1 $mode INVALID"
    return
  fi
  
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
    echo "KO !!!"
    cat $OUT_DIR/$LOG_FILE
  fi
}

testDecrypt2() {
  rm -f $OUT_DIR/*
  
  local mode=$1
  local clearRef=$2
  local title="Test decrypt 2 $mode (file: $clearRef)"
  
  if [ "$mode" == "aes-256-gcm" ]
  then
    echo "$title INVALID"
    return
  fi
  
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
    echo "KO !!!"
    cat $OUT_DIR/$LOG_FILE
  fi
}

testDecryptGcm1() {
  rm -f $OUT_DIR/*
  
  local clearRef=$1
  local testKO=$2
  local title="Test decrypt 1 aes-256-gcm (file: $clearRef)${testKO:+ invalid tag}"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local ivFile=$OUT_DIR/$AES_IV_OUT
  local tagFile=$OUT_DIR/$AES_TAG_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES aes-256-gcm e1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile $ivFile $tagFile 2> $logFile
  if [ $? -eq 0 ]
  then
    if [ "X$testKO" != "XKO" ]
    then
      $BIN_DIR/$EXE_TEST_AES aes-256-gcm d1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile $ivFile $tagFile 2> $logFile
      if [ $? -eq 0 ]
      then
        echo "OK"
        echo -n "$title - Compare: "
        compareFile $refFile $outDecFile
      else
        echo "KO !!!"
        cat $logFile
      fi
    else
      charToChange=$(dd if=$tagFile bs=1 skip=5 count=1 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [ $charToChange = "ff" ]
      then
        echo -ne \\xfe | dd conv=notrunc bs=1 seek=5 count=1 of=$tagFile 2>/dev/null
      else
        echo -ne \\xff | dd conv=notrunc bs=1 seek=5 count=1 of=$tagFile 2>/dev/null
      fi
      $BIN_DIR/$EXE_TEST_AES aes-256-gcm d1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile $ivFile $tagFile 2> $logFile
      if [ $? -ne 0 ]
      then
        echo "OK"
      else
        echo "KO !!!"
      fi
    fi
  else
    echo "KO !!!"
    cat $logFile
  fi
}

testDecryptGcm2() {
  rm -f $OUT_DIR/*
  
  local clearRef=$1
  local testKO=$2
  local title="Test decrypt 2 aes-256-gcm (file: $clearRef)${testKO:+ invalid tag}"
  
  local refFile=$REF_DIR/$clearRef
  local outEncFile=$OUT_DIR/$AES_ENCRYPT_OUT
  local outDecFile=$OUT_DIR/$AES_DECRYPT_OUT
  local logFile=$OUT_DIR/$LOG_FILE

  echo -n "$title: "
  $BIN_DIR/$EXE_TEST_AES aes-256-gcm e2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $refFile $outEncFile 2> $logFile
  if [ $? -eq 0 ]
  then
    if [ "X$testKO" != "XKO" ]
    then
      $BIN_DIR/$EXE_TEST_AES aes-256-gcm d2 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile 2> $logFile
      if [ $? -eq 0 ]
      then
        echo "OK"
        echo -n "$title - Compare: "
        compareFile $refFile $outDecFile
      else
        echo "KO !!!"
        cat $logFile
      fi
    else
      charToChange=$(dd if=$outEncFile bs=1 skip=100 count=1 2>/dev/null | hexdump -v -e '/1 "%02x"')
      if [ $charToChange = "ff" ]
      then
        echo -ne \\xfe | dd conv=notrunc bs=1 seek=100 count=1 of=$outEncFile 2>/dev/null
      else
        echo -ne \\xff | dd conv=notrunc bs=1 seek=100 count=1 of=$outEncFile 2>/dev/null
      fi
      $BIN_DIR/$EXE_TEST_AES aes-256-gcm d1 $PASSPHRASE $REF_DIR/$AES_SALT_FILE $outEncFile $outDecFile 2> $logFile
      if [ $? -ne 0 ]
      then
        echo "OK"
      else
        echo "KO !!!"
      fi
    fi
  else
    echo "KO !!!"
    cat $logFile
  fi
}

# 1048847 is a prime number greater then 1024^2
head -c1048847 /dev/random > $REF_DIR/$AES_CLEAR_REF_1
head -c102400 /dev/random > $REF_DIR/$AES_CLEAR_REF_2

#######################
## CBC ENCRYPT
IV_SIZE=16
TAG_SIZE=0
testEncrypt1 aes-256-cbc $AES_CLEAR_REF_1
testEncrypt2 aes-256-cbc $AES_CLEAR_REF_1
testEncrypt1 aes-256-cbc $AES_CLEAR_REF_2
testEncrypt2 aes-256-cbc $AES_CLEAR_REF_2

#######################
## CTR ENCRYPT
IV_SIZE=16
TAG_SIZE=0
testEncrypt1 aes-256-ctr $AES_CLEAR_REF_1
testEncrypt2 aes-256-ctr $AES_CLEAR_REF_1
testEncrypt1 aes-256-ctr $AES_CLEAR_REF_2
testEncrypt2 aes-256-ctr $AES_CLEAR_REF_2

#######################
## GCM ENCRYPT
IV_SIZE=12
TAG_SIZE=16
testEncrypt1 aes-256-gcm $AES_CLEAR_REF_1
testEncrypt2 aes-256-gcm $AES_CLEAR_REF_1
testEncrypt1 aes-256-gcm $AES_CLEAR_REF_2
testEncrypt2 aes-256-gcm $AES_CLEAR_REF_2

#######################
## CBC DECRYPT
IV_SIZE=16
TAG_SIZE=0
testDecrypt1 aes-256-cbc $AES_CLEAR_REF_1
testDecrypt2 aes-256-cbc $AES_CLEAR_REF_1
testDecrypt1 aes-256-cbc $AES_CLEAR_REF_2
testDecrypt2 aes-256-cbc $AES_CLEAR_REF_2

#######################
## CTR DECRYPT
IV_SIZE=16
TAG_SIZE=0
testDecrypt1 aes-256-ctr $AES_CLEAR_REF_1
testDecrypt2 aes-256-ctr $AES_CLEAR_REF_1
testDecrypt1 aes-256-ctr $AES_CLEAR_REF_2
testDecrypt2 aes-256-ctr $AES_CLEAR_REF_2

#######################
## GCM DECRYPT
IV_SIZE=12
TAG_SIZE=16
testDecryptGcm1 $AES_CLEAR_REF_1
testDecryptGcm2 $AES_CLEAR_REF_1
testDecryptGcm1 $AES_CLEAR_REF_2
testDecryptGcm2 $AES_CLEAR_REF_2
testDecryptGcm1 $AES_CLEAR_REF_2 KO
testDecryptGcm2 $AES_CLEAR_REF_2 KO