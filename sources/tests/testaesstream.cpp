#include "cryptostream/aesstream.h"

#include <fstream>
#include <iostream>
#include <memory>

#define BUF_SIZE 12 * 1024

std::size_t getStreamSize(std::ifstream &stream) {
    stream.seekg(0, std::istream::end);
    std::size_t result = stream.tellg();
    stream.seekg(0, std::istream::beg);
    if (stream.fail()) {
        return 1;
    }
    return result;
}

bool encrypt1(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
              const char* inFile, const char* outFile, const char* ivFile) {
    int ivLen = EVP_CIPHER_get_iv_length(cipherType);
    if (ivLen <= 0) {
        std::cerr << "Cannot get IV len" << std::endl;
        return false;
    }
    std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofaesstream out(outFile, cipherType, password, salt.get(), salt.currentSize(), iv.get(), ivLen);
    if (!out) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    std::ofstream ivStream(ivFile, std::ios::binary);
    if (!ivStream) {
        std::cerr << "Cannot open IV file" << std::endl;
        return false;
    }
    ivStream.write((char*) iv.get(), ivLen);
    return true;
}

bool encrypt2(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
              const char* inFile, const char* outFile) {
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofaesstream out(outFile, cipherType, password, salt.get(), salt.currentSize());
    if (!out) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    return true;
}

bool encryptSeek1(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
                  const char* inFile, const char* outFile, const char* ivFile, const char* inSeekFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen) {
    int ivLen = EVP_CIPHER_get_iv_length(cipherType);
    if (ivLen <= 0) {
        std::cerr << "Cannot get IV len" << std::endl;
        return false;
    }
    std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofaesstream out(outFile, cipherType, password, salt.get(), salt.currentSize(), iv.get(), ivLen);
    if (!out) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    std::ofstream ivStream(ivFile, std::ios::binary);
    if (!ivStream) {
        std::cerr << "Cannot open IV file" << std::endl;
        return false;
    }
    ivStream.write((char*) iv.get(), ivLen);
    
    std::ifstream inSeek(inSeekFile, std::ios::binary);
    if (!inSeek) {
        std::cerr << "Cannot open seek file" << std::endl;
        return false;
    }
    
    std::unique_ptr<char[]> seekDeb(new char[seekDebLen]);
    inSeek.read(seekDeb.get(), seekDebLen);
    inSeek.seekg(0);
    std::unique_ptr<char[]> seekCur(new char[seekCurLen]);
    inSeek.read(seekCur.get(), seekCurLen);
    inSeek.seekg(0);
    std::unique_ptr<char[]> seekEnd(new char[seekEndLen]);
    inSeek.read(seekEnd.get(), seekEndLen);
    
    out.seekp(seekDebPos, std::ios_base::beg);
    out.write(seekDeb.get(), seekDebLen);
    out.seekp(seekCurPos, std::ios_base::cur);
    out.write(seekCur.get(), seekCurLen);
    out.seekp(seekEndPos, std::ios_base::end);
    out.write(seekEnd.get(), seekEndLen);
    return true;
}

bool encryptSeek2(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
                  const char* inFile, const char* outFile, const char* inSeekFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen) {
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofaesstream out(outFile, cipherType, password, salt.get(), salt.currentSize());
    if (!out) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    
    std::ifstream inSeek(inSeekFile, std::ios::binary);
    if (!inSeek) {
        std::cerr << "Cannot open seek file" << std::endl;
        return false;
    }
    
    std::unique_ptr<char[]> seekDeb(new char[seekDebLen]);
    inSeek.read(seekDeb.get(), seekDebLen);
    inSeek.seekg(0);
    std::unique_ptr<char[]> seekCur(new char[seekCurLen]);
    inSeek.read(seekCur.get(), seekCurLen);
    inSeek.seekg(0);
    std::unique_ptr<char[]> seekEnd(new char[seekEndLen]);
    inSeek.read(seekEnd.get(), seekEndLen);
    
    out.seekp(seekDebPos, std::ios_base::beg);
    out.write(seekDeb.get(), seekDebLen);
    out.seekp(seekCurPos, std::ios_base::cur);
    out.write(seekCur.get(), seekCurLen);
    out.seekp(seekEndPos, std::ios_base::end);
    out.write(seekEnd.get(), seekEndLen);
    return true;
}

bool decrypt1(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
              const char* inFile, const char* outFile, const char* ivFile) {
    std::ifstream ivStream(ivFile, std::ios::binary);
    if (!ivStream) {
        std::cerr << "Cannot open IV file" << std::endl;
        return false;
    }
    std::size_t ivLen = getStreamSize(ivStream);
    if (ivLen == 0) {
        std::cerr << "Fail to read IV" << std::endl;
        return false;
    }
    std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
    ivStream.read((char*) iv.get(), ivLen);
    
    ifaesstream in(inFile, cipherType, password, salt.get(), salt.currentSize(), iv.get(), ivLen);
    if (!in) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    std::ofstream out(outFile, std::ios::binary);
    if (!out) {
        std::cerr << "Cannot open output file" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (!in.eof()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    return true;
}

bool decrypt2(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
              const char* inFile, const char* outFile) {
    ifaesstream in(inFile, cipherType, password, salt.get(), salt.currentSize());
    if (!in) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    std::ofstream out(outFile, std::ios::binary);
    if (!out) {
        std::cerr << "Cannot open output file" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (!in.eof()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    return true;
}

bool decryptSeek1(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
                  const char* inFile, const char* outFile, const char* ivFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen) {
    std::ifstream ivStream(ivFile, std::ios::binary);
    if (!ivStream) {
        std::cerr << "Cannot open IV file" << std::endl;
        return false;
    }
    std::size_t ivLen = getStreamSize(ivStream);
    if (ivLen == 0) {
        std::cerr << "Fail to read IV" << std::endl;
        return false;
    }
    std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
    ivStream.read((char*) iv.get(), ivLen);
    
    ifaesstream in(inFile, cipherType, password, salt.get(), salt.currentSize(), iv.get(), ivLen);
    if (!in) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    std::ofstream out(outFile, std::ios::binary);
    if (!out) {
        std::cerr << "Cannot open output file" << std::endl;
        return false;
    }
    
    std::unique_ptr<char[]> seekDeb(new char[seekDebLen]);
    in.seekg(seekDebPos, std::ios_base::beg);
    in.read(seekDeb.get(), seekDebLen);
    out.write(seekDeb.get(), seekDebLen);
    std::unique_ptr<char[]> seekCur(new char[seekCurLen]);
    in.seekg(seekCurPos, std::ios_base::cur);
    in.read(seekCur.get(), seekCurLen);
    out.write(seekCur.get(), seekCurLen);
    std::unique_ptr<char[]> seekEnd(new char[seekEndLen]);
    in.seekg(seekEndPos, std::ios_base::end);
    in.read(seekEnd.get(), seekEndLen);
    out.write(seekEnd.get(), seekEndLen);
    
    if (in.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    return true;
}

bool decryptSeek2(const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const secured_buffer<unsigned char> &salt,
                  const char* inFile, const char* outFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen) {
    ifaesstream in(inFile, cipherType, password, salt.get(), salt.currentSize());
    if (!in) {
        std::cerr << "Cannot initialize aes stream" << std::endl;
        return false;
    }
    std::ofstream out(outFile, std::ios::binary);
    if (!out) {
        std::cerr << "Cannot open output file" << std::endl;
        return false;
    }
    
    std::unique_ptr<char[]> seekDeb(new char[seekDebLen]);
    in.seekg(seekDebPos, std::ios_base::beg);
    in.read(seekDeb.get(), seekDebLen);
    out.write(seekDeb.get(), seekDebLen);
    std::unique_ptr<char[]> seekCur(new char[seekCurLen]);
    in.seekg(seekCurPos, std::ios_base::cur);
    in.read(seekCur.get(), seekCurLen);
    out.write(seekCur.get(), seekCurLen);
    std::unique_ptr<char[]> seekEnd(new char[seekEndLen]);
    in.seekg(seekEndPos, std::ios_base::end);
    in.read(seekEnd.get(), seekEndLen);
    out.write(seekEnd.get(), seekEndLen);
    
    if (in.fail()) {
        std::cerr << "aes stream fail" << std::endl;
        return false;
    }
    return true;
}

int main(int argc, char* argv[]) {
    if (argc < 7) {
        std::cerr << "Invalid parameters: argc=" << argc << std::endl;
        return 1;
    }
    const char* cipherName = argv[1];
    const char* testId = argv[2];
    const char* passphrase = argv[3];
    const char* saltFile = argv[4];
    const char* inFile = argv[5];
    const char* outFile = argv[6];
    
    const EVP_CIPHER* cipherType;
    if (strcmp(cipherName, "aes-256-cbc") == 0) {
        cipherType = EVP_aes_256_cbc();
    } else if (strcmp(cipherName, "aes-256-ctr") == 0) {
        cipherType = EVP_aes_256_ctr();
    } else {
        std::cerr << "Invalid cipher type" << std::endl;
        return 1;
    }
    
    std::size_t passphraseSize = strlen(passphrase);
    secured_buffer<char> password(passphraseSize);
    password.appendData(passphrase, passphraseSize);
    
    std::ifstream saltStream(saltFile, std::ios::binary);
    std::size_t saltLen = getStreamSize(saltStream);
    if (saltLen == 0) {
        std::cerr << "Fail to read salt" << std::endl;
        return 1;
    }
    secured_buffer<unsigned char> salt(saltLen);
    saltStream.read((char*) salt.get(), saltLen);
    salt.setCurrentSize(saltLen);
    
    if (strcmp(testId, "e1") == 0) {
        if (argc != 8) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encrypt1(cipherType, password, salt, inFile, outFile, argv[7])?0:1;
    } else if (strcmp(testId, "e2") == 0) {
        if (argc != 7) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encrypt2(cipherType, password, salt, inFile, outFile)?0:1;
    } else if (strcmp(testId, "es1") == 0) {
        if (argc != 15) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encryptSeek1(cipherType, password, salt, inFile, outFile, argv[7], argv[8],
                            atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), atoi(argv[12]), atoi(argv[13]), atoi(argv[14]))?0:1;
    } else if (strcmp(testId, "es2") == 0) {
        if (argc != 14) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encryptSeek2(cipherType, password, salt, inFile, outFile, argv[7],
                            atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), atoi(argv[12]), atoi(argv[13]))?0:1;
    } else if (strcmp(testId, "d1") == 0) {
        if (argc != 8) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return decrypt1(cipherType, password, salt, inFile, outFile, argv[7])?0:1;
    } else if (strcmp(testId, "d2") == 0) {
        if (argc != 7) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return decrypt2(cipherType, password, salt, inFile, outFile)?0:1;
    } else if (strcmp(testId, "ds1") == 0) {
        if (argc != 14) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return decryptSeek1(cipherType, password, salt, inFile, outFile, argv[7],
                            atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), atoi(argv[12]), atoi(argv[13]))?0:1;
    } else if (strcmp(testId, "ds2") == 0) {
        if (argc != 13) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return decryptSeek2(cipherType, password, salt, inFile, outFile, 
                            atoi(argv[7]), atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), atoi(argv[12]))?0:1;
    } else {
        std::cerr << "Unknown test id: " << testId << std::endl;
        return 1;
    }
    return 1;
}
