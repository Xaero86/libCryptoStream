#include "cryptostream/evpstream.h"
#include "cryptostream/simpleenvelope.h"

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

bool simpleEvpTestSeal1(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, int nbPub, char* pubFiles[]) {
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    
    if (nbPub == 1) {
        std::ifstream pubStream(pubFiles[0], std::ios::binary);
        if (!pubStream) {
            std::cerr << "Cannot open pub file" << std::endl;
            return false;
        }
        std::size_t pubLen = getStreamSize(pubStream);
        if (pubLen == 0) {
            std::cerr << "Fail to read pub" << std::endl;
            return false;
        }
        secured_buffer<unsigned char> pub(pubLen);
        pubStream.read((char*) pub.get(), pubLen);
        pub.setCurrentSize(pubLen);
        
        ofevpstream out(outFile, cipherType, new SimpleEnvelope, pub);
        if (!out) {
            std::cerr << "Cannot initialize env stream" << std::endl;
            return false;
        }
        char buf[BUF_SIZE];
        while (!in.eof() && !in.fail() && !out.fail()) {
            in.read(buf, BUF_SIZE);
            out.write(buf, in.gcount());
        }
        if (out.fail()) {
            std::cerr << "env stream fail" << std::endl;
            return false;
        }
        return true;
    } else {
        std::vector<secured_buffer<unsigned char>> keys;
        
        for (int i = 0; i < nbPub; i++) {
            if (std::ifstream pub{pubFiles[i], std::ios::binary}) {
                if (!pub) {
                    std::cerr << "Cannot open pub file" << std::endl;
                    return false;
                }
                std::size_t pubLen = getStreamSize(pub);
                if (pubLen == 0) {
                    std::cerr << "Fail to read pub" << std::endl;
                    return false;
                }
                secured_buffer<unsigned char> pubBuf(pubLen);
                pub.read((char*) pubBuf.get(), pubLen);
                pubBuf.setCurrentSize(pubLen);
                
                keys.push_back(std::move(pubBuf));
            }
        }
        ofevpstream out(outFile, cipherType, new SimpleEnvelope, keys);
        if (!out) {
            std::cerr << "Cannot initialize env stream" << std::endl;
            return false;
        }
        char buf[BUF_SIZE];
        while (!in.eof() && !in.fail() && !out.fail()) {
            in.read(buf, BUF_SIZE);
            out.write(buf, in.gcount());
        }
        if (out.fail()) {
            std::cerr << "env stream fail" << std::endl;
            return false;
        }
        return true;
    }
}

bool simpleEvpTestSeal2(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* pubFile) {
    std::ifstream pubStream(pubFile, std::ios::binary);
    if (!pubStream) {
        std::cerr << "Cannot open pub file" << std::endl;
        return false;
    }
    
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofevpstream out(outFile, cipherType, new SimpleEnvelope, pubStream);
    if (!out) {
        std::cerr << "Cannot initialize env stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "env stream fail" << std::endl;
        return false;
    }
    return true;
}

bool encryptSeek1(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* inSeekFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen, int nbPub, char* pubFiles[]) {
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    
    if (nbPub == 1) {
        std::ifstream pubStream(pubFiles[0], std::ios::binary);
        if (!pubStream) {
            std::cerr << "Cannot open pub file" << std::endl;
            return false;
        }
        std::size_t pubLen = getStreamSize(pubStream);
        if (pubLen == 0) {
            std::cerr << "Fail to read pub" << std::endl;
            return false;
        }
        secured_buffer<unsigned char> pub(pubLen);
        pubStream.read((char*) pub.get(), pubLen);
        pub.setCurrentSize(pubLen);
        
        ofevpstream out(outFile, cipherType, new SimpleEnvelope, pub);
        if (!out) {
            std::cerr << "Cannot initialize env stream" << std::endl;
            return false;
        }
        char buf[BUF_SIZE];
        while (!in.eof() && !in.fail() && !out.fail()) {
            in.read(buf, BUF_SIZE);
            out.write(buf, in.gcount());
        }
        if (out.fail()) {
            std::cerr << "env stream fail" << std::endl;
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
    } else {
        std::vector<secured_buffer<unsigned char>> keys;
        
        for (int i = 0; i < nbPub; i++) {
            if (std::ifstream pub{pubFiles[i], std::ios::binary}) {
                if (!pub) {
                    std::cerr << "Cannot open pub file" << std::endl;
                    return false;
                }
                std::size_t pubLen = getStreamSize(pub);
                if (pubLen == 0) {
                    std::cerr << "Fail to read pub" << std::endl;
                    return false;
                }
                secured_buffer<unsigned char> pubBuf(pubLen);
                pub.read((char*) pubBuf.get(), pubLen);
                pubBuf.setCurrentSize(pubLen);
                
                keys.push_back(std::move(pubBuf));
            }
        }
        
        ofevpstream out(outFile, cipherType, new SimpleEnvelope, keys);
        if (!out) {
            std::cerr << "Cannot initialize env stream" << std::endl;
            return false;
        }
        char buf[BUF_SIZE];
        while (!in.eof() && !in.fail() && !out.fail()) {
            in.read(buf, BUF_SIZE);
            out.write(buf, in.gcount());
        }
        if (out.fail()) {
            std::cerr << "env stream fail" << std::endl;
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
    }
    return true;
}

bool encryptSeek2(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* inSeekFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen, const char* pubFile) {
    std::ifstream pubStream(pubFile, std::ios::binary);
    if (!pubStream) {
        std::cerr << "Cannot open pub file" << std::endl;
        return false;
    }
    
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return false;
    }
    ofevpstream out(outFile, cipherType, new SimpleEnvelope, pubStream);
    if (!out) {
        std::cerr << "Cannot initialize env stream" << std::endl;
        return false;
    }
    char buf[BUF_SIZE];
    while (!in.eof() && !in.fail() && !out.fail()) {
        in.read(buf, BUF_SIZE);
        out.write(buf, in.gcount());
    }
    if (out.fail()) {
        std::cerr << "env stream fail" << std::endl;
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

bool simpleEvpTestOpen1(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* keyFile) {
    std::ifstream keyStream(keyFile, std::ios::binary);
    if (!keyStream) {
        std::cerr << "Cannot open key file" << std::endl;
        return false;
    }
    std::size_t keyLen = getStreamSize(keyStream);
    if (keyLen == 0) {
        std::cerr << "Fail to read key" << std::endl;
        return false;
    }
    secured_buffer<unsigned char> key(keyLen);
    keyStream.read((char*) key.get(), keyLen);
    key.setCurrentSize(keyLen);
    
    ifevpstream in(inFile, cipherType, new SimpleEnvelope, key);
    if (!in) {
        std::cerr << "Cannot initialize env stream" << std::endl;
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
        std::cerr << "env stream fail" << std::endl;
        return false;
    }
    return true;
}

bool simpleEvpTestOpen2(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* keyFile) {
    std::ifstream keyStream(keyFile, std::ios::binary);
    if (!keyStream) {
        std::cerr << "Cannot open key file" << std::endl;
        return false;
    }
    
    ifevpstream in(inFile, cipherType, new SimpleEnvelope, keyStream);
    if (!in) {
        std::cerr << "Cannot initialize env stream" << std::endl;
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
        std::cerr << "env stream fail" << std::endl;
        return false;
    }
    return true;
}

bool simpleEvpTestOpenSeek1(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile,
                            int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen, const char* keyFile) {
    std::ifstream keyStream(keyFile, std::ios::binary);
    if (!keyStream) {
        std::cerr << "Cannot open key file" << std::endl;
        return false;
    }
    std::size_t keyLen = getStreamSize(keyStream);
    if (keyLen == 0) {
        std::cerr << "Fail to read key" << std::endl;
        return false;
    }
    secured_buffer<unsigned char> key(keyLen);
    keyStream.read((char*) key.get(), keyLen);
    key.setCurrentSize(keyLen);
    
    ifevpstream in(inFile, cipherType, new SimpleEnvelope, key);
    if (!in) {
        std::cerr << "Cannot initialize env stream" << std::endl;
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

bool simpleEvpTestOpenSeek2(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile,
                  int seekDebPos, int seekDebLen, int seekCurPos, int seekCurLen, int seekEndPos, int seekEndLen, const char* keyFile) {
    std::ifstream keyStream(keyFile, std::ios::binary);
    if (!keyStream) {
        std::cerr << "Cannot open key file" << std::endl;
        return false;
    }
    
    ifevpstream in(inFile, cipherType, new SimpleEnvelope, keyStream);
    if (!in) {
        std::cerr << "Cannot initialize env stream" << std::endl;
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
    if (argc < 5) {
        std::cerr << "Invalid parameters: argc=" << argc << std::endl;
        return 1;
    }
    const char* cipherName = argv[1];
    const char* testId = argv[2];
    const char* inFile = argv[3];
    const char* outFile = argv[4];
    
    const EVP_CIPHER* cipherType;
    if (strcmp(cipherName, "aes-256-cbc") == 0) {
        cipherType = EVP_aes_256_cbc();
    } else if (strcmp(cipherName, "aes-256-ctr") == 0) {
        cipherType = EVP_aes_256_ctr();
    } else {
        std::cerr << "Invalid cipher type" << std::endl;
        return 1;
    }
    
    if (strcmp(testId, "seal1") == 0) {
        if (argc < 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestSeal1(cipherType, inFile, outFile, argc-5, &argv[5])?0:1;
    } else if (strcmp(testId, "seal2") == 0) {
        if (argc != 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestSeal2(cipherType, inFile, outFile, argv[5])?0:1;
    } else if (strcmp(testId, "sealSeek1") == 0) {
        if (argc < 13) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encryptSeek1(cipherType, inFile, outFile, argv[5],
                            atoi(argv[6]), atoi(argv[7]), atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), argc-12, &argv[12])?0:1;
    } else if (strcmp(testId, "sealSeek2") == 0) {
        if (argc != 13) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return encryptSeek2(cipherType, inFile, outFile, argv[5],
                            atoi(argv[6]), atoi(argv[7]), atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), atoi(argv[11]), argv[12])?0:1;
    } else if (strcmp(testId, "open1") == 0) {
        if (argc != 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestOpen1(cipherType, inFile, outFile, argv[5])?0:1;
    } else if (strcmp(testId, "open2") == 0) {
        if (argc != 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestOpen2(cipherType, inFile, outFile, argv[5])?0:1;
    } else if (strcmp(testId, "openSeek1") == 0) {
        if (argc != 12) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestOpenSeek1(cipherType, inFile, outFile,
                            atoi(argv[5]), atoi(argv[6]), atoi(argv[7]), atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), argv[11])?0:1;
    } else if (strcmp(testId, "openSeek2") == 0) {
        if (argc != 12) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestOpenSeek2(cipherType, inFile, outFile,
                            atoi(argv[5]), atoi(argv[6]), atoi(argv[7]), atoi(argv[8]), atoi(argv[9]), atoi(argv[10]), argv[11])?0:1;
    } else {
        std::cerr << "Unknown test id: " << testId << std::endl;
        return 1;
    }
    return 1;
}
