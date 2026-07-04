#include "aestool.h"

#include <fstream>
#include <iostream>
#include <memory>

std::size_t getStreamSize(std::ifstream &stream) {
    stream.seekg(0, std::istream::end);
    std::size_t result = stream.tellg();
    stream.seekg(0, std::istream::beg);
    if (stream.fail()) {
        return 1;
    }
    return result;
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
    } else if (strcmp(cipherName, "aes-256-gcm") == 0) {
        cipherType = EVP_aes_256_gcm();
    } else {
        std::cerr << "Invalid cipher type" << std::endl;
        return 1;
    }
    
    AesTool tool(cipherType);
    
    std::ifstream saltStream(saltFile, std::ios::binary);
    std::size_t saltLen = getStreamSize(saltStream);
    if (saltLen == 0) {
        std::cerr << "Fail to read salt" << std::endl;
        return 1;
    }
    std::unique_ptr<unsigned char[]> salt(new unsigned char[saltLen]);
    saltStream.read((char*) salt.get(), saltLen);
    
    std::size_t passphraseSize = strlen(passphrase);
    secured_buffer<char> password(passphraseSize);
    password.appendData(passphrase, passphraseSize);
    
    tool.setPassword(password, salt.get(), saltLen);
    
    std::ifstream in(inFile, std::ios::binary);
    if (!in) {
        std::cerr << "Cannot open input file" << std::endl;
        return 1;
    }
    std::ofstream out(outFile, std::ios::binary);
    if (!out) {
        std::cerr << "Cannot open output file" << std::endl;
        return 1;
    }
    
    if (strcmp(testId, "e1") == 0) {
        if ((argc != 8) && (argc != 9)) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        int ivLen = tool.requiredIvLen();
        if (ivLen <= 0) {
            std::cerr << "Cannot get IV len" << std::endl;
            return 1;
        }
        std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
        int tagLen = tool.requiredTagLen();
        if (tagLen < 0) {
            std::cerr << "Cannot get tag len" << std::endl;
            return 1;
        }
        if ((tagLen == 0) && (argc == 9)) {
            std::cerr << "Invalid parameters: request tag file" << std::endl;
            return 1;
        }
        std::unique_ptr<unsigned char[]> tag(new unsigned char[tagLen]);
        bool result = false;
        if (tagLen == 0) {
            result = tool.encrypt(out, in, iv.get(), ivLen);
        } else {
            result = tool.encrypt(out, in, iv.get(), ivLen, tag.get(), tagLen);
        }
        if (result) {
            const char* ivFile = argv[7];        
            std::ofstream ivStream(ivFile, std::ios::binary);
            if (!ivStream) {
                std::cerr << "Cannot open IV file" << std::endl;
                return 1;
            }
            ivStream.write((char*) iv.get(), ivLen);
            if (tagLen > 0) {
                const char* tagFile = argv[8];        
                std::ofstream tagStream(tagFile, std::ios::binary);
                if (!tagStream) {
                    std::cerr << "Cannot open tag file" << std::endl;
                    return 1;
                }
                tagStream.write((char*) tag.get(), tagLen);
            }
            return 0;
        } else {
            std::cerr << "encrypt KO" << std::endl;
            return 1;
        }
    } else if (strcmp(testId, "e2") == 0) {
        if (argc != 7) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        if (tool.encrypt(out, in)) {
            return 0;
        } else {
            std::cerr << "encrypt KO" << std::endl;
            return 1;
        }
    } else if (strcmp(testId, "d1") == 0) {
        if ((argc != 8) && (argc != 9)) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        const char* ivFile = argv[7];   
        std::ifstream ivStream(ivFile, std::ios::binary);
        if (!ivStream) {
            std::cerr << "Cannot open IV file" << std::endl;
            return 1;
        }
        std::size_t ivLen = getStreamSize(ivStream);
        if (ivLen == 0) {
            std::cerr << "Fail to read IV" << std::endl;
            return 1;
        }
        std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
        ivStream.read((char*) iv.get(), ivLen);
        
        if (argc == 8) {
            if (tool.decrypt(out, in, iv.get(), ivLen)) {
                return 0;
            } else {
                std::cerr << "decrypt KO" << std::endl;
                return 1;
            }
        } else {
            const char* tagFile = argv[8];   
            std::ifstream tagStream(tagFile, std::ios::binary);
            if (!tagStream) {
                std::cerr << "Cannot open tag file" << std::endl;
                return 1;
            }
            std::size_t tagLen = getStreamSize(tagStream);
            if (tagLen == 0) {
                std::cerr << "Fail to read tag" << std::endl;
                return 1;
            }
            std::unique_ptr<unsigned char[]> tag(new unsigned char[tagLen]);
            tagStream.read((char*) tag.get(), tagLen);
            if (tool.decrypt(out, in, iv.get(), ivLen, tag.get(), tagLen)) {
                return 0;
            } else {
                std::cerr << "decrypt KO" << std::endl;
                return 1;
            }
        }
    } else if (strcmp(testId, "d2") == 0) {
        if (argc != 7) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        if (tool.decrypt(out, in)) {
            return 0;
        } else {
            std::cerr << "decrypt KO" << std::endl;
            return 1;
        }
    } else {
        std::cerr << "Unknown test id: " << testId << std::endl;
        return 1;
    }
}
