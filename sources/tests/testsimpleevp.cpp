#include "cryptostream/evptool.h"
#include "cryptostream/simpleenvelope.h"

#include <fstream>
#include <iostream>

bool simpleEvpTestAddKey(const EVP_CIPHER* cipherType, const char* keyFile) {
    EvpTool tool(cipherType, new SimpleEnvelope);
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.addKey(key)) {
            std::cerr << "Cannot add key" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            return hasPriv && hasPub;
        }
    }
    return false;
}

bool simpleEvpTestAddPub(const EVP_CIPHER* cipherType, const char* pubFile) {
    EvpTool tool(cipherType, new SimpleEnvelope);
    
    if (std::ifstream pub{pubFile, std::ios::binary}) {
        if (!tool.addKey(pub)) {
            std::cerr << "Cannot add pub" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            return !hasPriv && hasPub;
        }
    }
    return false;
}

bool simpleEvpTestAddKeyAndPub(const EVP_CIPHER* cipherType, const char* keyFile, const char* pubFile) {
    EvpTool tool(cipherType, new SimpleEnvelope);
    
    if (std::ifstream pub{pubFile, std::ios::binary}) {
        if (!tool.addKey(pub)) {
            std::cerr << "Cannot add pub" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            if (hasPriv) {
                return false;
            }
            if (!hasPub) {
                return false;
            }
        }
    }
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.addKey(key)) {
            std::cerr << "Cannot add key" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            return hasPriv && hasPub;
        }
    }
    return false;
}

bool simpleEvpTestSeal(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, int nbPub, char* pubFiles[]) {
    EvpTool tool(cipherType, new SimpleEnvelope);
    
    for (int i = 0; i < nbPub; i++) {
        if (std::ifstream pub{pubFiles[i], std::ios::binary}) {
            if (!tool.addKey(pub)) {
                std::cerr << "Cannot add pub" << std::endl;
                return false;
            }
        }
    }
    
    if (std::ifstream in{inFile, std::ios::binary}) {
        std::ofstream out(outFile, std::ios::binary);
        return tool.seal(out, in);
    }
    return false;
}

bool simpleEvpTestOpen(const EVP_CIPHER* cipherType, const char* inFile, const char* outFile, const char* keyFile) {
    EvpTool tool(cipherType, new SimpleEnvelope);
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.addKey(key)) {
            std::cerr << "Cannot add key" << std::endl;
            return false;
        }
    }
    
    if (std::ifstream in{inFile, std::ios::binary}) {
        std::ofstream out(outFile, std::ios::binary);
        return tool.open(out, in);
    }
    return false;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Invalid parameters: argc=" << argc << std::endl;
        return 1;
    }
    
    const char* cipherName = argv[1];
    const char* testId = argv[2];
    
    const EVP_CIPHER* cipherType;
    if (strcmp(cipherName, "aes-256-cbc") == 0) {
        cipherType = EVP_aes_256_cbc();
    } else if (strcmp(cipherName, "aes-256-ctr") == 0) {
        cipherType = EVP_aes_256_ctr();
    } else {
        std::cerr << "Invalid cipher type" << std::endl;
        return 1;
    }
    
    if (strcmp(testId, "addKey") == 0) {
        if (argc != 4) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestAddKey(cipherType, argv[3])?0:1;
    } else if (strcmp(testId, "addPub") == 0) {
        if (argc != 4) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestAddPub(cipherType, argv[3])?0:1;
    } else if (strcmp(testId, "addKeyAndPub") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestAddKeyAndPub(cipherType, argv[3], argv[4])?0:1;
    } else if (strcmp(testId, "seal") == 0) {
        if (argc < 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestSeal(cipherType, argv[3], argv[4], argc-5, &argv[5])?0:1;
    } else if (strcmp(testId, "open") == 0) {
        if (argc != 6) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return simpleEvpTestOpen(cipherType, argv[3], argv[4], argv[5])?0:1;
    } else {
        std::cerr << "Unknown test id: " << testId << std::endl;
        return 1;
    }
}
