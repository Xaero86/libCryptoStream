#include "rsatool.h"

#include <fstream>
#include <iostream>

bool rsaTestGenerateKey1(const char* format, const char* outFile) {
    RsaTool tool;
    
    if (!tool.generateKey(2048)) {
        std::cerr << "Cannot generate key" << std::endl;
        return false;
    }
    
    bool formatText = false;
    if (strcmp(format, "PEM") == 0) {
        formatText = true;
    } else if (strcmp(format, "DER") == 0) {
        formatText = false;
    } else {
        std::cerr << "Invalid format" << std::endl;
        return false;
    }
    
    std::ofstream out(outFile, std::ios::binary);
    return tool.getPrivateKey(out, formatText);
}

bool rsaTestGenerateKey2(const char* format, const char* outFile) {
    RsaTool tool;
    
    if (!tool.generateKey(2048)) {
        std::cerr << "Cannot generate key" << std::endl;
        return false;
    }
    
    bool formatText = false;
    if (strcmp(format, "PEM") == 0) {
        formatText = true;
    } else if (strcmp(format, "DER") == 0) {
        formatText = false;
    } else {
        std::cerr << "Invalid format" << std::endl;
        return false;
    }
    
    std::ofstream out(outFile, std::ios::binary);
    secured_buffer<unsigned char> outBuf;
    if (tool.getPrivateKey(outBuf, formatText)) {
        out.write((const char*) outBuf.get(), outBuf.currentSize());
        out.flush();
        return true;
    } else {
        return false;
    }
}

bool rsaTestGeneratePub1(const char* format, const char* keyFile, const char* outFile) {
    RsaTool tool;
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.setKey(key)) {
            std::cerr << "Cannot set key" << std::endl;
            return false;
        }
    }
    
    bool formatText = false;
    if (strcmp(format, "PEM") == 0) {
        formatText = true;
    } else if (strcmp(format, "DER") == 0) {
        formatText = false;
    } else {
        std::cerr << "Invalid format" << std::endl;
        return false;
    }
    
    std::ofstream out(outFile, std::ios::binary);
    return tool.getPublicKey(out, formatText);
}

bool rsaTestGeneratePub2(const char* format, const char* keyFile, const char* outFile) {
    RsaTool tool;
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        key.seekg(0, std::istream::end);
        std::size_t keySize = key.tellg();
        key.seekg(0, std::istream::beg);
        if (key.fail()) {
            std::cerr << "Cannot read key" << std::endl;
            return false;
        }
        
        secured_buffer<unsigned char> keyBuf(keySize);
        key.read((char*)keyBuf.get(), keySize);
        keyBuf.setCurrentSize(keySize);
        
        if (!tool.setKey(keyBuf)) {
            std::cerr << "Cannot set key" << std::endl;
            return false;
        }
    }
    
    bool formatText = false;
    if (strcmp(format, "PEM") == 0) {
        formatText = true;
    } else if (strcmp(format, "DER") == 0) {
        formatText = false;
    } else {
        std::cerr << "Invalid format" << std::endl;
        return false;
    }
    
    std::ofstream out(outFile, std::ios::binary);
    secured_buffer<unsigned char> outBuf;
    if (tool.getPublicKey(outBuf, formatText)) {
        out.write((const char*) outBuf.get(), outBuf.currentSize());
        out.flush();
        return true;
    } else {
        return false;
    }
}

bool rsaTestReadKey(const char* keyFile) {
    RsaTool tool;
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.setKey(key)) {
            std::cerr << "Cannot set key" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            return hasPriv && hasPub;
        }
    }
}

bool rsaTestReadPub(const char* pubFile) {
    RsaTool tool;
    
    if (std::ifstream pub{pubFile, std::ios::binary}) {
        if (!tool.setKey(pub)) {
            std::cerr << "Cannot set pub" << std::endl;
        } else {
            bool hasPriv = tool.hasPrivateKey();
            bool hasPub = tool.hasPublicKey();
            return !hasPriv && hasPub;
        }
    }
}

bool rsaTestEncrypt(const char* pubFile, const char* inFile, const char* outFile) {
    RsaTool tool;
    
    if (std::ifstream key{pubFile, std::ios::binary}) {
        if (!tool.setKey(key)) {
            std::cerr << "Cannot set key" << std::endl;
            return false;
        }
    }
    
    if (std::ifstream in{inFile, std::ios::binary}) {
        std::ofstream out(outFile, std::ios::binary);
        return tool.encrypt(out, in);
    }
}

bool rsaTestDecrypt(const char* keyFile, const char* inFile, const char* outFile) {
    RsaTool tool;
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.setKey(key)) {
            std::cerr << "Cannot set key" << std::endl;
            return false;
        }
    }
    
    if (std::ifstream in{inFile, std::ios::binary}) {
        std::ofstream out(outFile, std::ios::binary);
        return tool.decrypt(out, in);
    }
}

bool rsaTestDecryptKO(const char* keyFile, const char* inFile, const char* outFile) {
    RsaTool tool;
    
    if (std::ifstream key{keyFile, std::ios::binary}) {
        if (!tool.setKey(key)) {
            std::cerr << "Cannot set key" << std::endl;
            return false;
        }
    }
    
    if (std::ifstream in{inFile, std::ios::binary}) {
        std::ofstream out(outFile, std::ios::binary);
        return !tool.decrypt(out, in);
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Invalid parameters: argc=" << argc << std::endl;
        return 1;
    }
    const char* testId = argv[1];
    
    if (strcmp(testId, "genKey1") == 0) {
        if (argc != 4) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestGenerateKey1(argv[2], argv[3])?0:1;
    } else if (strcmp(testId, "genKey2") == 0) {
        if (argc != 4) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestGenerateKey2(argv[2], argv[3])?0:1;
    } else if (strcmp(testId, "genPub1") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestGeneratePub1(argv[2], argv[3], argv[4])?0:1;
    } else if (strcmp(testId, "genPub2") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestGeneratePub2(argv[2], argv[3], argv[4])?0:1;
    } else if (strcmp(testId, "readKey") == 0) {
        if (argc != 3) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestReadKey(argv[2])?0:1;
    } else if (strcmp(testId, "readPub") == 0) {
        if (argc != 3) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestReadPub(argv[2])?0:1;
    } else if (strcmp(testId, "enc") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestEncrypt(argv[2], argv[3], argv[4])?0:1;
    } else if (strcmp(testId, "dec") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestDecrypt(argv[2], argv[3], argv[4])?0:1;
    } else if (strcmp(testId, "decKO") == 0) {
        if (argc != 5) {
            std::cerr << "Invalid parameters: argc=" << argc << std::endl;
            return 1;
        }
        return rsaTestDecryptKO(argv[2], argv[3], argv[4])?0:1;
    } else {
        std::cerr << "Unknown test id: " << testId << std::endl;
        return 1;
    }
}
