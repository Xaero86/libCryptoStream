#ifndef RSA_TOOL_H
#define RSA_TOOL_H

#include "securetype.h"

#include <istream>
#include <ostream>
#include <mutex>
#include <openssl/evp.h>
#include <memory>
#include <functional>

class RsaTool final
{
public:
    explicit RsaTool() : _pKey(nullptr, &::EVP_PKEY_free), _hasPrivateKey(false), _hasPublicKey(false) {}
    
    RsaTool(const RsaTool&) = delete;
    RsaTool& operator=(const RsaTool&) = delete;
    
    bool generateKey(int keySize = 2048);
    
    bool getPrivateKey(std::ostream &out, bool formatText) const;
    bool getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const;
    
    bool getPublicKey(std::ostream &out, bool formatText) const;
    bool getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const;
    
    bool setKey(std::istream &in);
    bool setKey(const secured_buffer<unsigned char> &in);
    
    bool configured() const { return (bool) _pKey; }
    bool hasPrivateKey() const { return _hasPrivateKey; }
    bool hasPublicKey() const { return _hasPublicKey; }

    bool decrypt(std::ostream &out, std::istream &in) const;
    bool encrypt(std::ostream &out, std::istream &in) const;

    static std::size_t InStreamSize(std::istream &in);
    
private:
    std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)> _pKey;
    bool _hasPrivateKey;
    bool _hasPublicKey;
    
    void resetKeyStatus();
    void computeKeyStatus(EVP_PKEY *pkey);
    
    mutable std::mutex _mutex;
};

#endif // RSA_TOOL_H
