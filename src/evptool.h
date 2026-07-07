#ifndef EVP_TOOL_H
#define EVP_TOOL_H

#include "securetype.h"
#include "envelope.h"

#include <memory>
#include <vector>
#include <mutex>
#include <openssl/evp.h>

class EvpTool
{
public:
    explicit EvpTool(const EVP_CIPHER* cipherType, Envelope* envelope);

    EvpTool(const EvpTool&) = delete;
    EvpTool& operator=(const EvpTool&) = delete;
    
    void reset();
    bool addKey(std::istream &key);
    bool addKey(const secured_buffer<unsigned char> &key);
    void clearKeys();
    
    bool isValid() const               { return (_cipherType != nullptr); }
    bool hasPrivateKey() const         { return _hasPrivateKey; }
    bool hasPublicKey() const          { return _hasPublicKey; }

    bool open(std::ostream &out, std::istream &in) const;
    bool seal(std::ostream &out, std::istream &in) const;

    static std::size_t InStreamSize(std::istream &in);

private:
    const EVP_CIPHER*             _cipherType;
    std::unique_ptr<Envelope>     _envelope;
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> _vKey;
    bool                          _hasPrivateKey;
    bool                          _hasPublicKey;

    mutable std::mutex    _mutex;
};

#endif // EVP_TOOL_H
