#ifndef RSA_TOOL_IMPL_H
#define RSA_TOOL_IMPL_H

#include "cryptostream/rsatool.h"

#include "openssluniqueptr.h"

#include <mutex>

class RsaTool::RsaToolImpl final
{
public:
    explicit RsaToolImpl() noexcept : _pKey(nullptr), _hasPrivateKey(false), _hasPublicKey(false) {}
    virtual ~RsaToolImpl() = default;
    
    RsaToolImpl(const RsaToolImpl&) = delete;
    RsaToolImpl& operator=(const RsaToolImpl&) = delete;
    
    bool generateKey(int keySize = 2048) noexcept;
    
    bool getPrivateKey(std::ostream &out, bool formatText) const noexcept;
    bool getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;
    
    bool getPublicKey(std::ostream &out, bool formatText) const noexcept;
    bool getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;
    
    bool setKey(std::istream &key) noexcept;
    bool setKey(const secured_buffer<unsigned char> &key) noexcept;
    
    bool configured() const noexcept     { return (bool) _pKey; }
    bool hasPrivateKey() const noexcept  { return _hasPrivateKey; }
    bool hasPublicKey() const noexcept   { return _hasPublicKey; }

    bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in) const noexcept;

private:
    EvpPKeyPtr    _pKey;
    bool          _hasPrivateKey;
    bool          _hasPublicKey;
    
    void computeKeyStatus(EVP_PKEY *pkey) noexcept;
    
    mutable std::mutex _mutex;
};

#endif // RSA_TOOL_IMPL_H
