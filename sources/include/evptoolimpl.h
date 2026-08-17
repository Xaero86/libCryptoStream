#ifndef EVP_TOOL_IMPL_H
#define EVP_TOOL_IMPL_H

#include "cryptostream/evptool.h"

#include "openssluniqueptr.h"

#include <vector>
#include <mutex>

class EvpTool::EvpToolImpl final
{
public:
    explicit EvpToolImpl(const EVP_CIPHER* cipherType, Envelope* envelope) noexcept;

    EvpToolImpl(const EvpToolImpl&) = delete;
    EvpToolImpl& operator=(const EvpToolImpl&) = delete;
    
    void reset() noexcept;
    bool addKey(std::istream &key) noexcept;
    bool addKey(const secured_buffer<unsigned char> &key) noexcept;
    void clearKeys() noexcept;
    
    bool isValid() const noexcept               { return (_cipherType != nullptr); }
    bool hasPrivateKey() const noexcept         { return _hasPrivateKey; }
    bool hasPublicKey() const noexcept          { return _hasPublicKey; }

    bool open(std::ostream &out, std::istream &in) const noexcept;
    bool seal(std::ostream &out, std::istream &in) const noexcept;

private:
    const EVP_CIPHER*             _cipherType;
    std::unique_ptr<Envelope>     _envelope;
    std::vector<EvpPKeyPtr>       _vKeys;
    bool                          _hasPrivateKey;
    bool                          _hasPublicKey;

    mutable std::mutex                    _mutex;
    mutable secured_buffer<unsigned char> _inBuffer;
    mutable secured_buffer<unsigned char> _outBuffer;
};

#endif // EVP_TOOL_IMPL_H
