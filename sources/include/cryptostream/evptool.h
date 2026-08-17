#ifndef EVP_TOOL_H
#define EVP_TOOL_H

#include "cryptostream/export.h"
#include "cryptostream/securetype.h"
#include "cryptostream/envelope.h"

#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class EvpTool final
{
public:
    CRYPTO_STREAM_API explicit EvpTool(const EVP_CIPHER* cipherType, Envelope* envelope) noexcept;
    CRYPTO_STREAM_API virtual ~EvpTool();

    EvpTool(const EvpTool&) = delete;
    EvpTool& operator=(const EvpTool&) = delete;

    CRYPTO_STREAM_API void reset() noexcept;
    CRYPTO_STREAM_API bool addKey(std::istream &key) noexcept;
    CRYPTO_STREAM_API bool addKey(const secured_buffer<unsigned char> &key) noexcept;
    CRYPTO_STREAM_API void clearKeys() noexcept;

    CRYPTO_STREAM_API bool isValid() const noexcept;
    CRYPTO_STREAM_API bool hasPrivateKey() const noexcept;
    CRYPTO_STREAM_API bool hasPublicKey() const noexcept;

    CRYPTO_STREAM_API bool open(std::ostream &out, std::istream &in) const noexcept;
    CRYPTO_STREAM_API bool seal(std::ostream &out, std::istream &in) const noexcept;

private:
    class EvpToolImpl;
    std::unique_ptr<EvpToolImpl> _impl;
};

#endif // EVP_TOOL_H
