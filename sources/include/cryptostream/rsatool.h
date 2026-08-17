#ifndef RSA_TOOL_H
#define RSA_TOOL_H

#include "cryptostream/export.h"
#include "cryptostream/securetype.h"

#include <istream>
#include <ostream>
#include <memory>

class RsaTool final
{
public:
    CRYPTO_STREAM_API explicit RsaTool() noexcept;
    CRYPTO_STREAM_API virtual ~RsaTool();

    RsaTool(const RsaTool&) = delete;
    RsaTool& operator=(const RsaTool&) = delete;

    CRYPTO_STREAM_API bool generateKey(int keySize = 2048) noexcept;

    CRYPTO_STREAM_API bool getPrivateKey(std::ostream &out, bool formatText) const noexcept;
    CRYPTO_STREAM_API bool getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;

    CRYPTO_STREAM_API bool getPublicKey(std::ostream &out, bool formatText) const noexcept;
    CRYPTO_STREAM_API bool getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;

    CRYPTO_STREAM_API bool setKey(std::istream &key) noexcept;
    CRYPTO_STREAM_API bool setKey(const secured_buffer<unsigned char> &key) noexcept;

    CRYPTO_STREAM_API bool configured() const noexcept;
    CRYPTO_STREAM_API bool hasPrivateKey() const noexcept;
    CRYPTO_STREAM_API bool hasPublicKey() const noexcept;

    CRYPTO_STREAM_API bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    CRYPTO_STREAM_API bool encrypt(std::ostream &out, std::istream &in) const noexcept;

private:
    class RsaToolImpl;
    std::unique_ptr<RsaToolImpl> _impl;
};

#endif // RSA_TOOL_H
