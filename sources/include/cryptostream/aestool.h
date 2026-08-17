#ifndef AES_TOOL_H
#define AES_TOOL_H

#include "cryptostream/export.h"
#include "cryptostream/securetype.h"

#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class AesTool final
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    CRYPTO_STREAM_API explicit AesTool(const EVP_CIPHER* cipherType) noexcept;
    CRYPTO_STREAM_API virtual ~AesTool();

    AesTool(const AesTool&) = delete;
    AesTool& operator=(const AesTool&) = delete;

    CRYPTO_STREAM_API void setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER) noexcept;
    CRYPTO_STREAM_API void setKey(const secured_buffer<unsigned char> &key) noexcept;
    CRYPTO_STREAM_API void reset() noexcept;

    CRYPTO_STREAM_API bool isValid() const noexcept;
    CRYPTO_STREAM_API bool isConfigured() const noexcept;
    CRYPTO_STREAM_API int requiredKeyLen() const noexcept;
    CRYPTO_STREAM_API int requiredIvLen() const noexcept;
    CRYPTO_STREAM_API int requiredTagLen() const noexcept;

    CRYPTO_STREAM_API bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const noexcept;
    CRYPTO_STREAM_API bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const noexcept;
    CRYPTO_STREAM_API bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    CRYPTO_STREAM_API bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const noexcept;
    CRYPTO_STREAM_API bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const noexcept;
    CRYPTO_STREAM_API bool encrypt(std::ostream &out, std::istream &in) const noexcept;

    CRYPTO_STREAM_API static int AdvisableSaltLen() noexcept;
    CRYPTO_STREAM_API static bool GenerateSalt(unsigned char *salt, int saltlen) noexcept;

private:
    class AesToolImpl;
    std::unique_ptr<AesToolImpl> _impl;
};

#endif // AES_TOOL_H
