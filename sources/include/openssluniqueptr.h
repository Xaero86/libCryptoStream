#ifndef OPENSSL_UNIQUE_PTR_H
#define OPENSSL_UNIQUE_PTR_H

#include <memory>
#include <openssl/evp.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>

template <typename T, void (*Deleter)(T*)>
class OpenSSLUniquePtr : public std::unique_ptr<T, void(*)(T*)> {
public:
    using std::unique_ptr<T, void(*)(T*)>::unique_ptr;
    explicit OpenSSLUniquePtr(T* ptr = nullptr) :
        std::unique_ptr<T, void(*)(T*)>(ptr, Deleter) {}
};

using EvpCipherCtxPtr = OpenSSLUniquePtr<EVP_CIPHER_CTX, &EVP_CIPHER_CTX_free>;
using EvpPKeyCtxPtr = OpenSSLUniquePtr<EVP_PKEY_CTX, &EVP_PKEY_CTX_free>;
using EvpPKeyPtr = OpenSSLUniquePtr<EVP_PKEY, &EVP_PKEY_free>;
using OsslDecoderCtxPtr = OpenSSLUniquePtr<OSSL_DECODER_CTX, &OSSL_DECODER_CTX_free>;
using OsslEncoderCtxPtr = OpenSSLUniquePtr<OSSL_ENCODER_CTX, &OSSL_ENCODER_CTX_free>;

#endif // OPENSSL_UNIQUE_PTR_H
