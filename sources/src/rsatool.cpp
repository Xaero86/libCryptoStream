#include "cryptostream/rsatool.h"
#include "rsatoolimpl.h"

#include "tools.h"

#include <openssl/rsa.h>

RsaTool::RsaTool() noexcept
    : _impl(std::make_unique<RsaToolImpl>())
{}

RsaTool::~RsaTool() = default;

bool RsaTool::generateKey(int keySize) noexcept
{
    return _impl->generateKey(keySize);
}

bool RsaTool::getPrivateKey(std::ostream &out, bool formatText) const noexcept
{
    return _impl->getPrivateKey(out, formatText);
}

bool RsaTool::getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept
{
    return _impl->getPrivateKey(out, formatText);
}

bool RsaTool::getPublicKey(std::ostream &out, bool formatText) const noexcept
{
    return _impl->getPublicKey(out, formatText);
}

bool RsaTool::getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept
{
    return _impl->getPublicKey(out, formatText);
}

bool RsaTool::setKey(std::istream &key) noexcept
{
    return _impl->setKey(key);
}

bool RsaTool::setKey(const secured_buffer<unsigned char> &key) noexcept
{
    return _impl->setKey(key);
}

bool RsaTool::configured() const noexcept
{
    return _impl->configured();
}

bool RsaTool::hasPrivateKey() const noexcept
{
    return _impl->hasPrivateKey();
}

bool RsaTool::hasPublicKey() const noexcept
{
    return _impl->hasPublicKey();
}

bool RsaTool::decrypt(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->decrypt(out, in);
}

bool RsaTool::encrypt(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->encrypt(out, in);
}

bool RsaTool::RsaToolImpl::generateKey(int keySize) noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    _pKey.reset();
    _hasPrivateKey = false;
    _hasPublicKey = false;
    
    if (keySize <= 0) {
        return false;
    }
    
    EVP_PKEY *pkey = nullptr;
    EvpPKeyCtxPtr uCtx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));

    if (!uCtx) {
        return false;
    }

    if (EVP_PKEY_keygen_init(uCtx.get()) <= 0) {
        return false;
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(uCtx.get(), keySize) <= 0) {
        return false;
    }

    if (EVP_PKEY_keygen(uCtx.get(), &pkey) <= 0) {
        return false;
    }
    
    computeKeyStatus(pkey);
    _pKey.reset(pkey);
    return true;
}

bool RsaTool::RsaToolImpl::getPrivateKey(std::ostream &out, bool formatText) const noexcept
{
    secured_buffer<unsigned char> outBuffer;
    if (getPrivateKey(outBuffer, formatText)) {
        out.write((const char*) outBuffer.get(), outBuffer.currentSize());
        return true;
    } else {
        return false;
    }
}

bool RsaTool::RsaToolImpl::getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    if (!_pKey) {
        return false;
    }
    const char *format = formatText?"PEM":"DER";
    OsslEncoderCtxPtr uEncCtx;
    unsigned char *data = nullptr;
    std::size_t datalen;

    uEncCtx.reset(OSSL_ENCODER_CTX_new_for_pkey(_pKey.get(),
                                                OSSL_KEYMGMT_SELECT_KEYPAIR | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                                format, nullptr, nullptr));
    if (!uEncCtx) {
        return false;
    }
    if (OSSL_ENCODER_to_data(uEncCtx.get(), &data, &datalen) <= 0) {
        return false;
    }
    out.reset(datalen);
    out.appendData(data, datalen);
    OPENSSL_free(data);
    
    return true;
}

bool RsaTool::RsaToolImpl::getPublicKey(std::ostream &out, bool formatText) const noexcept
{
    secured_buffer<unsigned char> outBuffer;
    if (getPublicKey(outBuffer, formatText)) {
        out.write((const char*) outBuffer.get(), outBuffer.currentSize());
        return true;
    } else {
        return false;
    }
}

bool RsaTool::RsaToolImpl::getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    if (!_pKey) {
        return false;
    }
    const char *format = formatText?"PEM":"DER";
    OsslEncoderCtxPtr uEncCtx;
    unsigned char *data = nullptr;
    std::size_t datalen;

    uEncCtx.reset(OSSL_ENCODER_CTX_new_for_pkey(_pKey.get(),
                                                OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                                format, nullptr, nullptr));
    if (!uEncCtx) {
        return false;
    }
    if (OSSL_ENCODER_to_data(uEncCtx.get(), &data, &datalen) <= 0) {
        return false;
    }
    out.reset(datalen);
    out.appendData(data, datalen);
    OPENSSL_free(data);
    
    return true;
}

bool RsaTool::RsaToolImpl::setKey(std::istream &key) noexcept
{
    std::size_t keyLen = InStreamSize(key);
    if (keyLen == 0)  { return false; }
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), keyLen);
    if (key.gcount() != keyLen) {
        return false;
    }
    keyBuf.setCurrentSize(keyLen);

    return setKey(keyBuf);
}

bool RsaTool::RsaToolImpl::setKey(const secured_buffer<unsigned char> &key) noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    _pKey.reset();
    _hasPrivateKey = false;
    _hasPublicKey = false;
    
    OsslDecoderCtxPtr uDecCtx;
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    std::size_t datalen = key.currentSize();
    
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr,
                                                0, nullptr, nullptr));
    if (!uDecCtx) {
        return false;
    }                                   
    
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) {
        return false;
    }
    
    computeKeyStatus(pkey);
    _pKey.reset(pkey);
    return true;
}

void RsaTool::RsaToolImpl::computeKeyStatus(EVP_PKEY *pkey) noexcept
{
    EvpPKeyCtxPtr uCtx(EVP_PKEY_CTX_new(pkey, nullptr));
    if (!uCtx) {
        return;
    }
    if (EVP_PKEY_private_check(uCtx.get()) == 1) {
        _hasPrivateKey = true;
    }
    if (EVP_PKEY_public_check(uCtx.get()) == 1) {
        _hasPublicKey = true;
    }
}

bool RsaTool::RsaToolImpl::decrypt(std::ostream &out, std::istream &in) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    if (!_hasPrivateKey) {
        return false;
    }
    
    EvpPKeyCtxPtr uCtx(EVP_PKEY_CTX_new(_pKey.get(), nullptr));
    if (!uCtx) {
        return false;
    }
    if (EVP_PKEY_decrypt_init(uCtx.get()) <= 0) {
        return false;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(uCtx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        return false;
    }
    
    std::size_t inLen = InStreamSize(in);
    if (inLen == 0)  { return false; }
    std::unique_ptr<unsigned char[]> inData(new unsigned char[inLen]);
    in.read((char*) inData.get(), (std::streamsize) inLen);
    
    std::size_t outLen;
    if (EVP_PKEY_decrypt(uCtx.get(), nullptr, &outLen, inData.get(), inLen) <= 0) {
        return false;
    }
    
    std::unique_ptr<unsigned char[]> outData(new unsigned char[outLen]);
    
    if (EVP_PKEY_decrypt(uCtx.get(), outData.get(), &outLen, inData.get(), inLen) <= 0) {
        return false;
    }
    out.write((const char*) outData.get(), (std::streamsize) outLen);
    return true;
}

bool RsaTool::RsaToolImpl::encrypt(std::ostream &out, std::istream &in) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    if (!_hasPublicKey) {
        return false;
    }
    
    EvpPKeyCtxPtr uCtx(EVP_PKEY_CTX_new(_pKey.get(), nullptr));
    if (!uCtx) {
        return false;
    }
    if (EVP_PKEY_encrypt_init(uCtx.get()) <= 0) {
        return false;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(uCtx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        return false;
    }
    
    std::size_t inLen = InStreamSize(in);
    if (inLen == 0)  { return false; }
    std::unique_ptr<unsigned char[]> inData(new unsigned char[inLen]);
    in.read((char*) inData.get(), (std::streamsize) inLen);
    
    std::size_t outLen;
    if (EVP_PKEY_encrypt(uCtx.get(), nullptr, &outLen, inData.get(), inLen) <= 0) {
        return false;
    }
    
    std::unique_ptr<unsigned char[]> outData(new unsigned char[outLen]);
    
    if (EVP_PKEY_encrypt(uCtx.get(), outData.get(), &outLen, inData.get(), inLen) <= 0) {
        return false;
    }
    out.write((const char*) outData.get(), (std::streamsize) outLen);
    return true;
}
