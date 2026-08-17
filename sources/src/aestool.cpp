#include "cryptostream/aestool.h"
#include "aestoolimpl.h"

#include "openssluniqueptr.h"

#include <memory>
#include <openssl/rand.h>

AesTool::AesTool(const EVP_CIPHER* cipherType) noexcept
    : _impl(std::make_unique<AesToolImpl>(cipherType))
{}

AesTool::~AesTool() = default;

void AesTool::setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter) noexcept
{
    _impl->setPassword(password, salt, saltlen, iter);
}

void AesTool::setKey(const secured_buffer<unsigned char> &key) noexcept
{
    _impl->setKey(key);
}

void AesTool::reset() noexcept
{
    _impl->reset();
}

bool AesTool::isValid() const noexcept
{
    return _impl->isValid();
}

bool AesTool::isConfigured() const noexcept
{
    return _impl->isConfigured();
}

int AesTool::requiredKeyLen() const noexcept
{
    return _impl->requiredKeyLen();
}

int AesTool::requiredIvLen() const noexcept
{
    return _impl->requiredIvLen();
}

int AesTool::requiredTagLen() const noexcept
{
    return _impl->requiredTagLen();
}

bool AesTool::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const noexcept
{
    return _impl->decrypt(out, in, iv, ivLen, tag, tagLen);
}

bool AesTool::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const noexcept
{
    return _impl->decrypt(out, in, iv, ivLen);
}

bool AesTool::decrypt(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->decrypt(out, in);
}

bool AesTool::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const noexcept
{
    return _impl->encrypt(out, in, iv, ivLen, tag, tagLen);
}

bool AesTool::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const noexcept
{
    return _impl->encrypt(out, in, iv, ivLen);
}

bool AesTool::encrypt(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->encrypt(out, in);
}

int AesTool::AdvisableSaltLen() noexcept
{
    return AesToolImpl::AdvisableSaltLen();
}

bool AesTool::GenerateSalt(unsigned char *salt, int saltlen) noexcept
{
    return AesToolImpl::GenerateSalt(salt, saltlen);
}

static constexpr std::size_t CIPHER_PROCESS_BLOCK_SIZE = 4096;

AesTool::AesToolImpl::AesToolImpl(const EVP_CIPHER* cipherType) noexcept
    : _cipherType(cipherType), _key(), _inBuffer(), _outBuffer()
{
    if (EVP_CIPHER_get_flags(_cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) {
        // GCM only
        if (_cipherType != EVP_aes_256_gcm()) {
            _cipherType = nullptr;
        }
    }
    try {
        _inBuffer.reset(CIPHER_PROCESS_BLOCK_SIZE);
        _outBuffer.reset(CIPHER_PROCESS_BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH);
    } catch (std::bad_alloc const&) {
        _cipherType = nullptr;
    }
}

void AesTool::AesToolImpl::setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter) noexcept
{
    if (!isValid()) { return; }
    
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return;
    }

    _key.reset();
    if (!password || (saltlen < 1) || (iter < 1)) {
        return;
    }
    
    int keyLen = EVP_CIPHER_get_key_length(_cipherType);
    _key.reset(keyLen);
    if (PKCS5_PBKDF2_HMAC(password.get(), (int) password.currentSize(),
                          salt, saltlen,
                          iter, EVP_sha256(),
                          keyLen, _key.get()) <= 0) {
        _key.reset();
        return;
    }
    _key.setCurrentSize(keyLen);
}

void AesTool::AesToolImpl::setKey(const secured_buffer<unsigned char> &key) noexcept
{
    if (!isValid()) { return; }
    
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return;
    }
    
    _key.reset();
    if ((int) key.currentSize() != requiredKeyLen()) {
        return;
    }
    
    _key.reset(key.currentSize());
    _key.appendData(key.get(), key.currentSize());
}

void AesTool::AesToolImpl::reset() noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return;
    }
    _key.reset();
}

int AesTool::AesToolImpl::requiredKeyLen() const noexcept
{
    if (!isValid()) { return -1; }
    return EVP_CIPHER_get_key_length(_cipherType);
}

int AesTool::AesToolImpl::requiredIvLen() const noexcept
{
    if (!isValid()) { return -1; }
    return EVP_CIPHER_get_iv_length(_cipherType);
}

int AesTool::AesToolImpl::requiredTagLen() const noexcept
{
    if (!isValid()) { return -1; }
    if (_cipherType == EVP_aes_256_gcm()) {
        return 16;
    }
    return 0;
}

bool AesTool::AesToolImpl::decryptInternal(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen, bool ivTagInStream) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }

    if (!isConfigured()) { return false; }
    
    std::unique_ptr<unsigned char[]> localIv;
    std::unique_ptr<unsigned char[]> localTag;
    try {
        localIv.reset(new unsigned char[ivLen]);
        localTag.reset(new unsigned char[tagLen]);
    } catch (std::bad_alloc const&) {
        return false;
    }
    if (ivTagInStream) {
        in.read((char*) localIv.get(), ivLen);
        if (in.gcount() != ivLen) {
            return false;
        }
    } else {
        memcpy(localIv.get(), iv, ivLen);
        memcpy(localTag.get(), tag, tagLen);
    }
    
    EvpCipherCtxPtr uCtx(EVP_CIPHER_CTX_new());
    if (!uCtx) {
        return false;
    }
    if (EVP_DecryptInit_ex(uCtx.get(), _cipherType, nullptr, nullptr, nullptr) <= 0) {
        return false;
    }
    if (_cipherType == EVP_aes_256_gcm()) {
        if (EVP_CIPHER_CTX_ctrl(uCtx.get(), EVP_CTRL_GCM_SET_IVLEN, ivLen, nullptr) <= 0) {
            return false;
        }
        if (tagLen != requiredTagLen()) {
            return false;
        }
    } else if (ivLen != requiredIvLen()) {
        return false;
    }
    if (EVP_DecryptInit_ex(uCtx.get(), nullptr, nullptr, (unsigned char*) _key.get(), localIv.get()) <= 0) {
        return false;
    }
    int outProcessSize = 0;

    if (ivTagInStream && (tagLen > 0)) {
        in.read((char*) localTag.get(), tagLen);
        if (in.gcount() != tagLen) {
            return false;
        }
    }
    
    do {
        in.read((char*) _inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        if (ivTagInStream && (tagLen > 0)) {
            if (in.gcount() > tagLen) {
                if (EVP_DecryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, localTag.get(), tagLen) <= 0) {
                    return false;
                }
                out.write((const char*) _outBuffer.get(), outProcessSize);
                if (EVP_DecryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, _inBuffer.get(), (int) in.gcount() - tagLen) <= 0) {
                    return false;
                }
                out.write((const char*) _outBuffer.get(), outProcessSize);
                memcpy(localTag.get(), &_inBuffer[in.gcount() - tagLen], tagLen);
            } else {
                if (EVP_DecryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, localTag.get(), (int) in.gcount()) <= 0) {
                    return false;
                }
                out.write((const char*) _outBuffer.get(), outProcessSize);
                memmove(localTag.get(), &localTag[in.gcount()], tagLen - in.gcount());
                memcpy(&localTag[tagLen - in.gcount()], _inBuffer.get(), in.gcount());
            }
        } else {
            if (in.gcount() > 0) {
                if (EVP_DecryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, _inBuffer.get(), (int) in.gcount()) <= 0) {
                    return false;
                }
                out.write((const char*) _outBuffer.get(), outProcessSize);
            }
        }
    } while (in.gcount() == CIPHER_PROCESS_BLOCK_SIZE);

    if (_cipherType == EVP_aes_256_gcm()) {
        if (EVP_CIPHER_CTX_ctrl(uCtx.get(), EVP_CTRL_GCM_SET_TAG, tagLen, (void *)localTag.get()) <= 0) {
            return false;
        }
    }
    if (EVP_DecryptFinal_ex(uCtx.get(), _outBuffer.get(), &outProcessSize) <= 0) {
        return false;
    }
    out.write((const char*) _outBuffer.get(), outProcessSize);

    return true;
}

bool AesTool::AesToolImpl::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const noexcept
{
    return decryptInternal(out, in, iv, ivLen, tag, tagLen, false);
}

bool AesTool::AesToolImpl::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const noexcept
{
    if (_cipherType == EVP_aes_256_gcm()) {
        return false;
    }
    return decryptInternal(out, in, iv, ivLen, nullptr, 0, false);
}

bool AesTool::AesToolImpl::decrypt(std::ostream &out, std::istream &in) const noexcept
{
    int ivLen = requiredIvLen();
    int tagLen = requiredTagLen();
    return decryptInternal(out, in, nullptr, ivLen, nullptr, tagLen, true);
}

bool AesTool::AesToolImpl::encryptInternal(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen, bool ivTagInStream) const noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }

    if (!isConfigured()) { return false; }
    
    if ((RAND_status() != 1) && (RAND_poll() != 1)) {
        return false;
    }
    if (RAND_priv_bytes(iv, ivLen) != 1) {
        return false;
    }
    if (ivTagInStream) {
        out.write((const char*) iv, ivLen);
    }
    EvpCipherCtxPtr uCtx(EVP_CIPHER_CTX_new());
    if (!uCtx) {
        return false;
    }
    if (EVP_EncryptInit_ex(uCtx.get(), _cipherType, nullptr, nullptr, nullptr) <= 0) {
        return false;
    }
    if (_cipherType == EVP_aes_256_gcm()) {
        if (EVP_CIPHER_CTX_ctrl(uCtx.get(), EVP_CTRL_GCM_SET_IVLEN, ivLen, nullptr) <= 0) {
            return false;
        }
        if (tagLen != requiredTagLen()) {
            return false;
        }
    } else if (ivLen != requiredIvLen()) {
        return false;
    }
    if (EVP_EncryptInit_ex(uCtx.get(), nullptr, nullptr, (unsigned char*) _key.get(), iv) <= 0) {
        return false;
    }
    int outProcessSize = 0;

    do {
        in.read((char*) _inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        if (in.gcount() > 0) {
            if (EVP_EncryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, _inBuffer.get(), (int) in.gcount()) <= 0) {
                return false;
            }
            out.write((const char*) _outBuffer.get(), outProcessSize);
            if (out.bad()) {
                return false;
            }
        }
    } while (in.gcount() == CIPHER_PROCESS_BLOCK_SIZE);

    if (EVP_EncryptFinal_ex(uCtx.get(), _outBuffer.get(), &outProcessSize) <= 0) {
        return false;
    }
    if (_cipherType == EVP_aes_256_gcm()) {
        if (EVP_CIPHER_CTX_ctrl(uCtx.get(), EVP_CTRL_GCM_GET_TAG, tagLen, tag) <= 0) {
            return false;
        }
        if (ivTagInStream) {
            out.write((const char*) tag, tagLen);
        }
    }
    out.write((const char*) _outBuffer.get(), outProcessSize);
    if (out.bad()) {
        return false;
    }

    return true;
}

bool AesTool::AesToolImpl::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const noexcept
{
    return encryptInternal(out, in, iv, ivLen, tag, tagLen, false);
}

bool AesTool::AesToolImpl::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const noexcept
{
    if (_cipherType == EVP_aes_256_gcm()) {
        return false;
    }
    return encryptInternal(out, in, iv, ivLen, nullptr, 0, false);
}

bool AesTool::AesToolImpl::encrypt(std::ostream &out, std::istream &in) const noexcept
{
    int ivLen = requiredIvLen();
    if (ivLen < 0) {
        return false;
    }
    int tagLen = requiredTagLen();
    if (tagLen < 0) {
        return false;
    }
    std::unique_ptr<unsigned char[]> iv;
    std::unique_ptr<unsigned char[]> tag;
    try {
        iv.reset(new unsigned char[ivLen]);
        tag.reset(new unsigned char[tagLen]);
    } catch (std::bad_alloc const&) {
        return false;
    }
    return encryptInternal(out, in, iv.get(), ivLen, tag.get(), tagLen, true);
}

bool AesTool::AesToolImpl::GenerateSalt(unsigned char *salt, int saltlen) noexcept
{
    if ((RAND_status() != 1) && (RAND_poll() != 1)) {
        return false;
    }
    return (RAND_priv_bytes(salt, saltlen) != 1);
}
