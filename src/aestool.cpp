#include "aestool.h"

#include <memory>
#include <openssl/rand.h>

AesTool::AesTool(const EVP_CIPHER* cipherType)
    : _cipherType(cipherType), _key()
{
    if (EVP_CIPHER_get_flags(_cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) {
        // GCM only
        if (_cipherType != EVP_aes_256_gcm()) {
            _cipherType = nullptr;
        }
    }
}

void AesTool::setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter)
{
    if (!isValid()) { return; }
    
    std::lock_guard<std::mutex> guard(_mutex);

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

void AesTool::setKey(const secured_buffer<unsigned char> &key)
{
    if (!isValid()) { return; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    _key.reset();
    if (key.currentSize() != requiredKeyLen()) {
        return;
    }
    
    _key.reset(key.currentSize());
    _key.appendData(key.get(), key.currentSize());
}

void AesTool::reset()
{
    std::lock_guard<std::mutex> guard(_mutex);
    _key.reset();
}

int AesTool::requiredKeyLen() const
{
    if (!isValid()) { return -1; }
    return EVP_CIPHER_get_key_length(_cipherType);
}

int AesTool::requiredIvLen() const
{
    if (!isValid()) { return -1; }
    return EVP_CIPHER_get_iv_length(_cipherType);
}

int AesTool::requiredTagLen() const
{
    if (!isValid()) { return -1; }
    if (_cipherType == EVP_aes_256_gcm()) {
        return 16;
    }
    return 0;
}

#define CIPHER_PROCESS_BLOCK_SIZE          1024

bool AesTool::decryptInternal(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen, bool ivTagInStream) const
{
    std::lock_guard<std::mutex> guard(_mutex);

    if (!isConfigured()) { return false; }
    
    std::unique_ptr<unsigned char[]> localIv(new unsigned char[ivLen]);
    std::unique_ptr<unsigned char[]> localTag(new unsigned char[tagLen]);
    if (ivTagInStream) {
        in.read((char*) localIv.get(), ivLen);
    } else {
        memcpy(localIv.get(), iv, ivLen);
        memcpy(localTag.get(), tag, tagLen);
    }
    
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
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
    std::unique_ptr<unsigned char[]> inBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE]);
    std::unique_ptr<unsigned char[]> outBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH]);
    int outProcessSize = 0;

    if (ivTagInStream && (tagLen > 0)) {
        in.read((char*) localTag.get(), tagLen);
        if (in.gcount() != tagLen) {
            return false;
        }
    }
    
    do {
        in.read((char*) inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        if (ivTagInStream && (tagLen > 0)) {
            if (in.gcount() > tagLen) {
                if (EVP_DecryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, localTag.get(), tagLen) <= 0) {
                    return false;
                }
                out.write((const char*) outBuffer.get(), outProcessSize);
                if (EVP_DecryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, inBuffer.get(), (int) in.gcount() - tagLen) <= 0) {
                    return false;
                }
                out.write((const char*) outBuffer.get(), outProcessSize);
                memcpy(localTag.get(), &inBuffer[in.gcount() - tagLen], tagLen);
            } else {
                if (EVP_DecryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, localTag.get(), (int) in.gcount()) <= 0) {
                    return false;
                }
                out.write((const char*) outBuffer.get(), outProcessSize);
                memmove(localTag.get(), &localTag[in.gcount()], tagLen - in.gcount());
                memcpy(&localTag[tagLen - in.gcount()], inBuffer.get(), in.gcount());
            }
        } else {
            if (in.gcount() > 0) {
                if (EVP_DecryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, inBuffer.get(), (int) in.gcount()) <= 0) {
                    return false;
                }
                out.write((const char*) outBuffer.get(), outProcessSize);
            }
        }
    } while (in.gcount() == CIPHER_PROCESS_BLOCK_SIZE);

    if (_cipherType == EVP_aes_256_gcm()) {
        if (EVP_CIPHER_CTX_ctrl(uCtx.get(), EVP_CTRL_GCM_SET_TAG, tagLen, (void *)localTag.get()) <= 0) {
            return false;
        }
    }
    if (EVP_DecryptFinal_ex(uCtx.get(), outBuffer.get(), &outProcessSize) <= 0) {
        return false;
    }
    out.write((const char*) outBuffer.get(), outProcessSize);

    return true;
}

bool AesTool::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const
{
    return decryptInternal(out, in, iv, ivLen, tag, tagLen, false);
}

bool AesTool::decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const
{
    if (_cipherType == EVP_aes_256_gcm()) {
        return false;
    }
    return decryptInternal(out, in, iv, ivLen, nullptr, 0, false);
}

bool AesTool::decrypt(std::ostream &out, std::istream &in) const
{
    int ivLen = requiredIvLen();
    int tagLen = requiredTagLen();
    return decryptInternal(out, in, nullptr, ivLen, nullptr, tagLen, true);
}

bool AesTool::encryptInternal(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen, bool ivTagInStream) const
{
    std::lock_guard<std::mutex> guard(_mutex);

    if (!isConfigured()) { return false; }
    
    if ((RAND_status() != 1) && (RAND_poll() != 1)) {
        return false;
    }
    if (RAND_bytes(iv, ivLen) != 1) {
        return false;
    }
    if (ivTagInStream) {
        out.write((const char*) iv, ivLen);
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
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
    std::unique_ptr<unsigned char[]> inBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE]);
    std::unique_ptr<unsigned char[]> outBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH]);
    int outProcessSize = 0;

    do {
        in.read((char*) inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        if (in.gcount() > 0) {
            if (EVP_EncryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, inBuffer.get(), (int) in.gcount()) <= 0) {
                return false;
            }
            out.write((const char*) outBuffer.get(), outProcessSize);
            if (out.bad()) {
                return false;
            }
        }
    } while (in.gcount() == CIPHER_PROCESS_BLOCK_SIZE);

    if (EVP_EncryptFinal_ex(uCtx.get(), outBuffer.get(), &outProcessSize) <= 0) {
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
    out.write((const char*) outBuffer.get(), outProcessSize);
    if (out.bad()) {
        return false;
    }

    return true;
}

bool AesTool::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const
{
    return encryptInternal(out, in, iv, ivLen, tag, tagLen, false);
}

bool AesTool::encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const
{
    if (_cipherType == EVP_aes_256_gcm()) {
        return false;
    }
    return encryptInternal(out, in, iv, ivLen, nullptr, 0, false);
}

bool AesTool::encrypt(std::ostream &out, std::istream &in) const
{
    int ivLen = requiredIvLen();
    if (ivLen < 0) {
        return false;
    }
    std::unique_ptr<unsigned char[]> iv(new unsigned char[ivLen]);
    int tagLen = requiredTagLen();
    if (tagLen < 0) {
        return false;
    }
    std::unique_ptr<unsigned char[]> tag(new unsigned char[tagLen]);
    return encryptInternal(out, in, iv.get(), ivLen, tag.get(), tagLen, true);
}

bool AesTool::GenerateSalt(unsigned char *salt, int saltlen)
{
    if ((RAND_status() != 1) && (RAND_poll() != 1)) {
        return false;
    }
    return (RAND_bytes(salt, saltlen) != 1);
}
