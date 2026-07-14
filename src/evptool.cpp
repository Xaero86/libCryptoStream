#include "evptool.h"

#include <ostream>
#include <istream>
#include <openssl/rsa.h>
#include <openssl/decoder.h>
#include <openssl/rand.h>

EvpTool::EvpTool(const EVP_CIPHER* cipherType, Envelope* envelope)
    : _cipherType(cipherType), _envelope(envelope), _vKey(), _hasPrivateKey(false), _hasPublicKey(false)
{
    if (EVP_CIPHER_get_flags(_cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) {
        _cipherType = nullptr;
    }
    if (!_envelope) {
        _cipherType = nullptr;
    }
}

void EvpTool::reset()
{
    std::lock_guard<std::mutex> guard(_mutex);
    _vKey.clear();
}

bool EvpTool::addKey(std::istream &key)
{
    std::size_t keyLen = InStreamSize(key);
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    keyBuf.setCurrentSize(keyLen);

    return addKey(keyBuf);
}

bool EvpTool::addKey(const secured_buffer<unsigned char> &key)
{
    if (!isValid()) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();

    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr,
                                                0, nullptr, nullptr));
    if (!uDecCtx) {
        return false;
    }

    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) {
        return false;
    }

    if (!_hasPrivateKey || !_hasPublicKey) {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> uCtx(EVP_PKEY_CTX_new(pkey, nullptr), &::EVP_PKEY_CTX_free);
        if (!uCtx) {
            return false;
        }
        if (EVP_PKEY_private_check(uCtx.get()) == 1) {
            _hasPrivateKey = true;
        }
        if (EVP_PKEY_public_check(uCtx.get()) == 1) {
            _hasPublicKey = true;
        }
    }
    _vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));
    
    return true;
}

void EvpTool::clearKeys()
{
    std::lock_guard<std::mutex> guard(_mutex);
    _vKey.clear();
}

#define CIPHER_PROCESS_BLOCK_SIZE          1024

bool EvpTool::open(std::ostream &out, std::istream &in) const
{
    if (!isValid()) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    if (!_hasPrivateKey) {
        return false;
    }
    _envelope->reset();
    if (!_envelope->read(in.rdbuf())) {
        return false;
    }
    
    if (_envelope->ivLen() != EVP_CIPHER_iv_length(_cipherType)) {
        return false;
    }
    
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
    if (!uCtx) {
        return false;
    }
    bool found = false;
    for (const auto& key : _vKey) {
        for (int i = 0; i < _envelope->nbKeys(); i++) {
            if (EVP_OpenInit(uCtx.get(), _cipherType,
                             _envelope->key(i), (int) _envelope->keyLen(i),
                             _envelope->iv(), key.get()) > 0) {
                found = true;
                break;
            }
        }
        if (found) {
            break;
        }
    }
    if (!found) {
        return false;
    }
    
    std::unique_ptr<unsigned char[]> inBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE]);
    std::unique_ptr<unsigned char[]> outBuffer(new unsigned char[CIPHER_PROCESS_BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH]);
    int outProcessSize = 0;
    std::size_t totalReadSize = 0;
    std::size_t nbRead = 0;
 
    do {
        in.read((char*) inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        nbRead = in.gcount();
        if (_envelope->footerPos() > 0) {
            if (totalReadSize + nbRead > (std::size_t) (_envelope->footerPos() - _envelope->dataPos())) {
                nbRead = (std::size_t) (_envelope->footerPos() - _envelope->dataPos()) - totalReadSize;
            }
        }
        if (nbRead > 0) {
            if (EVP_DecryptUpdate(uCtx.get(), outBuffer.get(), &outProcessSize, inBuffer.get(), (int) nbRead) <= 0) {
                return false;
            }
            out.write((const char*) outBuffer.get(), outProcessSize);
        }
        totalReadSize += nbRead;
    } while (nbRead == CIPHER_PROCESS_BLOCK_SIZE);

    if (EVP_DecryptFinal_ex(uCtx.get(), outBuffer.get(), &outProcessSize) <= 0) {
        return false;
    }
    out.write((const char*) outBuffer.get(), outProcessSize);

    return true;
}

bool EvpTool::seal(std::ostream &out, std::istream &in) const
{
    if (!isValid()) { return false; }
    if ((RAND_status() != 1) && (RAND_poll() != 1)) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    if (!_hasPublicKey) {
        return false;
    }
    _envelope->reset();
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
    if (!uCtx) {
        return false;
    }

    _envelope->resetIv(EVP_CIPHER_iv_length(_cipherType));
    std::size_t nbKey = _vKey.size();
    std::unique_ptr<unsigned char *[]> ek(new unsigned char *[nbKey]);
    std::unique_ptr<int32_t[]> ekl(new int32_t[nbKey]);
    std::unique_ptr<EVP_PKEY *[]> pubk(new EVP_PKEY *[nbKey]);

    for (int i = 0; i < nbKey; i++) {
        pubk[i] = _vKey[i].get();
        ek[i] = _envelope->addKey(EVP_PKEY_size(pubk[i]));
        ekl[i] = 0;
    }

    if (EVP_SealInit(uCtx.get(), _cipherType,
                     ek.get(), ekl.get(), _envelope->iv(),
                     pubk.get(), (int) nbKey) <= 0) {
        return false;
    }

    for (int i = 0; i < nbKey; i++) {
        _envelope->setKeyLen(i, ekl[i]);
    }
    
    if (!_envelope->writeHeader(out.rdbuf())) {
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
    out.write((const char*) outBuffer.get(), outProcessSize);
    if (out.bad()) {
        return false;
    }

    if (!_envelope->writeFooter(out.rdbuf())) {
        return false;
    }

    return true;
}

std::size_t EvpTool::InStreamSize(std::istream &in)
{
    std::size_t currentInPos = in.tellg();
    in.seekg(0, std::istream::end);
    std::size_t endInPos = in.tellg();
    in.seekg(currentInPos, std::istream::beg);
    
    if (in.fail()) {
        return -1;
    }
    return endInPos - currentInPos;
}
