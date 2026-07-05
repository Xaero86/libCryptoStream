#include "envelope.h"

#include <ostream>
#include <istream>
#include <openssl/rsa.h>
#include <openssl/decoder.h>

Envelope::Envelope(const EVP_CIPHER* cipherType)
    : _cipherType(cipherType), _vKey(), _hasPrivateKey(false), _hasPublicKey(false)
{
    if (EVP_CIPHER_get_flags(_cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) {
        _cipherType = nullptr;
    }
}

void Envelope::reset()
{
    std::lock_guard<std::mutex> guard(_mutex);
    _vKey.clear();
}

bool Envelope::addKey(std::istream &in)
{
    std::size_t inLen = InStreamSize(in);
    secured_buffer<unsigned char> inBuf(inLen);
    in.read((char*) inBuf.get(), (int) inLen);
    inBuf.setCurrentSize(inLen);

    return addKey(inBuf);
}

bool Envelope::addKey(const secured_buffer<unsigned char> &in)
{
    if (!isValid()) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = in.get();
    size_t datalen = in.currentSize();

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

void Envelope::clearKeys()
{
    std::lock_guard<std::mutex> guard(_mutex);
    _vKey.clear();
}

#define CIPHER_PROCESS_BLOCK_SIZE          1024

bool Envelope::open(std::ostream &out, std::istream &in) const
{
    if (!isValid()) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    if (!_hasPrivateKey) {
        return false;
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
    if (!uCtx) {
        return false;
    }

    std::vector<InternalBuffer> vek;
    InternalBuffer iv(EVP_CIPHER_iv_length(_cipherType));

    std::pair<bool,std::size_t> dataLen;
    try {
        dataLen = readEnvelope(vek, iv, in);
    } catch (...) {
        return false;
    }
    
    if (iv._len != EVP_CIPHER_iv_length(_cipherType)) {
        return false;
    }

    bool found = false;
    for (const auto& key : _vKey) {
        for (const auto& ek : vek) {
            if (EVP_OpenInit(uCtx.get(), _cipherType,
                             ek._data, (int) ek._len,
                             iv._data, key.get()) > 0) {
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
        if (std::get<0>(dataLen)) {
            if (totalReadSize + nbRead > std::get<1>(dataLen)) {
                nbRead = std::get<1>(dataLen) - totalReadSize;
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

bool Envelope::seal(std::ostream &out, std::istream &in) const
{
    if (!isValid()) { return false; }
    
    std::lock_guard<std::mutex> guard(_mutex);

    if (!_hasPublicKey) {
        return false;
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> uCtx(EVP_CIPHER_CTX_new(), &::EVP_CIPHER_CTX_free);
    if (!uCtx) {
        return false;
    }

    std::size_t nbKey = _vKey.size();
    std::vector<InternalBuffer> vek;
    std::unique_ptr<unsigned char *[]> ek(new unsigned char *[nbKey]);
    std::unique_ptr<int32_t[]> ekl(new int32_t[nbKey]);
    InternalBuffer iv(EVP_CIPHER_iv_length(_cipherType));
    std::unique_ptr<EVP_PKEY *[]> pubk(new EVP_PKEY *[nbKey]);

    for (int i = 0; i < nbKey; i++) {
        pubk[i] = _vKey[i].get();
        InternalBuffer ekb(EVP_PKEY_size(pubk[i]));
        ek[i] = ekb._data;
        ekl[i] = 0;
        vek.push_back(std::move(ekb));
    }

    if (EVP_SealInit(uCtx.get(), _cipherType,
                     ek.get(), ekl.get(), iv._data,
                     pubk.get(), (int) nbKey) <= 0) {
        return false;
    }

    for (int i = 0; i < nbKey; i++) {
        vek.at(i)._len = ekl[i];
    }
    iv._len = EVP_CIPHER_iv_length(_cipherType);
    
    try {
        writeEnvelopeHeader(out, vek, iv);
    } catch (...) {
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

    try {
        writeEnvelopeFooter(out, vek, iv);
    } catch (...) {
        return false;
    }

    return true;
}

std::size_t Envelope::InStreamSize(std::istream &in)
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
