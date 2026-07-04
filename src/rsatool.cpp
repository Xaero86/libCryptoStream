#include "rsatool.h"

#include <openssl/rsa.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>

bool RsaTool::generateKey(int keySize)
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    _pKey.reset();
    resetKeyStatus();
    
    if (keySize <= 0) {
        return false;
    }
    
    EVP_PKEY *pkey = nullptr;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> uCtx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), &::EVP_PKEY_CTX_free);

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

bool RsaTool::getPrivateKey(std::ostream &out, bool formatText) const
{
    secured_buffer<unsigned char> outBuffer;
    if (getPrivateKey(outBuffer, formatText)) {
        out.write((const char*) outBuffer.get(), outBuffer.currentSize());
        return true;
    } else {
        return false;
    }
}

bool RsaTool::getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    if (!_pKey) {
        return false;
    }
	const char *format = formatText?"PEM":"DER";
    std::unique_ptr<OSSL_ENCODER_CTX, decltype(&::OSSL_ENCODER_CTX_free)> uEncCtx(nullptr, &::OSSL_ENCODER_CTX_free);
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

bool RsaTool::getPublicKey(std::ostream &out, bool formatText) const
{
    secured_buffer<unsigned char> outBuffer;
    if (getPublicKey(outBuffer, formatText)) {
        out.write((const char*) outBuffer.get(), outBuffer.currentSize());
        return true;
    } else {
        return false;
    }
}

bool RsaTool::getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    if (!_pKey) {
        return false;
    }
	const char *format = formatText?"PEM":"DER";
    std::unique_ptr<OSSL_ENCODER_CTX, decltype(&::OSSL_ENCODER_CTX_free)> uEncCtx(nullptr, &::OSSL_ENCODER_CTX_free);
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

bool RsaTool::setKey(std::istream &in)
{
    std::size_t inLen = InStreamSize(in);
    secured_buffer<unsigned char> inBuf(inLen);
    in.read((char*) inBuf.get(), inLen);
    inBuf.setCurrentSize(inLen);

    return setKey(inBuf);
}

bool RsaTool::setKey(const secured_buffer<unsigned char> &in)
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    _pKey.reset();
    resetKeyStatus();
    
    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = in.get();
    std::size_t datalen = in.currentSize();
    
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

void RsaTool::resetKeyStatus()
{
    _hasPrivateKey = false;
    _hasPublicKey = false;
}

void RsaTool::computeKeyStatus(EVP_PKEY *pkey)
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> uCtx(EVP_PKEY_CTX_new(pkey, nullptr), &::EVP_PKEY_CTX_free);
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

bool RsaTool::decrypt(std::ostream &out, std::istream &in) const
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    if (!_hasPrivateKey) {
        return false;
    }
    
    std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> uCtx(EVP_PKEY_CTX_new(_pKey.get(), nullptr), &::EVP_PKEY_CTX_free);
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

bool RsaTool::encrypt(std::ostream &out, std::istream &in) const
{
    std::lock_guard<std::mutex> guard(_mutex);
    
    if (!_hasPublicKey) {
        return false;
    }
    
    std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> uCtx(EVP_PKEY_CTX_new(_pKey.get(), nullptr), &::EVP_PKEY_CTX_free);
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

std::size_t RsaTool::InStreamSize(std::istream &in)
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
