#include "cryptostream/evptool.h"
#include "evptoolimpl.h"

#include "tools.h"

#include <ostream>
#include <istream>
#include <openssl/rand.h>

EvpTool::EvpTool(const EVP_CIPHER* cipherType, Envelope* envelope) noexcept
    : _impl(std::make_unique<EvpToolImpl>(cipherType, envelope))
{}

EvpTool::~EvpTool() = default;

void EvpTool::reset() noexcept
{
    _impl->reset();
}

bool EvpTool::addKey(std::istream &key) noexcept
{
    return _impl->addKey(key);
}

bool EvpTool::addKey(const secured_buffer<unsigned char> &key) noexcept
{
    return _impl->addKey(key);
}

void EvpTool::clearKeys() noexcept
{
    _impl->clearKeys();
}

bool EvpTool::isValid() const noexcept
{
    return _impl->isValid();
}

bool EvpTool::hasPrivateKey() const noexcept
{
    return _impl->hasPrivateKey();
}

bool EvpTool::hasPublicKey() const noexcept
{
    return _impl->hasPublicKey();
}

bool EvpTool::open(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->open(out, in);
}

bool EvpTool::seal(std::ostream &out, std::istream &in) const noexcept
{
    return _impl->seal(out, in);
}

static constexpr std::size_t CIPHER_PROCESS_BLOCK_SIZE = 4096;

EvpTool::EvpToolImpl::EvpToolImpl(const EVP_CIPHER* cipherType, Envelope* envelope) noexcept
    : _cipherType(cipherType), _envelope(envelope), _vKeys(), _hasPrivateKey(false), _hasPublicKey(false), _inBuffer(), _outBuffer()
{
    if (EVP_CIPHER_get_flags(_cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) {
        _cipherType = nullptr;
    }
    if (!_envelope) {
        _cipherType = nullptr;
    }
    try {
        _inBuffer.reset(CIPHER_PROCESS_BLOCK_SIZE);
        _outBuffer.reset(CIPHER_PROCESS_BLOCK_SIZE + EVP_MAX_BLOCK_LENGTH);
    } catch (std::bad_alloc const&) {
        _cipherType = nullptr;
    }
}

void EvpTool::EvpToolImpl::reset() noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return;
    }
    _vKeys.clear();
}

bool EvpTool::EvpToolImpl::addKey(std::istream &key) noexcept
{
    std::size_t keyLen = InStreamSize(key);
    if (keyLen == 0)  { return false; }
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    if (key.gcount() != keyLen) {
        return false;
    }
    keyBuf.setCurrentSize(keyLen);

    return addKey(keyBuf);
}

bool EvpTool::EvpToolImpl::addKey(const secured_buffer<unsigned char> &key) noexcept
{
    if (!isValid()) { return false; }
    
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();

    OsslDecoderCtxPtr uDecCtx;
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr,
                                                0, nullptr, nullptr));
    if (!uDecCtx) {
        return false;
    }

    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) {
        return false;
    }

    if (!_hasPrivateKey || !_hasPublicKey) {
        EvpPKeyCtxPtr uCtx(EVP_PKEY_CTX_new(pkey, nullptr));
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
    _vKeys.push_back(EvpPKeyPtr(pkey));
    
    return true;
}

void EvpTool::EvpToolImpl::clearKeys() noexcept
{
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return;
    }
    _vKeys.clear();
    _hasPrivateKey = false;
    _hasPublicKey = false;
}

bool EvpTool::EvpToolImpl::open(std::ostream &out, std::istream &in) const noexcept
{
    if (!isValid()) { return false; }
    
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }
    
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
    
    EvpCipherCtxPtr uCtx(EVP_CIPHER_CTX_new());
    if (!uCtx) {
        return false;
    }
    bool found = false;
    for (const auto& key : _vKeys) {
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
    
    int outProcessSize = 0;
    std::size_t totalReadSize = 0;
    std::size_t nbRead = 0;
 
    do {
        in.read((char*) _inBuffer.get(), CIPHER_PROCESS_BLOCK_SIZE);
        nbRead = in.gcount();
        if (_envelope->footerPos() > 0) {
            if (totalReadSize + nbRead > (std::size_t) (_envelope->footerPos() - _envelope->dataPos())) {
                nbRead = (std::size_t) (_envelope->footerPos() - _envelope->dataPos()) - totalReadSize;
            }
        }
        if (nbRead > 0) {
            if (EVP_DecryptUpdate(uCtx.get(), _outBuffer.get(), &outProcessSize, _inBuffer.get(), (int) nbRead) <= 0) {
                return false;
            }
            out.write((const char*) _outBuffer.get(), outProcessSize);
        }
        totalReadSize += nbRead;
    } while (nbRead == CIPHER_PROCESS_BLOCK_SIZE);

    if (EVP_DecryptFinal_ex(uCtx.get(), _outBuffer.get(), &outProcessSize) <= 0) {
        return false;
    }
    out.write((const char*) _outBuffer.get(), outProcessSize);

    return true;
}

bool EvpTool::EvpToolImpl::seal(std::ostream &out, std::istream &in) const noexcept
{
    if (!isValid()) { return false; }
    if ((RAND_status() != 1) && (RAND_poll() != 1)) { return false; }
    
    try {
        std::lock_guard<std::mutex> guard(_mutex);
    } catch (std::system_error const&) {
        return false;
    }

    if (!_hasPublicKey) {
        return false;
    }
    _envelope->reset();
    EvpCipherCtxPtr uCtx(EVP_CIPHER_CTX_new());
    if (!uCtx) {
        return false;
    }

    _envelope->resetIv(EVP_CIPHER_iv_length(_cipherType));
    std::size_t nbKey = _vKeys.size();
    std::unique_ptr<unsigned char *[]> ek(new unsigned char *[nbKey]);
    std::unique_ptr<int32_t[]> ekl(new int32_t[nbKey]);
    std::unique_ptr<EVP_PKEY *[]> pubk(new EVP_PKEY *[nbKey]);

    for (int i = 0; i < nbKey; i++) {
        pubk[i] = _vKeys[i].get();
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
    out.write((const char*) _outBuffer.get(), outProcessSize);
    if (out.bad()) {
        return false;
    }

    if (!_envelope->writeFooter(out.rdbuf())) {
        return false;
    }

    return true;
}
