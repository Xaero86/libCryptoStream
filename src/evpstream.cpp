#include "evpstream.h"

#include <openssl/aes.h>
#include <openssl/rsa.h>
#include <openssl/decoder.h>
#include <openssl/rand.h>

evpbuf::evpbuf(std::streambuf* sbuf, Envelope* envelope, bool seekable)
    : _sbuf(sbuf), _envelope(envelope), _isSeekable(seekable), _finalized(false)
{}

evpbuf::pos_type evpbuf::seekpos(evpbuf::pos_type sp, std::ios_base::openmode which)
{
    return seekoff(sp - pos_type(off_type(0)), std::ios_base::beg, which);
}

std::size_t evpbuf::InStreamSize(std::istream &in)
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

/***********************************************/
// ievpbuf
ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    std::size_t keyLen = InStreamSize(key);
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    keyBuf.setCurrentSize(keyLen);
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = keyBuf.get();
    size_t datalen = keyBuf.currentSize();
    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));

    init(cipherType, vKey);
}

ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();
    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));
    
    init(cipherType, vKey);
}

ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    for (auto &key: keys) {
        EVP_PKEY *pkey = nullptr;
        const unsigned char *data = key.get();
        size_t datalen = key.currentSize();
        std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
        uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
        if (!uDecCtx) { return; }
        if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
        vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));
    }
    
    init(cipherType, vKey);
}

void ievpbuf::init(const EVP_CIPHER* cipherType, const std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> &vKey)
{
    resetg();
    if (EVP_CIPHER_get_flags(cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) { return; }
    
    if (!_envelope->read(_sbuf)) { return; }
    if (_envelope->ivLen() != EVP_CIPHER_iv_length(cipherType)) { return; }
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    
    bool found = false;
    for (const auto& key : vKey) {
        for (int i = 0; i < _envelope->nbKeys(); i++) {
            if (EVP_OpenInit(_uCtxDec.get(), cipherType,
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
        _uCtxDec.reset();
    }
}

evpbuf::int_type ievpbuf::underflow()
{
    if (!_isValid()) { throw std::exception(); }
    if (gptr() == egptr()) {
        if (readNextData() < 0) {
            resetg();
            throw std::exception();
        }
    }
    
    if ((gptr() == nullptr) || (gptr() >= egptr())) {
        return std::char_traits<char>::eof();
    } else {
        return std::char_traits<char>::to_int_type(*gptr());
    }
}

evpbuf::pos_type ievpbuf::seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    if (!_isValid()) { throw std::exception(); }
    if (!isSeekable() || (which != std::ios_base::in)) {
        return pos_type(off_type(-1));
    }
    if (dir == std::ios_base::cur) {
        _sbuf->pubseekoff(gptr() - egptr(), dir, std::ios_base::in);
    }
    pos_type absPos;
    if (dir == std::ios_base::beg) {
        absPos = _sbuf->pubseekoff(off + _envelope->dataPos(), dir, std::ios_base::in);
    } else if (dir == std::ios_base::end) {
        if (_envelope->footerPos() > 0) {
            absPos = _sbuf->pubseekoff(off + _envelope->footerPos(), std::ios_base::beg, std::ios_base::in);
        } else {
            absPos = _sbuf->pubseekoff(off, dir, std::ios_base::in);
        }
    } else {
        absPos = _sbuf->pubseekoff(off, dir, std::ios_base::in);
    }
    if (absPos == pos_type(off_type(-1))) {
        return pos_type(off_type(-1));
    }
    absPos -= _envelope->dataPos();
    resetg();
    
    uint64_t blockIndex = absPos / AES_BLOCK_SIZE;
    
    secured_buffer<unsigned char> currentIv(AES_BLOCK_SIZE);
    unsigned char remainder = 0;
    for (int i = AES_BLOCK_SIZE-1; i >= 0; i--) {
        unsigned char lsbBlockIndex = (unsigned char) (blockIndex & 0xff);
        uint16_t sum = _envelope->iv()[i] + lsbBlockIndex + remainder;
        currentIv[i] = (unsigned char) (sum & 0xff);
        remainder = (unsigned char) ((sum >> 8) & 0xff);
        blockIndex = blockIndex >> 8;
    }
    
    if (EVP_DecryptInit_ex(_uCtxDec.get(), nullptr, nullptr, nullptr, currentIv.get()) <= 0) {
        throw std::exception();
    }
    _finalized = false;
    pos_type offsetInBlock = absPos % AES_BLOCK_SIZE;
    pos_type bufferAbsolutePos = absPos - offsetInBlock;
 
    _sbuf->pubseekoff(bufferAbsolutePos + _envelope->dataPos(), std::ios_base::beg, std::ios_base::in);
    readNextData();
    gbump((int) offsetInBlock);
    return absPos;
}

int ievpbuf::readNextData()
{
    if (_finalized) {
        resetg();
        return 0;
    }
    std::unique_ptr<char[]> inBuffer(new char[evpbuf::BUFFER_SIZE]);
    int outProcessSize = 0;
    int outFinalSize = 0;
    
    std::streamsize nbRead = _sbuf->sgetn(inBuffer.get(), evpbuf::BUFFER_SIZE);
    
    pos_type newPos = _sbuf->pubseekoff(0, std::ios_base::cur, std::ios_base::in);
    
    if ((_envelope->footerPos() > 0) && (newPos > _envelope->footerPos())) {
        nbRead -= newPos - _envelope->footerPos();
    }
    if (nbRead > 0) {
        if (EVP_DecryptUpdate(_uCtxDec.get(),
                              (unsigned char*) _bufferDec,
                              &outProcessSize,
                              (unsigned char*) inBuffer.get(),
                              (int) nbRead) <= 0) {
            resetg();
            return -1;
        }
    }
    if (nbRead != evpbuf::BUFFER_SIZE) {
        if (EVP_DecryptFinal_ex(_uCtxDec.get(),
                                (unsigned char*) _bufferDec + outProcessSize,
                                &outFinalSize) <= 0) {
            resetg();
            return -1;
        }
        _finalized = true;
    }
    resetg(outProcessSize + outFinalSize);
    return 0;
}

void ievpbuf::resetg(int size)
{
    setg(_bufferDec, _bufferDec, _bufferDec + size);
}

/***********************************************/
// oevpbuf
oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    std::size_t keyLen = InStreamSize(key);
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    keyBuf.setCurrentSize(keyLen);
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = keyBuf.get();
    size_t datalen = keyBuf.currentSize();
    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));

    init(cipherType, vKey);
}

oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();
    std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));
    
    init(cipherType, vKey);
}

oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : evpbuf(sbuf, envelope, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> vKey;
    
    for (auto &key: keys) {
        EVP_PKEY *pkey = nullptr;
        const unsigned char *data = key.get();
        size_t datalen = key.currentSize();
        std::unique_ptr<OSSL_DECODER_CTX, decltype(&::OSSL_DECODER_CTX_free)> uDecCtx(nullptr, &::OSSL_DECODER_CTX_free);
        uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
        if (!uDecCtx) { return; }
        if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
        vKey.push_back(std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>(pkey, &::EVP_PKEY_free));
    }
    
    init(cipherType, vKey);
}

void oevpbuf::init(const EVP_CIPHER* cipherType, const std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> &vKey)
{
    if ((RAND_status() != 1) && (RAND_poll() != 1)) { return; }
    
    _envelope->resetIv(EVP_CIPHER_iv_length(cipherType));
    std::size_t nbKey = vKey.size();
    std::unique_ptr<unsigned char *[]> ek(new unsigned char *[nbKey]);
    std::unique_ptr<int32_t[]> ekl(new int32_t[nbKey]);
    std::unique_ptr<EVP_PKEY *[]> pubk(new EVP_PKEY *[nbKey]);

    for (int i = 0; i < nbKey; i++) {
        pubk[i] = vKey[i].get();
        ek[i] = _envelope->addKey(EVP_PKEY_size(pubk[i]));
        ekl[i] = 0;
    }
    
    _uCtxEnc.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxEnc) { return; }
    
    if (EVP_SealInit(_uCtxEnc.get(), cipherType,
                     ek.get(), ekl.get(), _envelope->iv(),
                     pubk.get(), (int) nbKey) <= 0) {
        _uCtxEnc.reset();
        return;
    }

    for (int i = 0; i < nbKey; i++) {
        _envelope->setKeyLen(i, ekl[i]);
    }
    
    if (!_envelope->writeHeader(_sbuf)) {
        _uCtxEnc.reset();
        return ;
    }
}

oevpbuf::~oevpbuf()
{
    finalize();
}

void oevpbuf::finalize()
{
    if (!_finalized && _isValid()) {
        if (!isSeekable()) {
            _sync();
        } else {
            _seekoff(0, std::ios_base::end, std::ios_base::out);
        }

        std::unique_ptr<char[]> outBuffer(new char[evpbuf::BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH]);
        int outProcessSize = 0;

        if (EVP_EncryptFinal_ex(_uCtxEnc.get(),
                                (unsigned char*) outBuffer.get(),
                                &outProcessSize) > 0) {
            _sbuf->sputn(outBuffer.get(), outProcessSize);
            _sbuf->pubsync();
            resetp();
        }
        _envelope->writeFooter(_sbuf);
        _finalized = true;
    }
}

int oevpbuf::_sync()
{
    if (!_isValid()) { return -1; }
    std::unique_ptr<char[]> outBuffer(new char[evpbuf::BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH]);
    int outProcessSize = 0;
    
    if (EVP_EncryptUpdate(_uCtxEnc.get(),
                          (unsigned char*) outBuffer.get(),
                          &outProcessSize,
                          (unsigned char*) _bufferEnc,
                          (int) (pptr() - pbase())) <= 0) {
        resetp();
        return -1;
    }
    _sbuf->sputn(outBuffer.get() + _offsetInBuffer, outProcessSize - _offsetInBuffer);
    _sbuf->pubsync();
    resetp();
    return 0;
}

evpbuf::int_type oevpbuf::overflow(evpbuf::int_type ch)
{
    if (_sync() < 0) {
        resetp();
        throw std::exception();
    }
    
    if (!traits_type::eq_int_type(ch, std::char_traits<char>::eof())) {
        sputc(ch);
        return ch;
    } else {
        return traits_type::not_eof(ch);
    }
}

evpbuf::pos_type oevpbuf::seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    return _seekoff(off, dir, which);
}

evpbuf::pos_type oevpbuf::_seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    if (!_isValid()) { throw std::exception(); }
    if (!isSeekable() || (which != std::ios_base::out)) {
        return pos_type(off_type(-1));
    }
    if (_sync() < 0) {
        throw std::exception();
    }
    pos_type absPos;
    if (dir == std::ios_base::beg) {
        absPos = _sbuf->pubseekoff(off + _envelope->dataPos(), dir, std::ios_base::out);
    } else {
        absPos = _sbuf->pubseekoff(off, dir, std::ios_base::out);
    }
    if (absPos == pos_type(off_type(-1))) {
        return pos_type(off_type(-1));
    }
    absPos -= _envelope->dataPos();
    
    uint64_t blockIndex = absPos / AES_BLOCK_SIZE;
    
    secured_buffer<unsigned char> currentIv(AES_BLOCK_SIZE);
    unsigned char remainder = 0;
    for (int i = AES_BLOCK_SIZE-1; i >= 0; i--) {
        unsigned char lsbBlockIndex = (unsigned char) (blockIndex & 0xff);
        uint16_t sum = _envelope->iv()[i] + lsbBlockIndex + remainder;
        currentIv[i] = (unsigned char) (sum & 0xff);
        remainder = (unsigned char) ((sum >> 8) & 0xff);
        blockIndex = blockIndex >> 8;
    }
    
    if (EVP_EncryptInit_ex(_uCtxEnc.get(), nullptr, nullptr, nullptr, currentIv.get()) <= 0) {
        resetp();
        throw std::exception();
    }
    resetp((int) absPos % AES_BLOCK_SIZE);
    return absPos;
}

void oevpbuf::resetp(int offset)
{
    _offsetInBuffer = offset;
    setp(_bufferEnc, _bufferEnc + BUFFER_SIZE);
    pbump((int) _offsetInBuffer);
}
