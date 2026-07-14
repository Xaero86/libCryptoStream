#include "aesstream.h"

#include <openssl/rand.h>

aesbuf::aesbuf(std::streambuf* sbuf, bool seekable)
    : _sbuf(sbuf), _iv(), _isSeekable(seekable), _finalized(false), _offsetInput(0)
{}

aesbuf::pos_type aesbuf::seekpos(aesbuf::pos_type sp, std::ios_base::openmode which)
{
    return seekoff(sp - pos_type(off_type(0)), std::ios_base::beg, which);
}

bool aesbuf::derivePassword(const EVP_CIPHER* cipherType, secured_buffer<unsigned char> &key, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter)
{
    if (!password || (iter < 1)) {
        return false;
    }
    int keyLen = EVP_CIPHER_get_key_length(cipherType);
    key.reset(keyLen);
    if (PKCS5_PBKDF2_HMAC(password.get(), (int) password.currentSize(),
                          salt, saltlen,
                          iter, EVP_sha256(),
                          keyLen, key.get()) <= 0) {
        return false;
    }
    key.setCurrentSize(keyLen);
    return true;
}

/***********************************************/
// iaesbuf
iaesbuf::iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    resetg();
    secured_buffer<unsigned char> key;
    if (!derivePassword(cipherType, key, password, salt, saltlen, iter)) { return; }
    
    if (ivLen != EVP_CIPHER_get_iv_length(cipherType)) { return; }
    _iv.reset(ivLen);
    _iv.appendData(iv, ivLen);
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    if (EVP_DecryptInit_ex(_uCtxDec.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxDec.reset();
    }
}

iaesbuf::iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    resetg();
    if (key.currentSize() != EVP_CIPHER_get_key_length(cipherType)) { return; }
    
    if (ivLen != EVP_CIPHER_get_iv_length(cipherType)) { return; }
    _iv.reset(ivLen);
    _iv.appendData(iv, ivLen);
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    if (EVP_DecryptInit_ex(_uCtxDec.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxDec.reset();
    }
}

iaesbuf::iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    resetg();
    secured_buffer<unsigned char> key;
    if (!derivePassword(cipherType, key, password, salt, saltlen, iter)) { return; }
    
    if (!readIv(cipherType)) { return; }
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    if (EVP_DecryptInit_ex(_uCtxDec.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxDec.reset();
    }
}

iaesbuf::iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxDec(nullptr, &::EVP_CIPHER_CTX_free)
{
    resetg();
    if (key.currentSize() != EVP_CIPHER_get_key_length(cipherType)) { return; }
    
    if (!readIv(cipherType)) { return; }
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    if (EVP_DecryptInit_ex(_uCtxDec.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxDec.reset();
    }
}

bool iaesbuf::readIv(const EVP_CIPHER* cipherType)
{
    int ivLen = EVP_CIPHER_get_iv_length(cipherType);
    _iv.reset(ivLen);
    std::streamsize nbRead = _sbuf->sgetn((char*) _iv.get(), ivLen);
    if (nbRead == ivLen) {
        _iv.setCurrentSize(ivLen);
        _offsetInput = ivLen;
        return true;
    } else {
        _iv.reset();
        return false;
    }
}

aesbuf::int_type iaesbuf::underflow()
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

aesbuf::pos_type iaesbuf::seekoff(aesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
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
        absPos = _sbuf->pubseekoff(off + _offsetInput, dir, std::ios_base::in);
    } else {
        absPos = _sbuf->pubseekoff(off, dir, std::ios_base::in);
    }
    if (absPos == pos_type(off_type(-1))) {
        return pos_type(off_type(-1));
    }
    absPos -= _offsetInput;
    resetg();
    
    uint64_t blockIndex = absPos / AES_BLOCK_SIZE;
    
    secured_buffer<unsigned char> currentIv(AES_BLOCK_SIZE);
    unsigned char remainder = 0;
    for (int i = AES_BLOCK_SIZE-1; i >= 0; i--) {
        unsigned char lsbBlockIndex = (unsigned char) (blockIndex & 0xff);
        uint16_t sum = _iv[i] + lsbBlockIndex + remainder;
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
 
    _sbuf->pubseekoff(bufferAbsolutePos + _offsetInput, std::ios_base::beg, std::ios_base::in);
    readNextData();
    gbump((int) offsetInBlock);
    return absPos;
}

int iaesbuf::readNextData()
{
    if (_finalized) {
        resetg();
        return 0;
    }
    std::unique_ptr<char[]> inBuffer(new char[aesbuf::BUFFER_SIZE]);
    int outProcessSize = 0;
    int outFinalSize = 0;
    
    std::streamsize nbRead = _sbuf->sgetn(inBuffer.get(), aesbuf::BUFFER_SIZE);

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
    if (nbRead != aesbuf::BUFFER_SIZE) {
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

void iaesbuf::resetg(int size)
{
    setg(_bufferDec, _bufferDec, _bufferDec + size);
}

/***********************************************/
// oaesbuf
oaesbuf::oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    secured_buffer<unsigned char> key;
    if (!derivePassword(cipherType, key, password, salt, saltlen, iter)) { return; }
    
    if (ivLen != EVP_CIPHER_get_iv_length(cipherType)) { return; }
    if (!createIv(cipherType)) { return; }
    memcpy(iv, _iv.get(), _iv.currentSize());
    
    _uCtxEnc.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxEnc) { return; }
    if (EVP_EncryptInit_ex(_uCtxEnc.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxEnc.reset();
    }
}

oaesbuf::oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    if (ivLen != EVP_CIPHER_get_iv_length(cipherType)) { return; }
    if (!createIv(cipherType)) { return; }
    memcpy(iv, _iv.get(), _iv.currentSize());
    
    _uCtxEnc.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxEnc) { return; }
    if (EVP_EncryptInit_ex(_uCtxEnc.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxEnc.reset();
    }
}

oaesbuf::oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    secured_buffer<unsigned char> key;
    if (!derivePassword(cipherType, key, password, salt, saltlen, iter)) { return; }
    
    if (!createIv(cipherType)) { return; }
    _sbuf->sputn((char*)_iv.get(), _iv.currentSize());
    _sbuf->pubsync();
    _offsetInput = _iv.currentSize();
    
    _uCtxEnc.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxEnc) { return; }
    if (EVP_EncryptInit_ex(_uCtxEnc.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxEnc.reset();
    }
}

oaesbuf::oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
    : aesbuf(sbuf, cipherType == EVP_aes_256_ctr()), _uCtxEnc(nullptr, &::EVP_CIPHER_CTX_free), _offsetInBuffer(0)
{
    if (!createIv(cipherType)) { return; }
    _sbuf->sputn((char*)_iv.get(), _iv.currentSize());
    _sbuf->pubsync();
    _offsetInput = _iv.currentSize();
    
    _uCtxEnc.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxEnc) { return; }
    if (EVP_EncryptInit_ex(_uCtxEnc.get(), cipherType, nullptr, key.get(), _iv.get()) <= 0) {
        _uCtxEnc.reset();
    }
}

bool oaesbuf::createIv(const EVP_CIPHER* cipherType)
{
    if ((RAND_status() != 1) && (RAND_poll() != 1)) {
        _iv.reset();
        return false;
    }
    int ivLen = EVP_CIPHER_get_iv_length(cipherType);
    _iv.reset(ivLen);
    if (RAND_bytes(_iv.get(), ivLen) == 1) {
        _iv.setCurrentSize(ivLen);
        return true;
    } else {
        _iv.reset();
        return false;
    }
}

oaesbuf::~oaesbuf()
{
    finalize();
}

void oaesbuf::finalize()
{
    if (!_finalized && _isValid()) {
        _finalized = true;
        _sync();

        std::unique_ptr<char[]> outBuffer(new char[aesbuf::BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH]);
        int outProcessSize = 0;

        if (EVP_EncryptFinal_ex(_uCtxEnc.get(),
                                (unsigned char*) outBuffer.get(),
                                &outProcessSize) > 0) {
            _sbuf->sputn(outBuffer.get(), outProcessSize);
            _sbuf->pubsync();
            resetp();
        }
    }
}

int oaesbuf::_sync()
{
    if (!_isValid()) { return -1; }
    std::unique_ptr<char[]> outBuffer(new char[aesbuf::BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH]);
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

aesbuf::int_type oaesbuf::overflow(aesbuf::int_type ch)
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

aesbuf::pos_type oaesbuf::seekoff(aesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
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
        absPos = _sbuf->pubseekoff(off + _offsetInput, dir, std::ios_base::out);
    } else {
        absPos = _sbuf->pubseekoff(off, dir, std::ios_base::out);
    }
    if (absPos == pos_type(off_type(-1))) {
        return pos_type(off_type(-1));
    }
    absPos -= _offsetInput;
    
    uint64_t blockIndex = absPos / AES_BLOCK_SIZE;
    
    secured_buffer<unsigned char> currentIv(AES_BLOCK_SIZE);
    unsigned char remainder = 0;
    for (int i = AES_BLOCK_SIZE-1; i >= 0; i--) {
        unsigned char lsbBlockIndex = (unsigned char) (blockIndex & 0xff);
        uint16_t sum = _iv[i] + lsbBlockIndex + remainder;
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

void oaesbuf::resetp(int offset)
{
    _offsetInBuffer = offset;
    setp(_bufferEnc, _bufferEnc + BUFFER_SIZE);
    pbump((int) _offsetInBuffer);
}
