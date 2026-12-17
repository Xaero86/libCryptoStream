#include "cryptostream/evpstream.h"
#include "evpstreamimpl.h"

#include "tools.h"

#include <openssl/aes.h>
#include <openssl/rand.h>

ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : _impl(std::make_unique<ievpbufimpl>(sbuf, this, cipherType, envelope, key))
{}

ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : _impl(std::make_unique<ievpbufimpl>(sbuf, this, cipherType, envelope, key))
{}

ievpbuf::ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : _impl(std::make_unique<ievpbufimpl>(sbuf, this, cipherType, envelope, keys))
{}

ievpbuf::~ievpbuf() = default;

bool ievpbuf::isValid() const
{
    return _impl->isValid();
}

bool ievpbuf::isSeekable() const
{
    return _impl->isSeekable();
}

ievpbuf::int_type ievpbuf::underflow()
{
    return _impl->underflow();
}

ievpbuf::pos_type ievpbuf::seekoff(ievpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    return _impl->seekoff(off, dir, which);
}

ievpbuf::pos_type ievpbuf::seekpos(ievpbuf::pos_type sp, std::ios_base::openmode which)
{
    return seekoff(sp - pos_type(off_type(0)), std::ios_base::beg, which);
}

oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : _impl(std::make_unique<oevpbufimpl>(sbuf, this, cipherType, envelope, key))
{}

oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : _impl(std::make_unique<oevpbufimpl>(sbuf, this, cipherType, envelope, key))
{}

oevpbuf::oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : _impl(std::make_unique<oevpbufimpl>(sbuf, this, cipherType, envelope, keys))
{}

oevpbuf::~oevpbuf() = default;

bool oevpbuf::isValid() const
{
    return _impl->isValid();
}

bool oevpbuf::isSeekable() const
{
    return _impl->isSeekable();
}

void oevpbuf::finalize()
{
    _impl->finalize();
}

int oevpbuf::sync()
{
    return _impl->sync();
}

oevpbuf::int_type oevpbuf::overflow(oevpbuf::int_type ch)
{
    return _impl->overflow(ch);
}

oevpbuf::pos_type oevpbuf::seekoff(oevpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    return _impl->seekoff(off, dir, which);
}

oevpbuf::pos_type oevpbuf::seekpos(oevpbuf::pos_type sp, std::ios_base::openmode which)
{
    return seekoff(sp - pos_type(off_type(0)), std::ios_base::beg, which);
}

evpbuf::evpbuf(std::streambuf* sbuf, Envelope* envelope, bool seekable)
    : _sbuf(sbuf), _envelope(envelope), _isSeekable(seekable), _finalized(false)
{}

/***********************************************/
// ievpbuf
ievpbuf::ievpbufimpl::ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxDec(nullptr)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    std::size_t keyLen = InStreamSize(key);
    if (keyLen == 0)  { return; }
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    if (key.gcount() != keyLen) { return; }
    keyBuf.setCurrentSize(keyLen);
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = keyBuf.get();
    size_t datalen = keyBuf.currentSize();
    OsslDecoderCtxPtr uDecCtx;
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKeys.push_back(EvpPKeyPtr(pkey));

    init(cipherType, vKeys);
}

ievpbuf::ievpbufimpl::ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxDec(nullptr)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();
    OsslDecoderCtxPtr uDecCtx;
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKeys.push_back(EvpPKeyPtr(pkey));
    
    init(cipherType, vKeys);
}

ievpbuf::ievpbufimpl::ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxDec(nullptr)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    for (auto &key: keys) {
        EVP_PKEY *pkey = nullptr;
        const unsigned char *data = key.get();
        size_t datalen = key.currentSize();
        OsslDecoderCtxPtr uDecCtx;
        uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
        if (!uDecCtx) { return; }
        if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
        vKeys.push_back(EvpPKeyPtr(pkey));
    }
    
    init(cipherType, vKeys);
}

void ievpbuf::ievpbufimpl::init(const EVP_CIPHER* cipherType, const std::vector<EvpPKeyPtr> &vKeys)
{
    resetg();
    if (EVP_CIPHER_get_flags(cipherType) & EVP_CIPH_FLAG_AEAD_CIPHER) { return; }
    
    if (!_envelope->read(_sbuf)) { return; }
    if (_envelope->ivLen() != EVP_CIPHER_iv_length(cipherType)) { return; }
    
    _uCtxDec.reset(EVP_CIPHER_CTX_new());
    if (!_uCtxDec) { return; }
    
    bool found = false;
    for (const auto& key : vKeys) {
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

ievpbuf::int_type ievpbuf::ievpbufimpl::underflow()
{
    if (!_isValid()) { throw std::exception(); }
    if (_evpbuf->gptr() == _evpbuf->egptr()) {
        if (readNextData() < 0) {
            resetg();
            throw std::exception();
        }
    }
    
    if ((_evpbuf->gptr() == nullptr) || (_evpbuf->gptr() >= _evpbuf->egptr())) {
        return std::char_traits<char>::eof();
    } else {
        return std::char_traits<char>::to_int_type(*_evpbuf->gptr());
    }
}

ievpbuf::pos_type ievpbuf::ievpbufimpl::seekoff(ievpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    if (!_isValid()) { throw std::exception(); }
    if (!isSeekable() || (which != std::ios_base::in)) {
        return pos_type(off_type(-1));
    }
    if (dir == std::ios_base::cur) {
        _sbuf->pubseekoff(_evpbuf->gptr() - _evpbuf->egptr(), dir, std::ios_base::in);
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
    _evpbuf->gbump((int) offsetInBlock);
    return absPos;
}

int ievpbuf::ievpbufimpl::readNextData()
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

void ievpbuf::ievpbufimpl::resetg(int size)
{
    _evpbuf->setg(_bufferDec, _bufferDec, _bufferDec + size);
}

/***********************************************/
// oevpbuf
oevpbuf::oevpbufimpl::oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxEnc(nullptr), _offsetInBuffer(0)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    std::size_t keyLen = InStreamSize(key);
    if (keyLen == 0)  { return; }
    secured_buffer<unsigned char> keyBuf(keyLen);
    key.read((char*) keyBuf.get(), (int) keyLen);
    if (key.gcount() != keyLen) { return; }
    keyBuf.setCurrentSize(keyLen);
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = keyBuf.get();
    size_t datalen = keyBuf.currentSize();
    OsslDecoderCtxPtr uDecCtx;
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKeys.push_back(EvpPKeyPtr(pkey));

    init(cipherType, vKeys);
}

oevpbuf::oevpbufimpl::oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxEnc(nullptr), _offsetInBuffer(0)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    EVP_PKEY *pkey = nullptr;
    const unsigned char *data = key.get();
    size_t datalen = key.currentSize();
    OsslDecoderCtxPtr uDecCtx;
    uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
    if (!uDecCtx) { return; }
    if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
    vKeys.push_back(EvpPKeyPtr(pkey));
    
    init(cipherType, vKeys);
}

oevpbuf::oevpbufimpl::oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : evpbuf(sbuf, envelope, EVP_CIPHER_get_mode(cipherType) == EVP_CIPH_CTR_MODE), _evpbuf(evpbufDecl), _uCtxEnc(nullptr), _offsetInBuffer(0)
{
    std::vector<EvpPKeyPtr> vKeys;
    
    for (auto &key: keys) {
        EVP_PKEY *pkey = nullptr;
        const unsigned char *data = key.get();
        size_t datalen = key.currentSize();
        OsslDecoderCtxPtr uDecCtx;
        uDecCtx.reset(OSSL_DECODER_CTX_new_for_pkey(&pkey, nullptr, nullptr, nullptr, 0, nullptr, nullptr));
        if (!uDecCtx) { return; }
        if (OSSL_DECODER_from_data(uDecCtx.get(), &data, &datalen) <= 0) { return; }
        vKeys.push_back(EvpPKeyPtr(pkey));
    }
    
    init(cipherType, vKeys);
}

void oevpbuf::oevpbufimpl::init(const EVP_CIPHER* cipherType, const std::vector<EvpPKeyPtr> &vKeys)
{
    if ((RAND_status() != 1) && (RAND_poll() != 1)) { return; }
    
    _envelope->resetIv(EVP_CIPHER_iv_length(cipherType));
    std::size_t nbKey = vKeys.size();
    std::unique_ptr<unsigned char *[]> ek(new unsigned char *[nbKey]);
    std::unique_ptr<int32_t[]> ekl(new int32_t[nbKey]);
    std::unique_ptr<EVP_PKEY *[]> pubk(new EVP_PKEY *[nbKey]);

    for (int i = 0; i < nbKey; i++) {
        pubk[i] = vKeys[i].get();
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

oevpbuf::oevpbufimpl::~oevpbufimpl()
{
    finalize();
}

void oevpbuf::oevpbufimpl::finalize()
{
    if (!_finalized && _isValid()) {
        if (!isSeekable()) {
            sync();
        } else {
            seekoff(0, std::ios_base::end, std::ios_base::out);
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

int oevpbuf::oevpbufimpl::sync()
{
    if (!_isValid()) { return -1; }
    std::unique_ptr<char[]> outBuffer(new char[evpbuf::BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH]);
    int outProcessSize = 0;
    
    if (EVP_EncryptUpdate(_uCtxEnc.get(),
                          (unsigned char*) outBuffer.get(),
                          &outProcessSize,
                          (unsigned char*) _bufferEnc,
                          (int) (_evpbuf->pptr() - _evpbuf->pbase())) <= 0) {
        resetp();
        return -1;
    }
    _sbuf->sputn(outBuffer.get() + _offsetInBuffer, outProcessSize - _offsetInBuffer);
    _sbuf->pubsync();
    resetp();
    return 0;
}

oevpbuf::int_type oevpbuf::oevpbufimpl::overflow(oevpbuf::int_type ch)
{
    if (sync() < 0) {
        resetp();
        throw std::exception();
    }
    
    if (!traits_type::eq_int_type(ch, std::char_traits<char>::eof())) {
        _evpbuf->sputc(ch);
        return ch;
    } else {
        return traits_type::not_eof(ch);
    }
}

oevpbuf::pos_type oevpbuf::oevpbufimpl::seekoff(oevpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which)
{
    if (!_isValid()) { throw std::exception(); }
    if (!isSeekable() || (which != std::ios_base::out)) {
        return pos_type(off_type(-1));
    }
    if (sync() < 0) {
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

void oevpbuf::oevpbufimpl::resetp(int offset)
{
    _offsetInBuffer = offset;
    _evpbuf->setp(_bufferEnc, _bufferEnc + BUFFER_SIZE);
    _evpbuf->pbump((int) _offsetInBuffer);
}

ievpstream::ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::istream(nullptr), _buf(sbuf, cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

ievpstream::ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::istream(nullptr), _buf(sbuf, cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

ievpstream::ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::istream(nullptr), _buf(sbuf, cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

ievpstream::~ievpstream() = default;

bool ievpstream::isSeekable() const
{
    return _buf.isSeekable();
}

ifevpstream::ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ifevpstream::~ifevpstream() = default;

bool ifevpstream::isSeekable() const
{
    return _buf.isSeekable();
}

void ifevpstream::close()
{
    _fstr.close();
}

oevpstream::oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

oevpstream::oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

oevpstream::oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid()) { setstate(std::ios::failbit); }
}

oevpstream::~oevpstream() = default;
    
bool oevpstream::isSeekable() const
{
    return _buf.isSeekable();
}

ofevpstream::ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
    : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys)
{
    init(&_buf);
    if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
}

ofevpstream::~ofevpstream() = default;
    
bool ofevpstream::isSeekable() const
{
    return _buf.isSeekable();
}

void ofevpstream::close()
{
    _buf.finalize();
    _fstr.close();
}