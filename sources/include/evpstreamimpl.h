#ifndef EVP_STREAM_IMPL_H
#define EVP_STREAM_IMPL_H

#include "cryptostream/securetype.h"
#include "cryptostream/envelope.h"

#include "openssluniqueptr.h"

#include <string>
#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class evpbuf
{
public:
    static constexpr int DEFAULT_ITER = 100000;
    
    explicit evpbuf(std::streambuf* sbuf, Envelope* envelope, bool seekable);
    virtual ~evpbuf() = default;
    
    evpbuf(const evpbuf&) = delete;
    evpbuf& operator=(const evpbuf&) = delete;
    
    virtual bool isValid() const = 0;
    bool isSeekable() const             { return _isSeekable; }
    
protected:
    static constexpr unsigned int BUFFER_SIZE = 10 * 1024;
    
    std::streambuf::pos_type seekpos(std::streambuf::pos_type sp, std::ios_base::openmode which);

    std::streambuf*               _sbuf;
    std::unique_ptr<Envelope>     _envelope;
    bool                          _isSeekable;
    bool                          _finalized;
};

class ievpbuf::ievpbufimpl: public evpbuf
{
public:
    explicit ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ievpbufimpl(std::streambuf* sbuf, ievpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ievpbufimpl() = default;
    
    ievpbufimpl(const ievpbufimpl&) = delete;
    ievpbufimpl& operator=(const ievpbufimpl&) = delete;

    bool isValid() const override       { return _isValid(); }
    
    ievpbuf::int_type underflow();
    ievpbuf::pos_type seekoff(ievpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which);

private:
    ievpbuf*                      _evpbuf;
    EvpCipherCtxPtr               _uCtxDec;
    char                          _bufferDec[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    
    int readNextData();
    void resetg(int size = 0);
    void init(const EVP_CIPHER* cipherType, const std::vector<EvpPKeyPtr> &vKeys);
    bool _isValid() const               { return (bool) _uCtxDec; }
};

class oevpbuf::oevpbufimpl: public evpbuf
{
public:
    explicit oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit oevpbufimpl(std::streambuf* sbuf, oevpbuf* evpbufDecl, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~oevpbufimpl();
    
    oevpbufimpl(const oevpbufimpl&) = delete;
    oevpbufimpl& operator=(const oevpbufimpl&) = delete;

    bool isValid() const override       { return _isValid(); }
    void finalize();
    
    int sync();
    oevpbuf::int_type overflow(oevpbuf::int_type ch = std::char_traits<char>::eof());
    oevpbuf::pos_type seekoff(oevpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which);

private:
    oevpbuf*                      _evpbuf;
    EvpCipherCtxPtr               _uCtxEnc;
    char                          _bufferEnc[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    oevpbuf::pos_type             _offsetInBuffer;
    
    void resetp(int offset = 0);
    void init(const EVP_CIPHER* cipherType, const std::vector<EvpPKeyPtr> &vKeys);
    bool _isValid() const               { return (bool) _uCtxEnc; }
};

#endif // EVP_STREAM_IMPL_H
