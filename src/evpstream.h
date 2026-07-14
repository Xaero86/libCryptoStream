#ifndef EVP_STREAM_H
#define EVP_STREAM_H

#include "securetype.h"
#include "envelope.h"

#include <string>
#include <istream>
#include <ostream>
#include <fstream>
#include <memory>
#include <openssl/evp.h>

class evpbuf: public std::streambuf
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
    
    evpbuf::pos_type seekpos(evpbuf::pos_type sp, std::ios_base::openmode which) override;

    std::streambuf*               _sbuf;
    std::unique_ptr<Envelope>     _envelope;
    bool                          _isSeekable;
    bool                          _finalized;
    
    static std::size_t InStreamSize(std::istream &in);
};

class ievpbuf: public evpbuf
{
public:
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ievpbuf() = default;
    
    ievpbuf(const ievpbuf&) = delete;
    ievpbuf& operator=(const ievpbuf&) = delete;

    bool isValid() const override       { return _isValid(); }
    
protected:
    evpbuf::int_type underflow() override;
    evpbuf::pos_type seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;

private:
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> _uCtxDec;
    char                                                              _bufferDec[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    
    int readNextData();
    void resetg(int size = 0);
    void init(const EVP_CIPHER* cipherType, const std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> &vKey);
    bool _isValid() const               { return (bool) _uCtxDec; }
};

class oevpbuf: public evpbuf
{
public:
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~oevpbuf();
    
    oevpbuf(const oevpbuf&) = delete;
    oevpbuf& operator=(const oevpbuf&) = delete;

    bool isValid() const override       { return _isValid(); }
    void finalize();
    
protected:
    int sync() override                 { return _sync();}
    evpbuf::int_type overflow(evpbuf::int_type ch = std::char_traits<char>::eof()) override;
    evpbuf::pos_type seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;

private:
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> _uCtxEnc;
    char                                                              _bufferEnc[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    evpbuf::pos_type                                                  _offsetInBuffer;
    
    void resetp(int offset = 0);
    void init(const EVP_CIPHER* cipherType, const std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> &vKey);
    bool _isValid() const               { return (bool) _uCtxEnc; }
    int _sync();
    evpbuf::pos_type _seekoff(evpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which);
};

class ievpstream: public std::istream
{
public:
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::istream(nullptr), _buf(sbuf, cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _buf(sbuf, cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::istream(nullptr), _buf(sbuf, cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    virtual ~ievpstream() = default;
    
    bool isSeekable() const             { return _buf.isSeekable(); }
    
private:
    ievpbuf         _buf;
};

class ifevpstream: public std::istream
{
public:
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    virtual ~ifevpstream() = default;
    
    bool isSeekable() const             { return _buf.isSeekable(); }
    void close() {
        _fstr.close();
    }
    
private:
    std::ifstream  _fstr;
    ievpbuf        _buf;
};

class oevpstream: public std::ostream
{
public:
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::ostream(nullptr), _buf(sbuf, cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    virtual ~oevpstream() = default;
        
    bool isSeekable() const             { return _buf.isSeekable(); }
    
private:
    oevpbuf         _buf;
};

class ofevpstream: public std::ostream
{
public:
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, envelope, keys) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    virtual ~ofevpstream() = default;
        
    bool isSeekable() const             { return _buf.isSeekable(); }
    void close() {
        _buf.finalize();
        _fstr.close();
    }
    
private:
    std::ofstream  _fstr;
    oevpbuf        _buf;
};

#endif // EVP_STREAM_H
