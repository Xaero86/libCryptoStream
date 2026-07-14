#ifndef AES_STREAM_H
#define AES_STREAM_H

#include "securetype.h"

#include <string>
#include <istream>
#include <ostream>
#include <fstream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/aes.h>

class aesbuf: public std::streambuf
{
public:
    static constexpr int DEFAULT_ITER = 100000;
    
    explicit aesbuf(std::streambuf* sbuf, bool seekable);
    virtual ~aesbuf() = default;
    
    aesbuf(const aesbuf&) = delete;
    aesbuf& operator=(const aesbuf&) = delete;
    
    virtual bool isValid() const = 0;
    bool isSeekable() const             { return _isSeekable; }
    
protected:
    static constexpr unsigned int BUFFER_SIZE = 10 * 1024;
    
    aesbuf::pos_type seekpos(aesbuf::pos_type sp, std::ios_base::openmode which) override;

    std::streambuf*               _sbuf;
    secured_buffer<unsigned char> _iv;
    bool                          _isSeekable;
    bool                          _finalized;
    aesbuf::pos_type              _offsetInput;
    
    static bool derivePassword(const EVP_CIPHER* cipherType, secured_buffer<unsigned char> &key, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
};

class iaesbuf: public aesbuf
{
public:
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~iaesbuf() = default;
    
    iaesbuf(const iaesbuf&) = delete;
    iaesbuf& operator=(const iaesbuf&) = delete;

    bool isValid() const override       { return _isValid(); }
    
protected:
    aesbuf::int_type underflow() override;
    aesbuf::pos_type seekoff(aesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;

private:
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> _uCtxDec;
    char                                                              _bufferDec[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    
    bool readIv(const EVP_CIPHER* cipherType);
    int readNextData();
    void resetg(int size = 0);
    bool _isValid() const               { return (bool) _uCtxDec; }
};

class oaesbuf: public aesbuf
{
public:
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~oaesbuf();
    
    oaesbuf(const oaesbuf&) = delete;
    oaesbuf& operator=(const oaesbuf&) = delete;
    
    bool isValid() const override       { return _isValid(); }
    void finalize();
    
protected:
    int sync() override                 { return _sync();}
    aesbuf::int_type overflow(aesbuf::int_type ch = std::char_traits<char>::eof()) override;
    aesbuf::pos_type seekoff(aesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;

private:
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&::EVP_CIPHER_CTX_free)> _uCtxEnc;
    char                                                              _bufferEnc[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    aesbuf::pos_type                                                  _offsetInBuffer;
    
    bool createIv(const EVP_CIPHER* cipherType);
    void resetp(int offset = 0);
    bool _isValid() const               { return (bool) _uCtxEnc; }
    int _sync();
};

class iaesstream: public std::istream
{
public:
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _buf(sbuf, cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen)
        : iaesstream(sbuf, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _buf(sbuf, cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::istream(nullptr), _buf(sbuf, cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _buf(sbuf, cipherType, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    virtual ~iaesstream() = default;
    
    bool isSeekable() const             { return _buf.isSeekable(); }
    
private:
    iaesbuf         _buf;
};

class ifaesstream: public std::istream
{
public:
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen)
        : ifaesstream(filename, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen)
        : ifaesstream(filename, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::istream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    virtual ~ifaesstream() = default;
    
    bool isSeekable() const             { return _buf.isSeekable(); }
    void close() {
        _fstr.close();
    }
    
private:
    std::ifstream  _fstr;
    iaesbuf        _buf;
};

class oaesstream: public std::ostream
{
public:
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _buf(sbuf, cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen)
        : oaesstream(sbuf, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _buf(sbuf, cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::ostream(nullptr), _buf(sbuf, cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _buf(sbuf, cipherType, key) {
        init(&_buf);
        if (!_buf.isValid()) { setstate(std::ios::failbit); }
    }
    virtual ~oaesstream() = default;
        
    bool isSeekable() const             { return _buf.isSeekable(); }
    
private:
    oaesbuf         _buf;
};

class ofaesstream: public std::ostream
{
public:
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen)
        : ofaesstream(filename, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen)
        : ofaesstream(filename, cipherType, password, salt, saltlen, aesbuf::DEFAULT_ITER, iv, ivLen) {}
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key, iv, ivLen) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = aesbuf::DEFAULT_ITER)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, password, salt, saltlen, iter) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key)
        : std::ostream(nullptr), _fstr(filename, std::ios::binary), _buf(_fstr.rdbuf(), cipherType, key) {
        init(&_buf);
        if (!_buf.isValid() || !_fstr) { setstate(std::ios::failbit); }
    }
    virtual ~ofaesstream() = default;
        
    bool isSeekable() const             { return _buf.isSeekable(); }
    void close() {
        _buf.finalize();
        _fstr.close();
    }
    
private:
    std::ofstream  _fstr;
    oaesbuf        _buf;
};

#endif // AES_STREAM_H
