#ifndef AES_STREAM_IMPL_H
#define AES_STREAM_IMPL_H

#include "cryptostream/securetype.h"

#include "openssluniqueptr.h"

#include <string>
#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class aesbuf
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
    
    std::streambuf*               _sbuf;
    secured_buffer<unsigned char> _iv;
    bool                          _isSeekable;
    bool                          _finalized;
    std::streambuf::pos_type      _offsetInput;
    
    static bool derivePassword(const EVP_CIPHER* cipherType, secured_buffer<unsigned char> &key, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
};

class iaesbuf::iaesbufimpl: public aesbuf
{
public:
    explicit iaesbufimpl(std::streambuf* sbuf, iaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit iaesbufimpl(std::streambuf* sbuf, iaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit iaesbufimpl(std::streambuf* sbuf, iaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit iaesbufimpl(std::streambuf* sbuf, iaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~iaesbufimpl() = default;
    
    iaesbufimpl(const iaesbufimpl&) = delete;
    iaesbufimpl& operator=(const iaesbufimpl&) = delete;

    bool isValid() const override       { return _isValid(); }
    
    iaesbuf::int_type underflow();
    iaesbuf::pos_type seekoff(iaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which);

private:
    iaesbuf*                      _aesbuf;
    EvpCipherCtxPtr               _uCtxDec;
    char                          _bufferDec[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    
    bool readIv(const EVP_CIPHER* cipherType);
    int readNextData();
    void resetg(int size = 0);
    bool _isValid() const               { return (bool) _uCtxDec; }
};

class oaesbuf::oaesbufimpl: public aesbuf
{
public:
    explicit oaesbufimpl(std::streambuf* sbuf, oaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit oaesbufimpl(std::streambuf* sbuf, oaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit oaesbufimpl(std::streambuf* sbuf, oaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit oaesbufimpl(std::streambuf* sbuf, oaesbuf* aesbufDecl, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~oaesbufimpl();
    
    oaesbufimpl(const oaesbufimpl&) = delete;
    oaesbufimpl& operator=(const oaesbufimpl&) = delete;
    
    bool isValid() const override       { return _isValid(); }
    void finalize();
    int sync();
    
    oaesbuf::int_type overflow(oaesbuf::int_type ch = std::char_traits<char>::eof());
    oaesbuf::pos_type seekoff(oaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which);

private:
    oaesbuf*                      _aesbuf;
    EvpCipherCtxPtr               _uCtxEnc;
    char                          _bufferEnc[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    oaesbuf::pos_type              _offsetInBuffer;
    
    bool createIv(const EVP_CIPHER* cipherType);
    void resetp(int offset = 0);
    bool _isValid() const               { return (bool) _uCtxEnc; }
};

#endif // AES_STREAM_IMPL_H
