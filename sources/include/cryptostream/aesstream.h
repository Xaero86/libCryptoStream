#ifndef AES_STREAM_H
#define AES_STREAM_H

#include "cryptostream/export.h"
#include "cryptostream/securetype.h"

#include <string>
#include <istream>
#include <ostream>
#include <fstream>
#include <memory>

#include <openssl/evp.h>

class iaesbuf: public std::streambuf
{
public:
    CRYPTO_STREAM_API explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    CRYPTO_STREAM_API explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~iaesbuf();

    iaesbuf(const iaesbuf&) = delete;
    iaesbuf& operator=(const iaesbuf&) = delete;

    CRYPTO_STREAM_API bool isValid() const;
    CRYPTO_STREAM_API bool isSeekable() const;

protected:
    CRYPTO_STREAM_API iaesbuf::int_type underflow() override;
    CRYPTO_STREAM_API iaesbuf::pos_type seekoff(iaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    CRYPTO_STREAM_API iaesbuf::pos_type seekpos(iaesbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class iaesbufimpl;
    friend class iaesbufimpl;
    std::unique_ptr<iaesbufimpl> _impl;
};

class oaesbuf: public std::streambuf
{
public:
    CRYPTO_STREAM_API explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    CRYPTO_STREAM_API explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~oaesbuf();

    oaesbuf(const oaesbuf&) = delete;
    oaesbuf& operator=(const oaesbuf&) = delete;

    CRYPTO_STREAM_API bool isValid() const;
    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void finalize();

protected:
    CRYPTO_STREAM_API int sync() override;
    CRYPTO_STREAM_API oaesbuf::int_type overflow(oaesbuf::int_type ch = std::char_traits<char>::eof()) override;
    CRYPTO_STREAM_API oaesbuf::pos_type seekoff(oaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    CRYPTO_STREAM_API oaesbuf::pos_type seekpos(oaesbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class oaesbufimpl;
    friend class oaesbufimpl;
    std::unique_ptr<oaesbufimpl> _impl;
};

class iaesstream: public std::istream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    CRYPTO_STREAM_API explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~iaesstream();

    CRYPTO_STREAM_API bool isSeekable() const;

private:
    iaesbuf         _buf;
};

class ifaesstream: public std::istream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    CRYPTO_STREAM_API explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~ifaesstream();

    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void close();

private:
    std::ifstream  _fstr;
    iaesbuf        _buf;
};

class oaesstream: public std::ostream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    CRYPTO_STREAM_API explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~oaesstream();

    CRYPTO_STREAM_API bool isSeekable() const;

private:
    oaesbuf         _buf;
};

class ofaesstream: public std::ostream
{
public:
    CRYPTO_STREAM_API static constexpr int DEFAULT_ITER = 100000;

    CRYPTO_STREAM_API explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    CRYPTO_STREAM_API explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    CRYPTO_STREAM_API explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API virtual ~ofaesstream();

    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void close();

private:
    std::ofstream  _fstr;
    oaesbuf        _buf;
};

#endif // AES_STREAM_H
