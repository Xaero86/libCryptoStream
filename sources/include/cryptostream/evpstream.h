#ifndef EVP_STREAM_H
#define EVP_STREAM_H

#include "cryptostream/export.h"
#include "cryptostream/securetype.h"
#include "cryptostream/envelope.h"

#include <string>
#include <istream>
#include <ostream>
#include <fstream>
#include <memory>
#include <vector>

#include <openssl/evp.h>

class ievpbuf: public std::streambuf
{
public:
    CRYPTO_STREAM_API explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~ievpbuf();

    ievpbuf(const ievpbuf&) = delete;
    ievpbuf& operator=(const ievpbuf&) = delete;

    CRYPTO_STREAM_API bool isValid() const;
    CRYPTO_STREAM_API bool isSeekable() const;

protected:
    CRYPTO_STREAM_API ievpbuf::int_type underflow() override;
    CRYPTO_STREAM_API ievpbuf::pos_type seekoff(ievpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    CRYPTO_STREAM_API ievpbuf::pos_type seekpos(ievpbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class ievpbufimpl;
    friend class ievpbufimpl;
    std::unique_ptr<ievpbufimpl> _impl;
};

class oevpbuf: public std::streambuf
{
public:
    CRYPTO_STREAM_API explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~oevpbuf();

    oevpbuf(const oevpbuf&) = delete;
    oevpbuf& operator=(const oevpbuf&) = delete;

    CRYPTO_STREAM_API bool isValid() const;
    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void finalize();

protected:
    CRYPTO_STREAM_API int sync() override;
    CRYPTO_STREAM_API oevpbuf::int_type overflow(oevpbuf::int_type ch = std::char_traits<char>::eof()) override;
    CRYPTO_STREAM_API oevpbuf::pos_type seekoff(oevpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    CRYPTO_STREAM_API oevpbuf::pos_type seekpos(oevpbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class oevpbufimpl;
    friend class oevpbufimpl;
    std::unique_ptr<oevpbufimpl> _impl;
};

class ievpstream: public std::istream
{
public:
    CRYPTO_STREAM_API explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~ievpstream();

    CRYPTO_STREAM_API bool isSeekable() const;

private:
    ievpbuf         _buf;
};

class ifevpstream: public std::istream
{
public:
    CRYPTO_STREAM_API explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~ifevpstream();

    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void close();

private:
    std::ifstream  _fstr;
    ievpbuf        _buf;
};

class oevpstream: public std::ostream
{
public:
    CRYPTO_STREAM_API explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~oevpstream();

    CRYPTO_STREAM_API bool isSeekable() const;

private:
    oevpbuf         _buf;
};

class ofevpstream: public std::ostream
{
public:
    CRYPTO_STREAM_API explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    CRYPTO_STREAM_API explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    CRYPTO_STREAM_API explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    CRYPTO_STREAM_API virtual ~ofevpstream();

    CRYPTO_STREAM_API bool isSeekable() const;
    CRYPTO_STREAM_API void close();

private:
    std::ofstream  _fstr;
    oevpbuf        _buf;
};

#endif // EVP_STREAM_H
