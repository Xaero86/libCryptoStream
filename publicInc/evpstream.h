#ifndef EVP_STREAM_H
#define EVP_STREAM_H

#include "version.h"
#include "securetype.h"
#include "envelope.h"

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
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ievpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ievpbuf();

    ievpbuf(const ievpbuf&) = delete;
    ievpbuf& operator=(const ievpbuf&) = delete;

    bool isValid() const;
    bool isSeekable() const;

protected:
    ievpbuf::int_type underflow() override;
    ievpbuf::pos_type seekoff(ievpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    ievpbuf::pos_type seekpos(ievpbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class ievpbufimpl;
    friend class ievpbufimpl;
    std::unique_ptr<ievpbufimpl> _impl;
};

class oevpbuf: public std::streambuf
{
public:
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit oevpbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~oevpbuf();

    oevpbuf(const oevpbuf&) = delete;
    oevpbuf& operator=(const oevpbuf&) = delete;

    bool isValid() const;
    bool isSeekable() const;
    void finalize();

protected:
    int sync() override;
    oevpbuf::int_type overflow(oevpbuf::int_type ch = std::char_traits<char>::eof()) override;
    oevpbuf::pos_type seekoff(oevpbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    oevpbuf::pos_type seekpos(oevpbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class oevpbufimpl;
    friend class oevpbufimpl;
    std::unique_ptr<oevpbufimpl> _impl;
};

class ievpstream: public std::istream
{
public:
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ievpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ievpstream();

    bool isSeekable() const;

private:
    ievpbuf         _buf;
};

class ifevpstream: public std::istream
{
public:
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ifevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    explicit ifevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ifevpstream();

    bool isSeekable() const;
    void close();

private:
    std::ifstream  _fstr;
    ievpbuf        _buf;
};

class oevpstream: public std::ostream
{
public:
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit oevpstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~oevpstream();

    bool isSeekable() const;

private:
    oevpbuf         _buf;
};

class ofevpstream: public std::ostream
{
public:
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, std::istream &key);
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const secured_buffer<unsigned char> &key);
    explicit ofevpstream(const char *filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    explicit ofevpstream(const std::string& filename, const EVP_CIPHER* cipherType, Envelope* envelope, const std::vector<secured_buffer<unsigned char>> &keys);
    virtual ~ofevpstream();

    bool isSeekable() const;
    void close();

private:
    std::ofstream  _fstr;
    oevpbuf        _buf;
};

#endif // EVP_STREAM_H
