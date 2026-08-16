#ifndef AES_STREAM_H
#define AES_STREAM_H

#include "version.h"
#include "securetype.h"

#include <string>
#include <istream>
#include <ostream>
#include <fstream>
#include <memory>

#include <openssl/evp.h>

class iaesbuf: public std::streambuf
{
public:
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit iaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~iaesbuf();

    iaesbuf(const iaesbuf&) = delete;
    iaesbuf& operator=(const iaesbuf&) = delete;

    bool isValid() const;
    bool isSeekable() const;

protected:
    iaesbuf::int_type underflow() override;
    iaesbuf::pos_type seekoff(iaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    iaesbuf::pos_type seekpos(iaesbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class iaesbufimpl;
    friend class iaesbufimpl;
    std::unique_ptr<iaesbufimpl> _impl;
};

class oaesbuf: public std::streambuf
{
public:
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter);
    explicit oaesbuf(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~oaesbuf();

    oaesbuf(const oaesbuf&) = delete;
    oaesbuf& operator=(const oaesbuf&) = delete;

    bool isValid() const;
    bool isSeekable() const;
    void finalize();

protected:
    int sync() override;
    oaesbuf::int_type overflow(oaesbuf::int_type ch = std::char_traits<char>::eof()) override;
    oaesbuf::pos_type seekoff(oaesbuf::off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override;
    oaesbuf::pos_type seekpos(oaesbuf::pos_type sp, std::ios_base::openmode which) override;

private:
    class oaesbufimpl;
    friend class oaesbufimpl;
    std::unique_ptr<oaesbufimpl> _impl;
};

class iaesstream: public std::istream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit iaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~iaesstream();

    bool isSeekable() const;

private:
    iaesbuf         _buf;
};

class ifaesstream: public std::istream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, const unsigned char *iv, int ivLen);
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit ifaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    explicit ifaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~ifaesstream();

    bool isSeekable() const;
    void close();

private:
    std::ifstream  _fstr;
    iaesbuf        _buf;
};

class oaesstream: public std::ostream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit oaesstream(std::streambuf* sbuf, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~oaesstream();

    bool isSeekable() const;

private:
    oaesbuf         _buf;
};

class ofaesstream: public std::ostream
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter, unsigned char *iv, int ivLen);
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, unsigned char *iv, int ivLen);
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key, unsigned char *iv, int ivLen);
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    explicit ofaesstream(const char *filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    explicit ofaesstream(const std::string& filename, const EVP_CIPHER* cipherType, const secured_buffer<unsigned char> &key);
    virtual ~ofaesstream();

    bool isSeekable() const;
    void close();

private:
    std::ofstream  _fstr;
    oaesbuf        _buf;
};

#endif // AES_STREAM_H
