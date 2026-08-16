#ifndef AES_TOOL_H
#define AES_TOOL_H

#include "version.h"
#include "securetype.h"

#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class AesTool final
{
public:
    static constexpr int DEFAULT_ITER = 100000;

    explicit AesTool(const EVP_CIPHER* cipherType) noexcept;
    virtual ~AesTool();

    AesTool(const AesTool&) = delete;
    AesTool& operator=(const AesTool&) = delete;

    void setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER) noexcept;
    void setKey(const secured_buffer<unsigned char> &key) noexcept;
    void reset() noexcept;

    bool isValid() const noexcept;
    bool isConfigured() const noexcept;
    int requiredKeyLen() const noexcept;
    int requiredIvLen() const noexcept;
    int requiredTagLen() const noexcept;

    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const noexcept;
    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const noexcept;
    bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in) const noexcept;

    static int AdvisableSaltLen() noexcept;
    static bool GenerateSalt(unsigned char *salt, int saltlen) noexcept;

private:
    class AesToolImpl;
    std::unique_ptr<AesToolImpl> _impl;
};

#endif // AES_TOOL_H
