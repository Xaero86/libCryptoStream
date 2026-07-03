#ifndef AES_TOOL_H
#define AES_TOOL_H

#include "securetype.h"

#include <istream>
#include <ostream>
#include <mutex>
#include <openssl/aes.h>
#include <openssl/evp.h>

class AesTool final
{
public:
    static constexpr int DEFAULT_ITER = 100000;
    
    explicit AesTool(const EVP_CIPHER* cipherType);
    virtual ~AesTool() = default;

    AesTool(const AesTool&) = delete;
    AesTool& operator=(const AesTool&) = delete;
    
    void setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER);
    void setKey(const secured_buffer<unsigned char> &key);
    void reset();
    
    bool isValid() const               { return (_cipherType != nullptr); }
    bool isConfigured() const          { return (bool) _key; }
    int requiredKeyLen() const;
    int requiredIvLen() const;
    int requiredTagLen() const;

    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const;
    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const;
    bool decrypt(std::ostream &out, std::istream &in) const;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const;
    bool encrypt(std::ostream &out, std::istream &in) const;
    
    static int AdvisableSaltLen() { return 16; }
    static bool GenerateSalt(unsigned char *salt, int saltlen);

private:
    const EVP_CIPHER*             _cipherType;
    secured_buffer<unsigned char> _key;

    mutable std::mutex            _mutex;

    bool decryptInternal(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen, bool ivTagInStream) const;
    bool encryptInternal(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen, bool ivTagInStream) const;
};

#endif // AES_TOOL_H
