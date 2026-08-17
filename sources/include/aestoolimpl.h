#ifndef AES_TOOL_IMPL_H
#define AES_TOOL_IMPL_H

#include "cryptostream/aestool.h"

#include <mutex>

class AesTool::AesToolImpl final
{
public:
    static constexpr int DEFAULT_ITER = 100000;
    
    explicit AesToolImpl(const EVP_CIPHER* cipherType) noexcept;
    virtual ~AesToolImpl() = default;

    AesToolImpl(const AesToolImpl&) = delete;
    AesToolImpl& operator=(const AesToolImpl&) = delete;
    
    void setPassword(const secured_buffer<char> &password, const unsigned char *salt, int saltlen, int iter = DEFAULT_ITER) noexcept;
    void setKey(const secured_buffer<unsigned char> &key) noexcept;
    void reset() noexcept;
    
    bool isValid() const noexcept               { return (_cipherType != nullptr); }
    bool isConfigured() const noexcept          { return (bool) _key; }
    int requiredKeyLen() const noexcept;
    int requiredIvLen() const noexcept;
    int requiredTagLen() const noexcept;

    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen) const noexcept;
    bool decrypt(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen) const noexcept;
    bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in) const noexcept;
    
    static int AdvisableSaltLen() noexcept { return 16; }
    static bool GenerateSalt(unsigned char *salt, int saltlen) noexcept;

private:
    const EVP_CIPHER*                     _cipherType;
    secured_buffer<unsigned char>         _key;

    mutable std::mutex                    _mutex;
    mutable secured_buffer<unsigned char> _inBuffer;
    mutable secured_buffer<unsigned char> _outBuffer;

    bool decryptInternal(std::ostream &out, std::istream &in, const unsigned char *iv, int ivLen, const unsigned char *tag, int tagLen, bool ivTagInStream) const noexcept;
    bool encryptInternal(std::ostream &out, std::istream &in, unsigned char *iv, int ivLen, unsigned char *tag, int tagLen, bool ivTagInStream) const noexcept;
};

#endif // AES_TOOL_IMPL_H
