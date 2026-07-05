#ifndef ENVELOPE_H
#define ENVELOPE_H

#include "securetype.h"

#include <memory>
#include <vector>
#include <mutex>
#include <openssl/evp.h>

class Envelope
{
public:
    explicit Envelope(const EVP_CIPHER* cipherType);

    Envelope(const Envelope&) = delete;
    Envelope& operator=(const Envelope&) = delete;
    
    void reset();
    bool addKey(std::istream &in);
    bool addKey(const secured_buffer<unsigned char> &in);
    void clearKeys();
    
    bool isValid() const               { return (_cipherType != nullptr); }
    bool hasPrivateKey() const         { return _hasPrivateKey; }
    bool hasPublicKey() const          { return _hasPublicKey; }

    bool open(std::ostream &out, std::istream &in) const;
    bool seal(std::ostream &out, std::istream &in) const;

    static std::size_t InStreamSize(std::istream &in);

protected:
    struct InternalBuffer final {
        explicit InternalBuffer(std::size_t maxLen, std::size_t len = 0) : 
            _data(new unsigned char[maxLen]), _maxLen(maxLen), _len(len) {}
        virtual ~InternalBuffer() {
            delete[] _data;
        }
        InternalBuffer(const InternalBuffer&) = delete;
        InternalBuffer(InternalBuffer&& src) noexcept {
            _data = src._data;
            _maxLen = src._maxLen;
            _len = src._len;
            src._data = nullptr;
            src._maxLen = 0;
            src._len = 0;
        }
        
        InternalBuffer& operator=(InternalBuffer&& src) noexcept {
            _data = src._data;
            _maxLen = src._maxLen;
            _len = src._len;
            src._data = nullptr;
            src._maxLen = 0;
            src._len = 0;
            return *this;
        }
        InternalBuffer& operator=(const InternalBuffer&) = delete;
        
        unsigned char *_data;
        std::size_t _maxLen;
        std::size_t _len;
    };

    virtual std::pair<bool,std::size_t> readEnvelope(std::vector<InternalBuffer> &vek, InternalBuffer &iv, std::istream &in) const = 0;
    virtual void writeEnvelopeHeader(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const = 0;
    virtual void writeEnvelopeFooter(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const = 0;

private:
    const EVP_CIPHER*     _cipherType;
    std::vector<std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)>> _vKey;
    bool                  _hasPrivateKey;
    bool                  _hasPublicKey;

    mutable std::mutex    _mutex;
};

#endif // ENVELOPE_H
