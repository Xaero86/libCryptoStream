#ifndef EVP_TOOL_H
#define EVP_TOOL_H

#include "version.h"
#include "securetype.h"
#include "envelope.h"

#include <istream>
#include <ostream>
#include <memory>

#include <openssl/evp.h>

class EvpTool final
{
public:
    explicit EvpTool(const EVP_CIPHER* cipherType, Envelope* envelope) noexcept;
    virtual ~EvpTool();

    EvpTool(const EvpTool&) = delete;
    EvpTool& operator=(const EvpTool&) = delete;

    void reset() noexcept;
    bool addKey(std::istream &key) noexcept;
    bool addKey(const secured_buffer<unsigned char> &key) noexcept;
    void clearKeys() noexcept;

    bool isValid() const noexcept;
    bool hasPrivateKey() const noexcept;
    bool hasPublicKey() const noexcept;

    bool open(std::ostream &out, std::istream &in) const noexcept;
    bool seal(std::ostream &out, std::istream &in) const noexcept;

private:
    class EvpToolImpl;
    std::unique_ptr<EvpToolImpl> _impl;
};

#endif // EVP_TOOL_H
