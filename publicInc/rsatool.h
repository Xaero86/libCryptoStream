#ifndef RSA_TOOL_H
#define RSA_TOOL_H

#include "version.h"
#include "securetype.h"

#include <istream>
#include <ostream>
#include <memory>

class RsaTool final
{
public:
    explicit RsaTool() noexcept;
    virtual ~RsaTool();

    RsaTool(const RsaTool&) = delete;
    RsaTool& operator=(const RsaTool&) = delete;

    bool generateKey(int keySize = 2048) noexcept;

    bool getPrivateKey(std::ostream &out, bool formatText) const noexcept;
    bool getPrivateKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;

    bool getPublicKey(std::ostream &out, bool formatText) const noexcept;
    bool getPublicKey(secured_buffer<unsigned char> &out, bool formatText) const noexcept;

    bool setKey(std::istream &key) noexcept;
    bool setKey(const secured_buffer<unsigned char> &key) noexcept;

    bool configured() const noexcept;
    bool hasPrivateKey() const noexcept;
    bool hasPublicKey() const noexcept;

    bool decrypt(std::ostream &out, std::istream &in) const noexcept;
    bool encrypt(std::ostream &out, std::istream &in) const noexcept;

private:
    class RsaToolImpl;
    std::unique_ptr<RsaToolImpl> _impl;
};

#endif // RSA_TOOL_H
