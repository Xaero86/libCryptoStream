#ifndef ENVELOPE_H
#define ENVELOPE_H

#include <memory>
#include <streambuf>

class Envelope
{
public:
    explicit Envelope() noexcept;
    virtual ~Envelope();

    Envelope(const Envelope&) = delete;
    Envelope& operator=(const Envelope&) = delete;

    virtual void reset() noexcept;

    std::size_t ivLen() const noexcept;
    unsigned char* iv() const noexcept;
    void resetIv(std::size_t ivLen) noexcept;

    std::size_t nbKeys() const noexcept;
    std::size_t keyLen(std::size_t index) const noexcept;
    unsigned char* key(std::size_t index) const noexcept;
    unsigned char* addKey(std::size_t keyLen) noexcept;
    void setKeyLen(std::size_t index, std::size_t keyLen) noexcept;

    std::streambuf::pos_type dataPos() const noexcept;
    std::streambuf::pos_type footerPos() const noexcept;

    virtual bool read(std::streambuf *in) noexcept = 0;
    virtual bool writeHeader(std::streambuf *out) noexcept = 0;
    virtual bool writeFooter(std::streambuf *out) noexcept = 0;

protected:
    void setDataPos(std::streambuf::pos_type pos) noexcept;
    void setFooterPos(std::streambuf::pos_type pos) noexcept;

private:
    class EnvelopeImpl;
    std::unique_ptr<EnvelopeImpl> _impl;
};

#endif // ENVELOPE_TOOL_H
