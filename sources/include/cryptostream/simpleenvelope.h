#ifndef SIMPLE_ENVELOPE_H
#define SIMPLE_ENVELOPE_H

#include "cryptostream/export.h"
#include "cryptostream/envelope.h"

class SimpleEnvelope : public Envelope
{
public:
    CRYPTO_STREAM_API explicit SimpleEnvelope() noexcept;

    SimpleEnvelope(const SimpleEnvelope&) = delete;
    SimpleEnvelope& operator=(const SimpleEnvelope&) = delete;

    CRYPTO_STREAM_API bool read(std::streambuf *in) noexcept override;
    CRYPTO_STREAM_API bool writeHeader(std::streambuf *out) noexcept override;
    CRYPTO_STREAM_API bool writeFooter(std::streambuf *out) noexcept override;
};

#endif // SIMPLE_ENVELOPE_H
