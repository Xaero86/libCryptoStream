#ifndef SIMPLE_ENVELOPE_H
#define SIMPLE_ENVELOPE_H

#include "envelope.h"

class SimpleEnvelope : public Envelope
{
public:
    explicit SimpleEnvelope() noexcept;

    SimpleEnvelope(const SimpleEnvelope&) = delete;
    SimpleEnvelope& operator=(const SimpleEnvelope&) = delete;

    bool read(std::streambuf *in) noexcept override;
    bool writeHeader(std::streambuf *out) noexcept override;
    bool writeFooter(std::streambuf *out) noexcept override;
};

#endif // SIMPLE_ENVELOPE_H
