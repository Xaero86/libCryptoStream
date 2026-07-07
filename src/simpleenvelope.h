#ifndef SIMPLE_ENVELOPE_H
#define SIMPLE_ENVELOPE_H

#include "envelope.h"

class SimpleEnvelope : public Envelope
{
public:
    explicit SimpleEnvelope() : Envelope() {}
    
    bool read(std::streambuf *in) override;
    bool writeHeader(std::streambuf *out) override;
    bool writeFooter(std::streambuf *out) override;
};

#endif // SIMPLE_ENVELOPE_H
