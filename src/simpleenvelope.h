#ifndef SIMPLE_ENVELOPE_H
#define SIMPLE_ENVELOPE_H

#include "envelope.h"

class SimpleEnvelope : public Envelope
{
public:
    explicit SimpleEnvelope(const EVP_CIPHER* cipherType) : Envelope(cipherType) {}
    
    SimpleEnvelope(const SimpleEnvelope&) = delete;
    SimpleEnvelope& operator=(const SimpleEnvelope&) = delete;

protected:
    std::pair<bool,std::size_t> readEnvelope(std::vector<InternalBuffer> &vek, InternalBuffer &iv, std::istream &in) const override;
    void writeEnvelopeHeader(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const override;
    void writeEnvelopeFooter(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const override;
};

#endif // SIMPLE_ENVELOPE_H
