#include "simpleenvelope.h"

#include <ostream>
#include <istream>

#if defined(_WIN32)
#include <winsock.h>
#else
#include <arpa/inet.h>
#endif

std::pair<bool,std::size_t> SimpleEnvelope::readEnvelope(std::vector<InternalBuffer> &vek, InternalBuffer &iv, std::istream &in) const
{
    if (!in.good()) { throw std::exception(); }
    uint8_t nbKeys;
    in.read((char*) &nbKeys, sizeof(nbKeys));
    
    if (!in.good()) { throw std::exception(); }
    for (int i = 0; i < nbKeys; i++) {
        uint16_t inKeyLen;
        in.read((char*) &inKeyLen, sizeof(inKeyLen));
        if (!in.good()) { throw std::exception(); }
        inKeyLen = ntohs(inKeyLen);
        InternalBuffer ek(inKeyLen, inKeyLen);
        in.read((char*) ek._data, inKeyLen);
        if (!in.good()) { throw std::exception(); }
        vek.push_back(std::move(ek));
    }
    
    uint16_t inIvLen;
    in.read((char*) &inIvLen, sizeof(inIvLen));
    if (!in.good()) { throw std::exception(); }
    iv._len = ntohs(inIvLen);
    if (!in.good()) { throw std::exception(); }
    in.read((char*) iv._data, (std::streamsize) iv._len);
    if (in.fail()) { throw std::exception(); }
    
    return {false,0};
}

void SimpleEnvelope::writeEnvelopeHeader(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const
{
    uint16_t lenBE;
    if (!out.good()) { throw std::exception(); }
    uint8_t nbKeys = vek.size();
    out.write((const char*) &nbKeys, sizeof(nbKeys));
    if (!out.good()) { throw std::exception(); }
    for (const InternalBuffer& ek : vek) {
        lenBE = htons((uint16_t) ek._len);
        out.write((const char*) &lenBE, sizeof(lenBE));
        if (!out.good()) { throw std::exception(); }
        out.write((const char*) ek._data, (std::streamsize) ek._len);
        if (!out.good()) { throw std::exception(); }
    }
    
    lenBE = htons((uint16_t) iv._len);
    out.write((const char*) &lenBE, sizeof(lenBE));
    if (!out.good()) { throw std::exception(); }
    out.write((const char*) iv._data, (std::streamsize) iv._len);
    if (!out.good()) { throw std::exception(); }
}

void SimpleEnvelope::writeEnvelopeFooter(std::ostream &out, std::vector<InternalBuffer> &vek, InternalBuffer &iv) const
{}
