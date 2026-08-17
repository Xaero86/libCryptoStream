#include "cryptostream/simpleenvelope.h"

#include <stdint.h>
#include <ostream>
#include <istream>

#if defined(_WIN32)
#include <winsock.h>
#else
#include <arpa/inet.h>
#endif

SimpleEnvelope::SimpleEnvelope() noexcept
    : Envelope()
{}

bool SimpleEnvelope::read(std::streambuf *in) noexcept
{
    std::streamsize nbRead;
    uint8_t nbKeys;
    
    nbRead = in->sgetn((char*) &nbKeys, sizeof(nbKeys));
    if (nbRead != sizeof(nbKeys)) { return false; }
    
    for (int i = 0; i < nbKeys; i++) {
        uint16_t inKeyLen;
        nbRead = in->sgetn((char*) &inKeyLen, sizeof(inKeyLen));
        if (nbRead != sizeof(inKeyLen)) { return false; }
        inKeyLen = ntohs(inKeyLen);
        unsigned char* keyData = addKey(inKeyLen);
        nbRead = in->sgetn((char*) keyData, inKeyLen);
        if (nbRead != inKeyLen) { return false; }
    }
    
    uint16_t inIvLen;
    nbRead = in->sgetn((char*) &inIvLen, sizeof(inIvLen));
    if (nbRead != sizeof(inIvLen)) { return false; }
    uint16_t ivLen = ntohs(inIvLen);
    resetIv(ivLen);
    nbRead = in->sgetn((char*) iv(), ivLen);
    if (nbRead != ivLen) { return false; }
    
    setDataPos(in->pubseekoff(0, std::ios_base::cur, std::ios_base::in));
    setFooterPos(-1);
    return true;
}

bool SimpleEnvelope::writeHeader(std::streambuf *out) noexcept
{
    std::streamsize nbWrite;
    uint16_t lenBE;
    uint8_t nbK = (uint8_t) nbKeys();
    
    nbWrite = out->sputn((const char*) &nbK, sizeof(nbK));
    if (nbWrite != sizeof(nbK)) { return false; }
    for (int i = 0; i < nbK; i++) {
        lenBE = htons((uint16_t) keyLen(i));
        nbWrite = out->sputn((const char*) &lenBE, sizeof(lenBE));
        if (nbWrite != sizeof(lenBE)) { return false; }
        nbWrite = out->sputn((const char*) key(i), keyLen(i));
        if (nbWrite != keyLen(i)) { return false; }
    }
    
    lenBE = htons((uint16_t) ivLen());
    nbWrite = out->sputn((const char*) &lenBE, sizeof(lenBE));
    if (nbWrite != sizeof(lenBE)) { return false; }
    nbWrite = out->sputn((const char*) iv(), ivLen());
    if (nbWrite != ivLen()) { return false; }
    
    setDataPos(out->pubseekoff(0, std::ios_base::cur, std::ios_base::out));
    return true;
}

bool SimpleEnvelope::writeFooter(std::streambuf *) noexcept
{
    return true;
}
