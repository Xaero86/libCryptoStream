#include "envelope.h"

void Envelope::reset()
{
    _iv.reset();
    _keys.clear();
    _dataPos = -1;
    _footerPos = -1;
}

std::size_t Envelope::ivLen() const
{
    return _iv._len;
}

unsigned char* Envelope::iv() const
{
    return _iv._data;
}

void Envelope::resetIv(std::size_t ivLen)
{
    _iv.reset(ivLen);
}

std::size_t Envelope::nbKeys() const
{
    return _keys.size();
}

std::size_t Envelope::keyLen(std::size_t index) const
{
    if (index < _keys.size()) {
        return _keys.at(index)._len;
    }
    return 0;
}

unsigned char* Envelope::key(std::size_t index) const
{
    if (index < _keys.size()) {
        return _keys.at(index)._data;
    }
    return nullptr;
}

unsigned char* Envelope::addKey(std::size_t keyLen)
{
    _keys.push_back(std::move(InternalBuffer(keyLen)));
    return _keys.back()._data;
}

void Envelope::setKeyLen(std::size_t index, std::size_t keyLen)
{
    if (index < _keys.size()) {
        _keys.at(index)._len = keyLen;
    }
}
