#include "cryptostream/envelope.h"
#include "envelopeimpl.h"

Envelope::Envelope() noexcept
    : _impl(std::make_unique<EnvelopeImpl>())
{}

Envelope::~Envelope() = default;

void Envelope::reset() noexcept
{
    _impl->reset();
}

std::size_t Envelope::ivLen() const noexcept
{
    return _impl->ivLen();
}

unsigned char* Envelope::iv() const noexcept
{
    return _impl->iv();
}

void Envelope::resetIv(std::size_t ivLen) noexcept
{
    _impl->resetIv(ivLen);
}

std::size_t Envelope::nbKeys() const noexcept
{
    return _impl->nbKeys();
}

std::size_t Envelope::keyLen(std::size_t index) const noexcept
{
    return _impl->keyLen(index);
}

unsigned char* Envelope::key(std::size_t index) const noexcept
{
    return _impl->key(index);
}

unsigned char* Envelope::addKey(std::size_t keyLen) noexcept
{
    return _impl->addKey(keyLen);
}

void Envelope::setDataPos(std::streambuf::pos_type pos) noexcept
{
    _impl->setDataPos(pos);
}

void Envelope::setFooterPos(std::streambuf::pos_type pos) noexcept
{
    _impl->setFooterPos(pos);
}

void Envelope::setKeyLen(std::size_t index, std::size_t keyLen) noexcept
{
    _impl->setKeyLen(index, keyLen);
}

std::streambuf::pos_type Envelope::dataPos() const noexcept
{
    return _impl->dataPos();
}

std::streambuf::pos_type Envelope::footerPos() const noexcept
{
    return _impl->footerPos();
}

void Envelope::EnvelopeImpl::reset() noexcept
{
    _iv.reset();
    _keys.clear();
    _dataPos = -1;
    _footerPos = -1;
}

std::size_t Envelope::EnvelopeImpl::ivLen() const noexcept
{
    return _iv._len;
}

unsigned char* Envelope::EnvelopeImpl::iv() const noexcept
{
    return _iv._data;
}

void Envelope::EnvelopeImpl::resetIv(std::size_t ivLen) noexcept
{
    _iv.reset(ivLen);
}

std::size_t Envelope::EnvelopeImpl::nbKeys() const noexcept
{
    return _keys.size();
}

std::size_t Envelope::EnvelopeImpl::keyLen(std::size_t index) const noexcept
{
    if (index < _keys.size()) {
        return _keys.at(index)._len;
    }
    return 0;
}

unsigned char* Envelope::EnvelopeImpl::key(std::size_t index) const noexcept
{
    if (index < _keys.size()) {
        return _keys.at(index)._data;
    }
    return nullptr;
}

unsigned char* Envelope::EnvelopeImpl::addKey(std::size_t keyLen) noexcept
{
    _keys.push_back(std::move(InternalBuffer(keyLen)));
    return _keys.back()._data;
}

void Envelope::EnvelopeImpl::setKeyLen(std::size_t index, std::size_t keyLen) noexcept
{
    if (index < _keys.size()) {
        _keys.at(index)._len = keyLen;
    }
}
