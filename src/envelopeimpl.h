#ifndef ENVELOPE_IMPL_H
#define ENVELOPE_IMPL_H

#include <memory>
#include <vector>
#include <streambuf>

class Envelope::EnvelopeImpl
{
public:
    explicit EnvelopeImpl() noexcept : _dataPos(-1), _footerPos(-1) {}

    EnvelopeImpl(const EnvelopeImpl&) = delete;
    EnvelopeImpl& operator=(const EnvelopeImpl&) = delete;
    
    virtual void reset() noexcept;
    
    std::size_t ivLen() const noexcept;
    unsigned char* iv() const noexcept;
    void resetIv(std::size_t ivLen) noexcept;
    
    std::size_t nbKeys() const noexcept;
    std::size_t keyLen(std::size_t index) const noexcept;
    unsigned char* key(std::size_t index) const noexcept;
    unsigned char* addKey(std::size_t keyLen) noexcept;
    void setKeyLen(std::size_t index, std::size_t keyLen) noexcept;
    
    std::streambuf::pos_type dataPos() const noexcept           { return _dataPos; }
    void setDataPos(std::streambuf::pos_type pos) noexcept      { _dataPos = pos; }
    std::streambuf::pos_type footerPos() const noexcept         { return _footerPos; }
    void setFooterPos(std::streambuf::pos_type pos) noexcept    { _footerPos = pos; }
    
protected:
    std::streambuf::pos_type    _dataPos;
    std::streambuf::pos_type    _footerPos;
    
private:
    struct InternalBuffer final {
        explicit InternalBuffer()
            : _data(nullptr), _len(0) {}
        explicit InternalBuffer(std::size_t len)
            : _data(new unsigned char[len]), _len(len) {}
        virtual ~InternalBuffer() {
            delete[] _data;
        }
        InternalBuffer(const InternalBuffer&) = delete;
        InternalBuffer(InternalBuffer&& src) noexcept {
            _data = src._data;
            _len = src._len;
            src._data = nullptr;
            src._len = 0;
        }
        InternalBuffer& operator=(const InternalBuffer&) = delete;
        
        void reset() noexcept {
            delete[] _data;
            _data = nullptr;
            _len = 0;
        }
        void reset(std::size_t len) {
            delete[] _data;
            _data = new unsigned char[len];
            _len = len;
        }
        unsigned char *_data;
        std::size_t _len;
    };

    InternalBuffer              _iv;
    std::vector<InternalBuffer> _keys;
};

#endif // ENVELOPE_IMPL_H
