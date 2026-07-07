#ifndef ENVELOPE_H
#define ENVELOPE_H

#include <memory>
#include <vector>
#include <streambuf>

class Envelope
{
public:
    explicit Envelope() : _dataPos(-1), _footerPos(-1) {}

    Envelope(const Envelope&) = delete;
    Envelope& operator=(const Envelope&) = delete;
    
    virtual void reset();
    
    std::size_t ivLen() const;
    unsigned char* iv() const;
    void resetIv(std::size_t ivLen);
    
    std::size_t nbKeys() const;
    std::size_t keyLen(std::size_t index) const;
    unsigned char* key(std::size_t index) const;
    unsigned char* addKey(std::size_t keyLen);
    void setKeyLen(std::size_t index, std::size_t keyLen);
    
    std::streambuf::pos_type dataPos() const    { return _dataPos; }
    std::streambuf::pos_type footerPos() const  { return _footerPos; }
    
    virtual bool read(std::streambuf *in) = 0;
    virtual bool writeHeader(std::streambuf *out) = 0;
    virtual bool writeFooter(std::streambuf *out) = 0;
    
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
        
        void reset() {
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

#endif // ENVELOPE_TOOL_H
