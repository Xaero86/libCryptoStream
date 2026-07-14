#ifndef SECURE_TYPE_H
#define SECURE_TYPE_H

#if defined(UNSECURE)
#define secure_zeromem(mem,size)
#define secure_lock(mem,size)
#define secure_unlock(mem,size)
#else
#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#define secure_zeromem(mem,size) do { RtlSecureZeroMemory (mem, size); } while (0)
#define secure_lock(mem,size) do { VirtualLock(mem,size); } while (0)
#define secure_unlock(mem,size) do { VirtualUnlock(mem,size); } while (0)
#else
#include <sys/mman.h>
#define secure_zeromem(mem,size) do { volatile char *burnm = (volatile char *)(mem); int burnc = size; while (burnc--) *burnm++ = 0; } while (0)
#define secure_lock(mem,size) do { mlock(mem,size); } while (0)
#define secure_unlock(mem,size) do { munlock(mem,size); } while (0)
#endif
#endif

#include <cstring>
#include <type_traits>

template <typename T>
struct secured_buffer final
{
    static_assert(std::is_scalar<T>::value, "Only scalar types allowed");
    
    // constructors
    constexpr secured_buffer() noexcept
        : _maxSize(0), _currentSize(0), _data(nullptr) {}
    constexpr explicit secured_buffer(std::nullptr_t) noexcept
        : secured_buffer() {}
    explicit secured_buffer(std::size_t maxSize) noexcept
        : secured_buffer() {
        if (maxSize > 0) {
            _maxSize = maxSize;
            _currentSize = 0;
            _data = new T[_maxSize];
            secure_lock(_data, _maxSize * sizeof(T));
        }
    }
    explicit secured_buffer(T *data, std::size_t maxSize) noexcept
        : secured_buffer() {
        if ((maxSize > 0) && (data != nullptr)) {
            _maxSize = maxSize;
            _currentSize = 0;
            _data = data;
            secure_lock(_data, _maxSize * sizeof(T));
        }
    }
    secured_buffer(secured_buffer&& src) noexcept
        : _maxSize(src._maxSize), _currentSize(src._currentSize), _data(src._data) {
        src._nullify();
    }
    secured_buffer(const secured_buffer&) = delete;

    // destructor
    virtual ~secured_buffer() {
        reset();
    }
    
    // operator =
    secured_buffer& operator=(secured_buffer&& src) noexcept {
        reset();
        _maxSize = src._maxSize;
        _currentSize = src._currentSize;
        _data = src._data;
        src._nullify();
        return *this;
    }
    secured_buffer& operator=(std::nullptr_t) noexcept {
        reset();
    }
    secured_buffer& operator=(const secured_buffer&) = delete;

    // release
    T* release() noexcept {
        T *data = _data;
        if ((_maxSize > 0) && (_data != nullptr)) {
            secure_unlock(_data, _maxSize * sizeof(T));
        }
        _nullify();
        return data;
    }
    
    // reset
    void reset() noexcept {
        if ((_maxSize > 0) && (_data != nullptr)) {
            secure_zeromem(_data, _maxSize * sizeof(T));
            secure_unlock(_data, _maxSize * sizeof(T));
            delete[] _data;
        }
        _nullify();
    }
    void reset(std::nullptr_t) noexcept {
        reset();
    }
    void reset(std::size_t maxSize) noexcept {
        reset();
        if (maxSize > 0) {
            _maxSize = maxSize;
            _data = new T[_maxSize];
            secure_lock(_data, _maxSize * sizeof(T));
        }
    }
    void reset(T *data, std::size_t maxSize) noexcept {
        reset();
        if ((maxSize > 0) && (data != nullptr)) {
            _maxSize = maxSize;
            _data = data;
            secure_lock(_data, _maxSize * sizeof(T));
        }
    }
    
    // swap
    void swap(secured_buffer& other) noexcept {
        if ((_data != nullptr) && (other._data != nullptr)) {
            std::size_t maxSize = other._maxSize;
            std::size_t currentSize = other._currentSize;
            T *data = other._data;
            other._maxSize = _maxSize;
            other._currentSize = _currentSize;
            other._data = _data;
            _maxSize = maxSize;
            _currentSize = currentSize;
            _data = data;
        } else if (_data != nullptr) {
            other._maxSize = _maxSize;
            other._currentSize = _currentSize;
            other._data = _data;
            _nullify();
        } else if (other._data != nullptr) {
            _maxSize = other._maxSize;
            _currentSize = other._currentSize;
            _data = other._data;
            other._nullify();
        }
    }
    
    // get
    std::size_t maxSize() const noexcept {
        return _maxSize;
    }
    std::size_t currentSize() const noexcept {
        return _currentSize;
    }
    
    T* get() const noexcept {
        return _data;
    }
    T* get(std::size_t i) const noexcept {
        return &_data[i];
    }
    T* getCurrent() const noexcept {
        return get(_currentSize);
    }

    // set
    bool setCurrentSize(std::size_t currentSize) noexcept {
        if (currentSize > _maxSize) {
            _currentSize = _maxSize;
            return false;
        } else {
            _currentSize = currentSize;
            return true;
        }
    }
    bool increaseCurrentSize(std::size_t incSize) noexcept {
        return setCurrentSize(_currentSize + incSize);
    }
    bool appendData(const T *data, std::size_t size) noexcept {
        if ((_data == nullptr) || (size == 0) || (size > _maxSize - _currentSize)) {
            return false;
        }
        memcpy(_data + _currentSize, data, size);
        _currentSize += size;
        return true;
    }
    
    // operator bool
    explicit operator bool() const noexcept {
        return _data != nullptr;
    }
    
    // operator []
    T& operator[](std::size_t i) const noexcept {
        return _data[i];
    }

    void zeroize() noexcept {
        if ((_maxSize > 0) && (_data != nullptr)) {
            secure_zeromem(_data, _maxSize * sizeof(T));
        }
    }
    
private:
    std::size_t _maxSize;
    std::size_t _currentSize;
    T* _data;
    
    void _nullify() {
        _maxSize = 0;
        _currentSize = 0;
        _data = nullptr;
    }
};

#endif // SECURE_TYPE_H
