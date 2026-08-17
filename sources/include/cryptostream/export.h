#ifndef CRYPTO_STREAM_EXPORT_H
#define CRYPTO_STREAM_EXPORT_H

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later required"
#endif

#if defined(_WIN32)
    #ifdef CRYPTO_STREAM_BUILDING_DLL
        #define CRYPTO_STREAM_API __declspec(dllexport)
    #else
        #define CRYPTO_STREAM_API __declspec(dllimport)
    #endif
#elif defined(__GNUC__) || defined(__clang__)
    #define CRYPTO_STREAM_API __attribute__((visibility("default")))
#else
    #define CRYPTO_STREAM_API
#endif

#ifdef _MSC_VER

#define CRYPTO_STREAM_WARNING_PUSH \
    __pragma(warning(push))

#define CRYPTO_STREAM_WARNING_DISABLE_4251 \
    __pragma(warning(disable : 4251))

#define CRYPTO_STREAM_WARNING_POP \
    __pragma(warning(pop))

#else

#define CRYPTO_STREAM_WARNING_PUSH
#define CRYPTO_STREAM_WARNING_DISABLE_4251
#define CRYPTO_STREAM_WARNING_POP

#endif

#endif // CRYPTO_STREAM_EXPORT_H
