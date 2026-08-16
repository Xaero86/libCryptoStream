#ifndef CRYPTO_STREAM_VERSION_H
#define CRYPTO_STREAM_VERSION_H

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later required"
#endif

#define CRYPTO_STREAM_VERSION_NUMBER 0x10000000L

#endif // CRYPTO_STREAM_VERSION_H
