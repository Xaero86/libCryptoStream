# libCryptoStream

A C++ library providing stream-oriented access to selected cryptographic operations from OpenSSL's `libcrypto`.

The library provides:

* AES encryption and decryption
* RSA encryption and decryption
* Envelope encryption and decryption using OpenSSL EVP
* RSA key generation
* Key derivation
* C++ stream interfaces based on `std::istream` and `std::ostream`

## Interfaces

The library provides two complementary interfaces.

### Tools

The `*Tool` classes provide explicit operations between input and output streams.

For example:

```cpp
bool decrypt(std::ostream& out, std::istream& in) const noexcept;
```

The main tool classes are:

* `AesTool` — AES encryption and decryption
* `RsaTool` — RSA operations and key generation
* `EvpTool` — envelope encryption and decryption using OpenSSL EVP

This interface is useful when the input and output streams are explicitly controlled by the application.

### Streams

The `*stream` classes integrate cryptographic operations into the standard C++ stream interface.

They can be used in places where a standard stream is expected, allowing encryption and decryption to be performed through operations such as `read`, `write` and `operator<<`.

For example:

```cpp
oaesstream out(/* ... */);

out.write(data, size);
out << data;
```

Stream positioning is also supported where it is compatible with the selected cipher mode. In particular, CTR mode supports `seek` operations.

The main stream classes are:

* `aesstream` — AES encryption and decryption
* `evpstream` — envelope encryption and decryption

## Envelope

`EvpTool` and `evpstream` use an abstract `Envelope` interface to separate the cryptographic operations from the representation of the encrypted envelope.

An `Envelope` implementation is responsible for describing where the different parts of an encrypted message are located, such as:

* encrypted keys
* initialization vector (IV)
* encrypted data

This allows the cryptographic layer to operate independently of the actual envelope format.

### SimpleEnvelope

The library provides `SimpleEnvelope` as a basic implementation of the `Envelope` interface.

`SimpleEnvelope` defines a simple envelope layout that can be used by `EvpTool` and `evpstream` without requiring the application to implement its own `Envelope`.

Custom `Envelope` implementations can be provided when a different file or message format is required.

This makes it possible to use the EVP-based encryption layer with an existing application-specific envelope format without changing the underlying cryptographic code.

## Building

The project can be built either as part of the source tree or as a standalone library.

The `compile_library.sh` script builds the library and creates a distribution directory containing:

```text
<output>/
├── include/
│   └── ...
└── lib/
    └── ...
```

The generated library can be used by applications without exposing the implementation headers.

The public API uses the PImpl idiom where appropriate to keep implementation details hidden from library users.

The resulting library can be built as a shared library:

* `.so` on Linux and other Unix-like systems
* `.dll` on Windows

## Requirements

* C++17 or later
* OpenSSL 3.5 or later

## Design

The library is intended to provide a thin C++ interface around selected OpenSSL `libcrypto` functionality while integrating naturally with the standard library's stream abstractions.

The library does not implement cryptographic primitives itself. Cryptographic operations are delegated to OpenSSL, while libCryptoStream provides stream-oriented abstractions and envelope handling around them.

The two interfaces address different use cases:

| Interface                       | Purpose                                                                    |
| ------------------------------- | -------------------------------------------------------------------------- |
| `AesTool`, `RsaTool`, `EvpTool` | Explicit encryption/decryption operations between input and output streams |
| `AesStream`, `EvpStream`, ...   | Encryption/decryption through the standard C++ stream interface            |

The separation between cryptographic operations and envelope representation is intentional: the `Envelope` abstraction allows the format of an encrypted message to be changed independently from the underlying EVP-based encryption and decryption operations.

## Examples and Tests

The `test/` directory contains examples and tests demonstrating the different APIs.

The examples cover the tool-based interfaces as well as the stream interfaces and EVP envelope operations.

## Status

This library is intended to provide C++ stream-oriented access to selected OpenSSL cryptographic operations.



Requires OpenSSL 3.5 to be installed. On Windows, update the envToSource.sh file before running the build script or the test scripts.