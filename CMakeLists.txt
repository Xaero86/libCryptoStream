cmake_minimum_required(VERSION 3.20)

project(cryptostream
    VERSION 1.0.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY
        "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL"
    )
endif()

# ============================================================
# Options
# ============================================================

option(BUILD_TESTS
    "Build test executables"
    OFF
)


# ------------------------------------------------------------
# Build
# ------------------------------------------------------------

set(BUILD_OUTPUT_DIR
    "${CMAKE_BINARY_DIR}/output"
)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY
    "${BUILD_OUTPUT_DIR}/bin"
)

set(CMAKE_LIBRARY_OUTPUT_DIRECTORY
    "${BUILD_OUTPUT_DIR}/lib"
)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY
    "${BUILD_OUTPUT_DIR}/lib"
)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE
    "${BUILD_OUTPUT_DIR}/bin"
)

set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_RELEASE
    "${BUILD_OUTPUT_DIR}/lib"
)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_RELEASE
    "${BUILD_OUTPUT_DIR}/lib"
)


# ------------------------------------------------------------
# Library
# ------------------------------------------------------------

file(GLOB sources CONFIGURE_DEPENDS "sources/src/*.cpp")

add_library(cryptostream ${CRYPTOSTREAM_LIBRARY_TYPE}
    ${sources}
)


# ------------------------------------------------------------
# Include directories
# ------------------------------------------------------------

target_include_directories(cryptostream
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/sources/include
)


# ------------------------------------------------------------
# OpenSSL
# ------------------------------------------------------------

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

target_link_libraries(cryptostream
    PRIVATE
        OpenSSL::Crypto
)


# ------------------------------------------------------------
# Windows libraries
# ------------------------------------------------------------

if(WIN32)
    target_link_libraries(cryptostream
        PRIVATE
            ws2_32
)
endif()


# ------------------------------------------------------------
# Windows DLL exports
# ------------------------------------------------------------

if(WIN32)
    target_compile_definitions(cryptostream
        PRIVATE
            CRYPTO_STREAM_BUILDING_DLL
    )
endif()


# ------------------------------------------------------------
# Linux visibility
# ------------------------------------------------------------

if(UNIX AND NOT APPLE)
    target_compile_options(cryptostream
        PRIVATE
            $<$<CXX_COMPILER_ID:GNU,Clang>:-fvisibility=hidden>
    )
endif()

# ------------------------------------------------------------
# Delivery
# ------------------------------------------------------------

include(GNUInstallDirs)

install(
    TARGETS cryptostream
    RUNTIME DESTINATION libCryptoStream/bin
    LIBRARY DESTINATION libCryptoStream/lib
    ARCHIVE DESTINATION libCryptoStream/lib
)
if(MSVC)
    install(FILES
        "$<TARGET_PDB_FILE:cryptostream>"
        DESTINATION libCryptoStream/bin
        CONFIGURATIONS Debug RelWithDebInfo
    )
endif()

install(
    DIRECTORY sources/include/cryptostream/
    DESTINATION libCryptoStream/include/cryptostream/
)


# ------------------------------------------------------------
# Delivery
# ------------------------------------------------------------

if(BUILD_TESTS)
    add_subdirectory(sources/tests)
endif()