# ============================================================
# Répertoire de livraison
# ============================================================

set(CRYPTO_STREAM_DELIVERY_DIR
    "${CMAKE_SOURCE_DIR}/${DELIVERY_DIR}/libCryptoStream"
)

set(CRYPTO_STREAM_DELIVERY_INCLUDE_DIR
    "${CRYPTO_STREAM_DELIVERY_DIR}/include"
)

set(CRYPTO_STREAM_DELIVERY_LIB_DIR
    "${CRYPTO_STREAM_DELIVERY_DIR}/lib"
)

set(CRYPTO_STREAM_DELIVERY_BIN_DIR
    "${CRYPTO_STREAM_DELIVERY_DIR}/bin"
)


message(STATUS "")
message(STATUS "========================================")
message(STATUS "Tests")
message(STATUS "========================================")
message(STATUS "Delivery : ${CRYPTO_STREAM_DELIVERY_DIR}")
message(STATUS "Include  : ${CRYPTO_STREAM_DELIVERY_INCLUDE_DIR}")
message(STATUS "Lib      : ${CRYPTO_STREAM_DELIVERY_LIB_DIR}")
message(STATUS "Bin      : ${CRYPTO_STREAM_DELIVERY_BIN_DIR}")
message(STATUS "")


# ============================================================
# Bibliothèque déployée
# ============================================================

if(WIN32)

    set(CRYPTO_STREAM_IMPORT_LIBRARY
        "${CRYPTO_STREAM_DELIVERY_LIB_DIR}/${IMPORT_LIB_NAME}"
    )
    set(CRYPTO_STREAM_RUNTIME_LIBRARY
        "${CRYPTO_STREAM_DELIVERY_BIN_DIR}/${RUNTIME_LIB_NAME}"
    )

    if(NOT EXISTS "${CRYPTO_STREAM_IMPORT_LIBRARY}")

        message(FATAL_ERROR
            "Cannot find library : "
            "${CRYPTO_STREAM_IMPORT_LIBRARY}"
        )

    endif()


    if(NOT EXISTS "${CRYPTO_STREAM_RUNTIME_LIBRARY}")

        message(FATAL_ERROR
            "Cannot find library : "
            "${CRYPTO_STREAM_RUNTIME_LIBRARY}"
        )

    endif()

    add_library(cryptostream_delivery SHARED IMPORTED GLOBAL)

    set_target_properties(cryptostream_delivery PROPERTIES

        IMPORTED_IMPLIB
            "${CRYPTO_STREAM_IMPORT_LIBRARY}"

        IMPORTED_LOCATION
            "${CRYPTO_STREAM_RUNTIME_LIBRARY}"

        INTERFACE_INCLUDE_DIRECTORIES
            "${CRYPTO_STREAM_DELIVERY_INCLUDE_DIR}"
    )

else()

    # Linux

    set(CRYPTO_STREAM_SHARED_LIBRARY
        "${CRYPTO_STREAM_DELIVERY_LIB_DIR}/libcryptostream.so"
    )

    if(NOT EXISTS "${CRYPTO_STREAM_SHARED_LIBRARY}")

        message(FATAL_ERROR
            "Cannot find library : "
            "${CRYPTO_STREAM_SHARED_LIBRARY}"
        )

    endif()


    add_library(cryptostream_delivery SHARED IMPORTED GLOBAL)

    set_target_properties(cryptostream_delivery PROPERTIES

        IMPORTED_LOCATION
            "${CRYPTO_STREAM_SHARED_LIBRARY}"

        INTERFACE_INCLUDE_DIRECTORIES
            "${CRYPTO_STREAM_DELIVERY_INCLUDE_DIR}"
    )

endif()


# ------------------------------------------------------------
# OpenSSL
# ------------------------------------------------------------

find_package(OpenSSL REQUIRED COMPONENTS Crypto)


# ============================================================
# Function
# ============================================================

function(add_test TEST_NAME)

    add_executable(
        ${TEST_NAME}

        "${TEST_NAME}.cpp"
    )

    target_link_libraries(
        ${TEST_NAME}

        PRIVATE
            cryptostream_delivery
            OpenSSL::Crypto
    )

    install(
        TARGETS ${TEST_NAME}

        RUNTIME
            DESTINATION tests
    )

endfunction()


# ============================================================
# Tests
# ============================================================

file(GLOB MY_FILES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_LIST_DIR}/*.cpp"
)

foreach(FILE ${MY_FILES})
    get_filename_component(FILE_NAME "${FILE}" NAME_WE)
    add_test("${FILE_NAME}")
endforeach()
