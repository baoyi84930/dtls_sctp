cmake_minimum_required(VERSION 3.16)

project(dtls_sctp_perf_demo C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

include(CheckCSourceCompiles)

find_package(OpenSSL REQUIRED)

set(CMAKE_REQUIRED_INCLUDES ${OPENSSL_INCLUDE_DIR})
set(CMAKE_REQUIRED_LIBRARIES OpenSSL::SSL OpenSSL::Crypto)
check_c_source_compiles("
    #include <openssl/bio.h>
    int main(void) {
        BIO *bio = BIO_new_dgram_sctp(0, 0);
        (void)bio;
        return 0;
    }" OPENSSL_HAS_SCTP)

if (NOT OPENSSL_HAS_SCTP)
    message(FATAL_ERROR
        "The selected OpenSSL does not provide BIO_new_dgram_sctp(). "
        "Build OpenSSL with enable-sctp and pass -DOPENSSL_ROOT_DIR=<install-prefix>.")
endif ()

add_library(dtls_sctp_common STATIC
    src/common.c
)

target_include_directories(dtls_sctp_common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(dtls_sctp_common PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
)

add_executable(dtls_sctp_server
    src/server.c
)

target_link_libraries(dtls_sctp_server PRIVATE
    dtls_sctp_common
)

add_executable(dtls_sctp_client
    src/client.c
)

target_link_libraries(dtls_sctp_client PRIVATE
    dtls_sctp_common
)
