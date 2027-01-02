cmake_minimum_required(VERSION 3.22.1)
project(coval_rtc LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(FetchContent)

# 1. MbedTLS 4.3.0 (static, no tests/programs, enable DTLS-SRTP via user config header — zero upstream fork)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
add_compile_definitions(
    MBEDTLS_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/cmake/coval_mbedtls_config.h"
    TF_PSA_CRYPTO_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/cmake/coval_tf_psa_crypto_config.h"
)

FetchContent_Declare(
    mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.3.0/mbedtls-4.3.0.tar.bz2
    URL_HASH SHA256=1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18
)
FetchContent_MakeAvailable(mbedtls)

list(PREPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# 2. libopus 1.6.1 (static, 20ms In-band FEC audio)
set(OPUS_BUILD_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    opus
    URL https://github.com/xiph/opus/archive/refs/tags/v1.6.1.tar.gz
    URL_HASH SHA256=bf0b97ec7a65890b8db90ef94c4d6c18de12584c3085031953a10986f5917745
)
FetchContent_MakeAvailable(opus)

# 3. Upstream zero-fork libdatachannel (ICE libjuice + DTLS MbedTLS + PR-SCTP usrsctp)
set(USE_MBEDTLS ON CACHE BOOL "" FORCE)
set(USE_GNUTLS OFF CACHE BOOL "" FORCE)
set(USE_NICE OFF CACHE BOOL "" FORCE)
set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
set(NO_MEDIA ON CACHE BOOL "" FORCE)
set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
set(NO_TESTS ON CACHE BOOL "" FORCE)
set(PREFER_SYSTEM_LIB OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    libdatachannel
    GIT_REPOSITORY https://github.com/paullouisageneau/libdatachannel.git
    # Pinned to immutable commit SHA for upstream tag v0.25.0
    GIT_TAG af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc
)
FetchContent_MakeAvailable(libdatachannel)

add_library(coval_rtc SHARED
    coval_rtc_jni.cpp
    coval_opus_jni.cpp
)

target_include_directories(coval_rtc PRIVATE
    "${libdatachannel_SOURCE_DIR}/include"
    "${opus_SOURCE_DIR}/include"
)

if(TARGET tfpsacrypto)
    set(_coval_mbedcrypto_target tfpsacrypto)
else()
    set(_coval_mbedcrypto_target mbedcrypto)
endif()

target_link_libraries(coval_rtc PRIVATE
    datachannel-static
    opus
    mbedtls
    mbedx509
    ${_coval_mbedcrypto_target}
    android
    log
)

# Thread-independent zero-fork socket network binding hook:
# Rewrites all bind() calls inside datachannel-static / libjuice to __wrap_bind.
target_link_options(coval_rtc PRIVATE "-Wl,--wrap=bind")
