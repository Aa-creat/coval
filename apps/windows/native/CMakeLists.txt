cmake_minimum_required(VERSION 3.24)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
project(CovalWindowsNativeCom LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>" CACHE STRING "" FORCE)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}")

include(FetchContent)

# 1. Pure C++ /MT zero-CLR COM & Media DLLs
add_library(Coval.ShellExt SHARED
    ../Coval.ShellExt/ShellThumbnailProvider.cpp
    ../Coval.ShellExt/Coval.ShellExt.def
)
target_compile_definitions(Coval.ShellExt PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(Coval.ShellExt PRIVATE ole32 propsys shlwapi cldapi)

add_library(Coval.VirtualCamSource SHARED
    ../Coval.VirtualCamSource/VirtualCamMediaSource.h
    ../Coval.VirtualCamSource/VirtualCamRingHelpers.cpp
    ../Coval.VirtualCamSource/VirtualCamSource.cpp
    ../Coval.VirtualCamSource/Coval.VirtualCamSource.def
)
target_compile_definitions(Coval.VirtualCamSource PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(Coval.VirtualCamSource PRIVATE ole32 advapi32 cfgmgr32 mf mfplat mfuuid propsys shell32)

add_library(Coval.ScreenEnc SHARED
    ../Coval.ScreenEnc/DxgiCapture.h
    ../Coval.ScreenEnc/DxgiCapture.cpp
    ../Coval.ScreenEnc/ScreenEnc.cpp
    ../Coval.ScreenEnc/Coval.ScreenEnc.def
)
target_compile_definitions(Coval.ScreenEnc PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(Coval.ScreenEnc PRIVATE ole32 gdi32 user32 d3d11 dxgi mfplat mfuuid wmcodecdspuuid)

# Pure C++ /MT thin GUI launcher (keeps root directory clean: Coval.exe + app/)
add_executable(Coval WIN32
    launcher/CovalLauncher.cpp
    launcher/CovalLauncher.rc
)
target_compile_definitions(Coval PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(Coval PRIVATE user32)

# 2. libopus 1.6.1 (shared opus.dll /MT, 48 kHz stereo 20ms In-band FEC, pinned SHA-256)
# Declared before MbedTLS so opus never inherits MbedTLS-only include dirs or user-config macros.
set(OPUS_BUILD_SHARED_LIBRARY ON CACHE BOOL "" FORCE)
set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_PKG_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_CMAKE_CONFIG_MODULE OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    opus
    URL https://github.com/xiph/opus/archive/refs/tags/v1.6.1.tar.gz
    URL_HASH SHA256=bf0b97ec7a65890b8db90ef94c4d6c18de12584c3085031953a10986f5917745
)
FetchContent_MakeAvailable(opus)

# 3. MbedTLS 4.3.0 (static /MT, DTLS-SRTP + Win32 CRITICAL_SECTION threading via MBEDTLS_THREADING_ALT, pinned SHA-256)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
include_directories("${CMAKE_CURRENT_SOURCE_DIR}/cmake")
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

# 4. Upstream zero-fork libdatachannel v0.25.0 (shared datachannel.dll: ICE libjuice + DTLS MbedTLS + PR-SCTP usrsctp)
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
    # Pinned to immutable commit SHA for upstream tag v0.25.0 (aligned with Android NDK build)
    GIT_TAG af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc
)
FetchContent_MakeAvailable(libdatachannel)

target_sources(datachannel PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/mbedtls_win32_threading.cpp"
)
