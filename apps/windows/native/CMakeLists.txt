cmake_minimum_required(VERSION 3.24)
project(CovalWindowsNativeCom LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}")

add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

add_library(Coval.ShellExt SHARED
    ../Coval.ShellExt/ShellThumbnailProvider.cpp
    ../Coval.ShellExt/Coval.ShellExt.def
)
target_link_libraries(Coval.ShellExt PRIVATE ole32 propsys shlwapi cldapi)

add_library(Coval.VirtualCamSource SHARED
    ../Coval.VirtualCamSource/VirtualCamMediaSource.h
    ../Coval.VirtualCamSource/VirtualCamRingHelpers.cpp
    ../Coval.VirtualCamSource/VirtualCamSource.cpp
    ../Coval.VirtualCamSource/Coval.VirtualCamSource.def
)
target_link_libraries(Coval.VirtualCamSource PRIVATE ole32 advapi32 cfgmgr32 mf mfplat mfuuid propsys shell32)

add_library(Coval.ScreenEnc SHARED
    ../Coval.ScreenEnc/DxgiCapture.h
    ../Coval.ScreenEnc/DxgiCapture.cpp
    ../Coval.ScreenEnc/ScreenEnc.cpp
    ../Coval.ScreenEnc/Coval.ScreenEnc.def
)
target_link_libraries(Coval.ScreenEnc PRIVATE ole32 gdi32 user32 d3d11 dxgi mfplat mfuuid wmcodecdspuuid)
