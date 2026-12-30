cmake_minimum_required(VERSION 3.16)
project(hh2spoofer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(IMGUI_DIR "${CMAKE_SOURCE_DIR}/vendor/imgui")

add_executable(hh2spoofer WIN32
    src/main.cpp
    src/gui.cpp
    src/spoofer.cpp
    src/cleaner.cpp
    src/hvloader.cpp
    src/resource.rc

    kdmapper/kdmapper.cpp
    kdmapper/intel_driver.cpp
    kdmapper/portable_executable.cpp
    kdmapper/service.cpp
    kdmapper/utils.cpp

    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
)

target_include_directories(hh2spoofer PRIVATE
    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends
    src
    ${CMAKE_SOURCE_DIR}/kdmapper
    ${CMAKE_SOURCE_DIR}/kdmapper/include
)

target_link_libraries(hh2spoofer PRIVATE
    d3d11
    dxgi
    d3dcompiler
    setupapi
    advapi32
    shell32
    shlwapi
    iphlpapi
    ole32
    uuid
    bcrypt
    cfgmgr32
    crypt32
    netapi32
    version
)

if(MSVC)
    target_link_options(hh2spoofer PRIVATE
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
endif()

target_compile_definitions(hh2spoofer PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    UNICODE
    _UNICODE
    KDLIBMODE
    DISABLE_OUTPUT
)
