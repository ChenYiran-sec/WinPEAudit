cmake_minimum_required(VERSION 3.20)
project(WinPEAudit VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "WinPEAudit targets Windows (x64) Win32 APIs.")
endif()

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "WinPEAudit must be built as a 64-bit (x64) target.")
endif()

option(WINPEAUDIT_BUILD_TESTS "Build harmless self-verification test fixtures" ON)

# Common compiler settings for both MSVC x64 and MinGW-w64 x64
add_library(winpeaudit_options INTERFACE)
target_compile_definitions(winpeaudit_options INTERFACE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
)

if(MSVC)
    target_compile_options(winpeaudit_options INTERFACE
        /W4
        /permissive-
        /utf-8
        /EHsc
    )
    target_compile_definitions(winpeaudit_options INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(winpeaudit_options INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -finput-charset=UTF-8
        -fexec-charset=UTF-8
    )
endif()

# Core reusable static library
add_library(winpeaudit_core STATIC
    src/common/format_utils.cpp
    src/common/json_writer.cpp
    src/pe/pe_image.cpp
    src/pe/pe_utils.cpp
    src/process/process_reader.cpp
    src/auditors/static_auditor.cpp
    src/auditors/module_auditor.cpp
    src/auditors/memory_auditor.cpp
    src/auditors/hook_auditor.cpp
    src/report/console_renderer.cpp
    src/report/markdown_renderer.cpp
)

target_include_directories(winpeaudit_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(winpeaudit_core PUBLIC
    winpeaudit_options
    psapi
)

# Main CLI executable
add_executable(winpeaudit
    src/main.cpp
)
target_link_libraries(winpeaudit PRIVATE winpeaudit_core)
if(MINGW)
    target_link_options(winpeaudit PRIVATE -static-libgcc -static-libstdc++ -municode)
endif()

# Harmless controlled end-to-end test fixtures
if(WINPEAUDIT_BUILD_TESTS)
    add_library(calc_plugin SHARED
        tests/fixtures/calc_plugin.cpp
    )
    target_link_libraries(calc_plugin PRIVATE winpeaudit_options)
    set_target_properties(calc_plugin PROPERTIES
        PREFIX ""
        OUTPUT_NAME "calc_plugin"
    )
    if(MINGW)
        target_link_options(calc_plugin PRIVATE -static-libgcc -static-libstdc++)
    endif()

    add_executable(fixture_clean
        tests/fixtures/fixture_clean.cpp
    )
    target_link_libraries(fixture_clean PRIVATE winpeaudit_options)
    if(MINGW)
        target_link_options(fixture_clean PRIVATE -static-libgcc -static-libstdc++)
    endif()

    add_executable(fixture_manual_map
        tests/fixtures/fixture_manual_map.cpp
    )
    target_link_libraries(fixture_manual_map PRIVATE winpeaudit_options)
    if(MINGW)
        target_link_options(fixture_manual_map PRIVATE -static-libgcc -static-libstdc++)
    endif()

    add_executable(fixture_hook_host
        tests/fixtures/fixture_hook_host.cpp
    )
    target_link_libraries(fixture_hook_host PRIVATE winpeaudit_options calc_plugin)
    if(MINGW)
        target_link_options(fixture_hook_host PRIVATE -static-libgcc -static-libstdc++)
    endif()

    add_executable(fixture_static_pe
        tests/fixtures/fixture_static_pe.cpp
    )
    target_link_libraries(fixture_static_pe PRIVATE winpeaudit_options)
    if(MINGW)
        target_link_options(fixture_static_pe PRIVATE -static-libgcc -static-libstdc++)
    endif()
endif()
