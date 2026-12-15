cmake_minimum_required(VERSION 3.28)
project(marmot VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Module scanning would put GCC-only flags into compile_commands.json.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE MinSizeRel CACHE STRING "Build type" FORCE)
endif()

set(tests_default ON)
if(CMAKE_CROSSCOMPILING)
    set(tests_default OFF)
endif()
option(MARMOT_BUILD_TESTS "Build the Catch2 tests" ${tests_default})
option(MARMOT_WERROR "Treat compiler warnings as errors" OFF)
# Only the plugin tests that need neither the loop nor ubus, for a cross build that runs them in
# qemu-user (scripts/cross-test.sh).
option(MARMOT_TARGET_TESTS_ONLY "Build only the plugin tests that are free of OpenWrt libraries" OFF)
option(MARMOT_MOD_FLOWS "Build the marmot-mod-flows plugin" ON)
option(MARMOT_MOD_SNMP "Build the marmot-mod-snmp plugin" ON)
option(MARMOT_MOD_EMAIL "Build the marmot-mod-email plugin" ON)

# For Marmot's targets only: Catch2 and test files need exceptions.
add_library(marmot_warnings INTERFACE)
target_compile_options(marmot_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Wcast-qual -Wconversion -Wdouble-promotion -Wformat=2
    -Wimplicit-fallthrough -Wmissing-declarations -Wnon-virtual-dtor -Wnull-dereference
    -Wold-style-cast -Woverloaded-virtual -Wshadow -Wsign-conversion -Wundef
    "$<$<CXX_COMPILER_ID:GNU>:-Wcast-align=strict;-Wduplicated-branches;-Wduplicated-cond>"
    $<$<CXX_COMPILER_ID:GNU>:-Wlogical-op>
    "$<$<CXX_COMPILER_ID:Clang>:-Wcast-align;-Wdocumentation;-Wdocumentation-unknown-command>"
    $<$<BOOL:${MARMOT_WERROR}>:-Werror>)
add_library(marmot_defaults INTERFACE)
target_link_libraries(marmot_defaults INTERFACE marmot_warnings)
target_compile_options(marmot_defaults INTERFACE -fno-exceptions)

if(MARMOT_BUILD_TESTS)
    enable_testing()
    include(FetchContent)
    FetchContent_Declare(Catch2
        URL https://github.com/catchorg/Catch2/archive/refs/tags/v3.16.1.tar.gz
        URL_HASH SHA256=d16bd1b8b2364918bd472cb216394acb93bde6784890df0d91bccfb3f28d777d
        SYSTEM EXCLUDE_FROM_ALL)
    FetchContent_MakeAvailable(Catch2)
    include("${catch2_SOURCE_DIR}/extras/Catch.cmake")
endif()

# One Catch2 executable per layer. Does nothing when tests are off. A TIMEOUT in seconds fails a
# test that hangs, which a test with a thread or a socket may do.
function(marmot_add_unit_tests name)
    cmake_parse_arguments(PARSE_ARGV 1 arg "" "TIMEOUT;LIBRARY_PATH" "SOURCES;LIBRARIES")
    if(MARMOT_BUILD_TESTS)
        add_executable(${name} ${arg_SOURCES})
        target_link_libraries(${name}
            PRIVATE ${arg_LIBRARIES} marmot_warnings Catch2::Catch2WithMain)
        set(properties)
        if(arg_TIMEOUT)
            list(APPEND properties TIMEOUT ${arg_TIMEOUT})
        endif()
        # For a test that loads a library at run time (libustream-ssl), which the loader finds
        # only on its library path.
        if(arg_LIBRARY_PATH)
            list(APPEND properties ENVIRONMENT "LD_LIBRARY_PATH=${arg_LIBRARY_PATH}")
        endif()
        if(properties)
            catch_discover_tests(${name} DISCOVERY_MODE PRE_TEST PROPERTIES ${properties})
        else()
            catch_discover_tests(${name} DISCOVERY_MODE PRE_TEST)
        endif()
    endif()
endfunction()

# A plugin: a shared library with modules in it, which marmotd loads from
# ${CMAKE_INSTALL_LIBDIR}/marmot/modules. It needs only the headers of src/. The functions of the
# core are in marmotd, which exports them, so the plugin links against none of them. Only
# marmot_plugin_entry() is exported by the plugin (see cmake/plugin.map).
function(marmot_add_plugin name)
    cmake_parse_arguments(PARSE_ARGV 1 arg "NO_INSTALL" "" "SOURCES")
    add_library(${name} MODULE ${arg_SOURCES})
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/src")
    target_link_libraries(${name} PRIVATE marmot_defaults)
    target_link_options(${name} PRIVATE
        "-Wl,--version-script=${PROJECT_SOURCE_DIR}/cmake/plugin.map")
    if(NOT arg_NO_INSTALL)
        install(TARGETS ${name} LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/marmot/modules")
    endif()
endfunction()

# The API docs: `cmake --build --preset dev --target docs`. The Doxyfile is the only configuration.
find_package(Doxygen QUIET)
if(DOXYGEN_FOUND)
    add_custom_target(docs
        COMMAND Doxygen::doxygen Doxyfile
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        COMMENT "Generating the API docs in build-docs/html"
        VERBATIM)
endif()

# Each layer links only the ones before it (unit tests may also use tests/support).
if(MARMOT_TARGET_TESTS_ONLY)
    add_subdirectory(src/core)
    add_subdirectory(plugins/flows)
    add_subdirectory(plugins/snmp)
else()
    add_subdirectory(src)
    add_subdirectory(plugins)
    if(MARMOT_BUILD_TESTS)
        add_subdirectory(tests)
    endif()
endif()
