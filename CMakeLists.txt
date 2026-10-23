cmake_minimum_required(VERSION 3.28)
project(marmot VERSION 0.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Module scanning would put GCC-only flags into compile_commands.json.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE MinSizeRel CACHE STRING "Build type" FORCE)
endif()

option(MARMOT_WERROR "Treat compiler warnings as errors" OFF)
option(MARMOT_MOD_FLOWS "Build the marmot-mod-flows plugin" OFF)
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
    $<$<CXX_COMPILER_ID:Clang>:-Wcast-align>
    $<$<BOOL:${MARMOT_WERROR}>:-Werror>)
add_library(marmot_defaults INTERFACE)
target_link_libraries(marmot_defaults INTERFACE marmot_warnings)
target_compile_options(marmot_defaults INTERFACE -fno-exceptions)

# Each layer links only the ones before it.
add_subdirectory(src)
add_subdirectory(plugins)
