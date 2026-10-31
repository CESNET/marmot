# Regression test for the load order of plugins that use libunirec. The probes are test plugins
# that define their fields at run time (R1, R2) or link a generated field table (as an ipfixprobe
# plugin does, the flows plugin must not read it by mistake). The test loads them with dlopen()
# the way marmotd does.
enable_language(C)
find_program(UR_PROCESSOR ur_processor.sh REQUIRED)

set(probe_dir "${CMAKE_CURRENT_BINARY_DIR}/modules")
set(table_dir "${CMAKE_CURRENT_BINARY_DIR}/table")
file(MAKE_DIRECTORY "${table_dir}")
add_custom_command(
    OUTPUT "${table_dir}/fields.c" "${table_dir}/fields.h"
    COMMAND "${UR_PROCESSOR}" -i "${CMAKE_CURRENT_SOURCE_DIR}/table" -o "${table_dir}"
    DEPENDS table/table_fields.c
    COMMENT "Generating the UniRec field table of the probe"
    VERBATIM)

# A probe is a module without the entry of a plugin: the test calls its two functions.
function(marmot_add_probe name prefix)
    add_library(${name} MODULE probe.cc ../unirec.cc ${ARGN})
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        LIBRARY_OUTPUT_DIRECTORY "${probe_dir}")
    target_compile_definitions(${name} PRIVATE PROBE_PREFIX="${prefix}")
    target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/plugins")
    target_include_directories(${name} SYSTEM PRIVATE "${TRAP_INCLUDE_DIR}" "${UNIREC_INCLUDE_DIR}")
    target_link_libraries(${name} PRIVATE marmot_defaults "${UNIREC_LIBRARY}" "${TRAP_LIBRARY}")
endfunction()
marmot_add_probe(probe_r1 R1)
marmot_add_probe(probe_r2 R2)
# The generated table is C, which the C++ warnings of marmot_defaults do not suit.
add_library(probe_table_fields OBJECT "${table_dir}/fields.c")
set_target_properties(probe_table_fields PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(probe_table_fields SYSTEM PRIVATE "${UNIREC_INCLUDE_DIR}")
marmot_add_probe(probe_table G $<TARGET_OBJECTS:probe_table_fields>)

# Neither libunirec nor libtrap is linked, as in marmotd.
add_executable(marmot_flows_load_order_test load_order_test.cc)
target_compile_definitions(marmot_flows_load_order_test PRIVATE MARMOT_PROBE_DIR="${probe_dir}")
target_link_libraries(marmot_flows_load_order_test PRIVATE
    marmot_warnings Catch2::Catch2WithMain ${CMAKE_DL_LIBS})
add_dependencies(marmot_flows_load_order_test probe_r1 probe_r2 probe_table)
catch_discover_tests(marmot_flows_load_order_test DISCOVERY_MODE PRE_TEST)
