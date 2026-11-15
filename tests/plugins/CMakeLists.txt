# The plugin loader, tested the way marmotd is built: the executable exports the core
# (ENABLE_EXPORTS) and links it and the sinks completely (WHOLE_ARCHIVE), so that the functions
# that only plugins use are in it. The plugins link none of the core and call the ones in the
# executable.
set(plugin_dir "${CMAKE_CURRENT_BINARY_DIR}/modules")
foreach(name good wrong_version no_entry)
    marmot_add_plugin(marmot_test_plugin_${name} SOURCES ${name}_plugin.cc NO_INSTALL)
    set_target_properties(marmot_test_plugin_${name} PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY "${plugin_dir}")
endforeach()
# The probe plugin includes the header of the event log from the root of the repository.
target_include_directories(marmot_test_plugin_good PRIVATE "${PROJECT_SOURCE_DIR}")

add_executable(marmot_plugin_host_test plugin_host_test.cc)
set_target_properties(marmot_plugin_host_test PROPERTIES ENABLE_EXPORTS ON)
target_compile_definitions(marmot_plugin_host_test PRIVATE MARMOT_TEST_PLUGIN_DIR="${plugin_dir}")
target_link_libraries(marmot_plugin_host_test PRIVATE
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_daemon>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_openwrt>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_core>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_sinks>"
    marmot_test_support marmot_warnings Catch2::Catch2WithMain)
add_dependencies(marmot_plugin_host_test
    marmot_test_plugin_good marmot_test_plugin_wrong_version marmot_test_plugin_no_entry)
catch_discover_tests(marmot_plugin_host_test DISCOVERY_MODE PRE_TEST)
