# marmotd as a process: against a private ubusd, driven with the `ubus` command line tool.
find_program(UBUS_TOOL ubus REQUIRED)

add_executable(marmot_integration_test marmotd_test.cc http_helper_test.cc)
target_compile_definitions(marmot_integration_test PRIVATE
    MARMOTD_PATH="$<TARGET_FILE:marmotd>"
    UBUS_TOOL_PATH="${UBUS_TOOL}")
target_link_libraries(marmot_integration_test PRIVATE
    marmot_openwrt marmot_test_support marmot_warnings Catch2::Catch2WithMain)
add_dependencies(marmot_integration_test marmotd)
catch_discover_tests(marmot_integration_test DISCOVERY_MODE PRE_TEST)
