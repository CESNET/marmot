# marmotd as a process: against a private ubusd, driven with the `ubus` command line tool.
find_program(UBUS_TOOL ubus REQUIRED)

add_executable(marmot_integration_test marmotd_test.cc http_helper_test.cc)
target_compile_definitions(marmot_integration_test PRIVATE
    MARMOTD_PATH="$<TARGET_FILE:marmotd>"
    MOCK_UBUS_PATH="$<TARGET_FILE:marmot-mock-ubus>"
    MOCK_SCENARIO_DIR="${PROJECT_SOURCE_DIR}/tests/mock/scenarios"
    UBUS_TOOL_PATH="${UBUS_TOOL}")
target_link_libraries(marmot_integration_test PRIVATE
    marmot_openwrt marmot_test_support marmot_warnings Catch2::Catch2WithMain)
add_dependencies(marmot_integration_test marmotd marmot-mock-ubus)
# The test of the flows plugin loaded into the daemon runs only when the plugin is built.
if(TARGET flows)
    target_compile_definitions(marmot_integration_test PRIVATE MARMOT_FLOWS_SO="$<TARGET_FILE:flows>")
    add_dependencies(marmot_integration_test flows)
endif()
# The same for the e-mail plugin, which adds a channel type to the notifier of the daemon.
if(TARGET email)
    target_compile_definitions(marmot_integration_test PRIVATE MARMOT_EMAIL_SO="$<TARGET_FILE:email>")
    add_dependencies(marmot_integration_test email)
endif()
# And for the SNMP plugin, whose section type must not be reported as unread.
if(TARGET snmp)
    target_compile_definitions(marmot_integration_test PRIVATE MARMOT_SNMP_SO="$<TARGET_FILE:snmp>")
    add_dependencies(marmot_integration_test snmp)
endif()
catch_discover_tests(marmot_integration_test DISCOVERY_MODE PRE_TEST)
