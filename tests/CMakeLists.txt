add_subdirectory(support)
add_subdirectory(mock)
add_subdirectory(scenarios)
add_subdirectory(plugins)
add_subdirectory(integration)

# The test of the dialogs of the LuCI views runs with node, and is left out without it.
find_program(MARMOT_NODE node)
if(MARMOT_NODE)
    set(luci_dir "${PROJECT_SOURCE_DIR}/luci-app-marmot")
    add_test(NAME luci_dialogs
        COMMAND "${MARMOT_NODE}" "${luci_dir}/tests/dialogs_test.js"
            "${luci_dir}/htdocs/luci-static/resources/view/marmot/devices.js")
    set_tests_properties(luci_dialogs PROPERTIES TIMEOUT 60)
else()
    message(STATUS "node not found, the test of the LuCI dialogs is skipped")
endif()
