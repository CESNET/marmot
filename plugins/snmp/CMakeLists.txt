# marmot-mod-snmp: SNMPv2c polling of managed switches.

# The code of the plugin, apart from its entry. The codec needs no library of OpenWrt, so its
# tests run under qemu-user too (scripts/cross-test.sh). The client calls the loop and the core
# that marmotd exports, so only the host tests link them.
add_library(marmot_snmp STATIC
    client.cc
    message.cc
    oid.cc
    poller.cc
    snapshot.cc
    snmp_module.cc
    targets.cc
)
set_target_properties(marmot_snmp PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
# Includes are relative to plugins/ (snmp/oid.h) and to src/.
target_include_directories(marmot_snmp PUBLIC
    "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/plugins")
target_link_libraries(marmot_snmp PUBLIC marmot_defaults)

if(NOT MARMOT_TARGET_TESTS_ONLY)
    marmot_add_plugin(snmp SOURCES snmp_plugin.cc)
    target_link_libraries(snmp PRIVATE marmot_snmp)
endif()

marmot_add_unit_tests(marmot_snmp_test
    TIMEOUT 60
    SOURCES
        message_test.cc
        oid_test.cc
    LIBRARIES
        marmot_snmp
)

# The tests below need the loop and the test support, so they are for the host only. The ones above
# are free of them, so that they can run on the target (scripts/cross-test.sh).
if(MARMOT_TARGET_TESTS_ONLY)
    return()
endif()

marmot_add_unit_tests(marmot_snmp_host_test
    TIMEOUT 60
    SOURCES
        client_test.cc
        fake_switch.cc
        poller_test.cc
        snapshot_test.cc
        snmp_module_test.cc
        targets_test.cc
        test_agent.cc
    LIBRARIES
        marmot_snmp
        marmot_test_support
)
