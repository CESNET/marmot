# marmot-mod-snmp: SNMPv2c polling of managed switches.

# The code of the plugin, apart from its entry. It needs no library of OpenWrt and no core
# function yet, so its tests run under qemu-user too (scripts/cross-test.sh).
add_library(marmot_snmp STATIC
    message.cc
    oid.cc
)
set_target_properties(marmot_snmp PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
# Includes are relative to plugins/ (snmp/oid.h) and to src/.
target_include_directories(marmot_snmp PUBLIC
    "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/plugins")
target_link_libraries(marmot_snmp PUBLIC marmot_defaults)

marmot_add_unit_tests(marmot_snmp_test
    TIMEOUT 60
    SOURCES
        message_test.cc
        oid_test.cc
    LIBRARIES
        marmot_snmp
)
