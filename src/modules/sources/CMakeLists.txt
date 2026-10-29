# Sources: netlink, ubus services and /proc.
add_library(marmot_sources STATIC
    dhcp.cc
    links.cc
    neighbors.cc
    system.cc
    traffic.cc
    wifi.cc
)
target_link_libraries(marmot_sources
    PUBLIC marmot_openwrt marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_sources_test
    SOURCES
        dhcp_test.cc
        links_test.cc
        neighbors_test.cc
        system_test.cc
        traffic_test.cc
        wifi_test.cc
    LIBRARIES
        marmot_sources
        marmot_test_support
        owrt_blobmsg_json
        owrt_ubox
        owrt_ubus
)
