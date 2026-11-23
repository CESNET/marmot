# Analyzers: Logic over events that raises alerts. They link only the core.
add_library(marmot_analyzers STATIC
    device_gone_rule.cc
    device_moved_rule.cc
    device_traffic_rule.cc
    error_rate_rule.cc
    inventory_rules.cc
    ip_without_lease_rule.cc
    link_rules.cc
    load_rules.cc
    new_device_rule.cc
    new_open_port_rule.cc
    open_alerts.cc
    port_down_rule.cc
    port_text.cc
    resource_rules.cc
    rule.cc
    rule_module.cc
    speed_changed_rule.cc
    sustained.cc
    wan_down_rule.cc
    wan_saturated_rule.cc
    wifi_channel_overloaded_rule.cc
)
target_link_libraries(marmot_analyzers
    PUBLIC marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_analyzers_test
    SOURCES
        rule_module_test.cc
        sustained_test.cc
        utils_test.cc
    LIBRARIES
        marmot_analyzers
        marmot_test_support
)
