# Event sequences fed into a Core on manual time, with the expected events and alerts.
marmot_add_unit_tests(marmot_scenario_test
    SOURCES
        alert_scenarios.cc
        event_scenarios.cc
        inventory_scenarios.cc
        input_scenarios.cc
        link_rule_scenarios.cc
        load_rule_scenarios.cc
        resource_rule_scenarios.cc
        rule_scenarios.cc
    LIBRARIES
        marmot_core
        marmot_analyzers
        marmot_test_support
)
