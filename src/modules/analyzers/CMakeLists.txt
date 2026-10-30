# Analyzers: Logic over events that raises alerts. They link only the core.
add_library(marmot_analyzers STATIC
    inventory_rules.cc
    link_rules.cc
    load_rules.cc
    open_alerts.cc
    option_reader.cc
    resource_rules.cc
    sustained.cc
)
target_link_libraries(marmot_analyzers
    PUBLIC marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_analyzers_test
    SOURCES
        option_reader_test.cc
        sustained_test.cc
    LIBRARIES
        marmot_analyzers
        marmot_test_support
)
