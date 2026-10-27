# Analyzers: Logic over events that raises alerts. They link only the core.
add_library(marmot_analyzers STATIC
    inventory_rules.cc
)
target_link_libraries(marmot_analyzers
    PUBLIC marmot_core
    PRIVATE marmot_defaults)
