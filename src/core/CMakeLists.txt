# Plain C++ without OpenWrt dependencies, testable on any host.
add_library(marmot_core STATIC
    address.cc
    alert_type.cc
    clock.cc
    contract.cc
    timer.cc
)
target_include_directories(marmot_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(marmot_core PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_core_test
    SOURCES
        address_test.cc
        alert_type_test.cc
        capped_test.cc
        clock_test.cc
        event_bus_test.cc
        history_test.cc
        subject_test.cc
    LIBRARIES
        marmot_core
)
