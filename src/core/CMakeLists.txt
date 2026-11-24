# Plain C++ without OpenWrt dependencies, testable on any host.
add_library(marmot_core STATIC
    address.cc
    alert_manager.cc
    alert_type.cc
    clock.cc
    contract.cc
    core.cc
    inventory.cc
    module.cc
    option_reader.cc
    options.cc
    random_id.cc
    retry.cc
    series.cc
    timer.cc
    utf8.cc
)
target_include_directories(marmot_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(marmot_core PRIVATE marmot_defaults)

if(NOT MARMOT_TARGET_TESTS_ONLY)
    marmot_add_unit_tests(marmot_core_test
        SOURCES
            address_test.cc
            alert_manager_test.cc
            alert_type_test.cc
            capped_test.cc
            clock_test.cc
            core_test.cc
            event_bus_test.cc
            history_test.cc
            inventory_test.cc
            option_reader_test.cc
            options_test.cc
            random_id_test.cc
            retry_test.cc
            series_test.cc
            subject_test.cc
            utf8_test.cc
        LIBRARIES
            marmot_core
            marmot_test_support
    )
endif()
