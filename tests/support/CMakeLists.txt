# Includes are relative to the repository root: #include "tests/support/...".
add_library(marmot_test_support STATIC
    manual_clock.cc
    http_test_server.cc
    manual_timer.cc
    notifying_ubus_object.cc
    deferred_ubus_object.cc
    private_ubusd.cc
    run_loop.cc
    temp_dir.cc
)
target_include_directories(marmot_test_support PUBLIC "${PROJECT_SOURCE_DIR}")
# Catch2 (without its main) for the helpers that check what they look up.
target_link_libraries(marmot_test_support PUBLIC marmot_core marmot_openwrt Catch2::Catch2)
target_link_libraries(marmot_test_support PRIVATE marmot_warnings owrt_ubus owrt_ubox)

# The tests run a private ubusd from the host prefix.
find_program(UBUSD_PROGRAM ubusd REQUIRED)
target_compile_definitions(marmot_test_support PRIVATE MARMOT_UBUSD_PATH="${UBUSD_PROGRAM}")

marmot_add_unit_tests(marmot_test_support_test
    SOURCES
        manual_clock_test.cc
        manual_timer_test.cc
        private_ubusd_test.cc
        run_loop_test.cc
        temp_dir_test.cc
    LIBRARIES
        marmot_test_support
)
