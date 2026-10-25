# Includes are relative to the repository root: #include "tests/support/...".
add_library(marmot_test_support STATIC
    manual_clock.cc
    manual_timer.cc
    private_ubusd.cc
    temp_dir.cc
)
target_include_directories(marmot_test_support PUBLIC "${PROJECT_SOURCE_DIR}")
target_link_libraries(marmot_test_support PUBLIC marmot_core)
target_link_libraries(marmot_test_support PRIVATE marmot_warnings)

# Tests that need a ubusd are skipped when there is none.
find_program(UBUSD_PROGRAM ubusd)
if(NOT UBUSD_PROGRAM)
    set(UBUSD_PROGRAM "")
endif()
target_compile_definitions(marmot_test_support PRIVATE MARMOT_UBUSD_PATH="${UBUSD_PROGRAM}")

marmot_add_unit_tests(marmot_test_support_test
    SOURCES
        manual_clock_test.cc
        manual_timer_test.cc
        private_ubusd_test.cc
        temp_dir_test.cc
    LIBRARIES
        marmot_test_support
)
