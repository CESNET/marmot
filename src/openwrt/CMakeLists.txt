# Thin RAII wrappers over libubox, ubus, uci and dlopen. The C libraries stay behind imported
# targets that are local to this directory, and the public headers include no C headers.
find_library(UBOX_LIBRARY NAMES ubox REQUIRED)
find_path(UBOX_INCLUDE_DIR libubox/uloop.h REQUIRED)
add_library(owrt_ubox UNKNOWN IMPORTED)
set_target_properties(owrt_ubox PROPERTIES
    IMPORTED_LOCATION "${UBOX_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UBOX_INCLUDE_DIR}")

add_library(marmot_openwrt STATIC
    uloop.cc
)
target_link_libraries(marmot_openwrt
    PUBLIC marmot_core
    PRIVATE marmot_defaults owrt_ubox)

marmot_add_unit_tests(marmot_openwrt_test
    SOURCES
        uloop_test.cc
    LIBRARIES
        marmot_openwrt
        marmot_test_support
)
