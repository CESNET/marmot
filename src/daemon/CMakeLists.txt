# marmotd's own logic on top of the core and the OpenWrt wrappers: serialization, persistence,
# configuration, the module manager and the ubus API.
add_library(marmot_daemon STATIC
    builtin_modules.cc
    config.cc
    jsonl.cc
    module_manager.cc
    persistence.cc
    serialize.cc
)
target_link_libraries(marmot_daemon
    PUBLIC marmot_openwrt marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_daemon_test
    SOURCES
        config_test.cc
        jsonl_test.cc
        module_manager_test.cc
        persistence_test.cc
        serialize_test.cc
    LIBRARIES
        marmot_daemon
        marmot_test_support
)
