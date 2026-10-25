# marmotd's own logic on top of the core and the OpenWrt wrappers: serialization, persistence,
# configuration, the module manager, the ubus API and the daemon itself.
add_library(marmot_daemon STATIC
    api.cc
    builtin_modules.cc
    config.cc
    jsonl.cc
    module_manager.cc
    persistence.cc
    serialize.cc
    status.cc
    time_sync.cc
)
target_link_libraries(marmot_daemon
    PUBLIC marmot_openwrt marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_daemon_test
    SOURCES
        api_test.cc
        config_test.cc
        jsonl_test.cc
        module_manager_test.cc
        persistence_test.cc
        serialize_test.cc
        status_test.cc
        time_sync_test.cc
    LIBRARIES
        marmot_daemon
        marmot_test_support
        owrt_blobmsg_json
        owrt_ubox
        owrt_ubus
)

install(PROGRAMS "${PROJECT_SOURCE_DIR}/files/etc/hotplug.d/ntp/25-marmot"
    DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/hotplug.d/ntp")
