# marmotd's own logic on top of the core and the OpenWrt wrappers: serialization, persistence,
# configuration, the module manager, the ubus API and the daemon itself.
add_library(marmot_daemon STATIC
    api.cc
    builtin_modules.cc
    config.cc
    daemon.cc
    jsonl.cc
    log.cc
    module_manager.cc
    options.cc
    persistence.cc
    serialize.cc
    status.cc
    time_sync.cc
)
target_compile_definitions(marmot_daemon PRIVATE MARMOT_VERSION="${PROJECT_VERSION}")
target_link_libraries(marmot_daemon
    PUBLIC marmot_sinks marmot_openwrt marmot_core
    PRIVATE marmot_sources marmot_analyzers marmot_defaults)
# What plugins call is the core, the sinks and the OpenWrt wrappers, so only they are exported by
# marmotd. The daemon's own symbols stay hidden, which keeps the dynamic symbol table small.
set_target_properties(marmot_daemon PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

marmot_add_unit_tests(marmot_daemon_test
    SOURCES
        api_test.cc
        builtin_modules_test.cc
        config_test.cc
        jsonl_test.cc
        module_manager_test.cc
        options_test.cc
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

# marmotd links the core, the sinks and the OpenWrt wrappers completely and exports them
# (ENABLE_EXPORTS), so that the plugins, which link none of it, call the functions of the process
# that loads them.
add_executable(marmotd main.cc)
target_compile_definitions(marmotd PRIVATE MARMOT_VERSION="${PROJECT_VERSION}")
target_link_libraries(marmotd PRIVATE
    marmot_daemon marmot_defaults
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_sinks>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_openwrt>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,marmot_core>")
set_target_properties(marmotd PROPERTIES
    ENABLE_EXPORTS ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
install(TARGETS marmotd RUNTIME DESTINATION "${CMAKE_INSTALL_SBINDIR}")
# The init script, the configuration and the other files of files/ belong to the OpenWrt package,
# which installs them with the modes that its conffiles need.
