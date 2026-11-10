# Sinks: syslog and the channel types, the webhooks among them.
add_library(marmot_sinks STATIC
    channel.cc
    notification.cc
    notifier.cc
    renderers.cc
    webhook_types.cc
)
target_link_libraries(marmot_sinks
    PUBLIC marmot_openwrt marmot_core
    PRIVATE marmot_defaults)

marmot_add_unit_tests(marmot_sinks_test
    SOURCES
        notification_test.cc
        notifier_http_test.cc
        notifier_test.cc
        renderers_test.cc
        webhook_types_test.cc
    LIBRARIES
        marmot_sinks
        marmot_test_support
        owrt_blobmsg_json
        owrt_ubox
)
