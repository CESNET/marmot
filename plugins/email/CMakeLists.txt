# marmot-mod-email: e-mail notifications, sent by the helper marmot-smtp.

# The code of the plugin. It needs only the headers of the core and of the OpenWrt layer, which
# marmotd exports, so the plugin links none of them. Only the tests and the helper do.
add_library(marmot_email STATIC
    address.cc
    base64.cc
    email_module.cc
    email_type.cc
    mime.cc
    smtp_request.cc
    smtp_session.cc
    smtp_timeouts.cc
)
set_target_properties(marmot_email PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
# Includes are relative to plugins/ (email/address.h) and to src/.
target_include_directories(marmot_email PUBLIC
    "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/plugins")
target_link_libraries(marmot_email PUBLIC marmot_defaults)

if(NOT MARMOT_TARGET_TESTS_ONLY)
    marmot_add_plugin(email SOURCES email_plugin.cc)
    target_link_libraries(email PRIVATE marmot_email)
endif()

# The connection of the helper. It is apart from the plugin, which has no use for libubox.
add_library(marmot_email_transport STATIC ustream_transport.cc)
target_link_libraries(marmot_email_transport
    PUBLIC marmot_email marmot_openwrt
    PRIVATE owrt_ubox)

# The helper runs in a process of its own, one for each message, so that the name lookup and the
# connect of the server never hold the loop of the daemon. marmotd starts it.
add_executable(marmot-smtp marmot_smtp.cc)
target_link_libraries(marmot-smtp PRIVATE marmot_email_transport marmot_email marmot_openwrt marmot_core)
install(TARGETS marmot-smtp RUNTIME DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}")

marmot_add_unit_tests(marmot_email_test
    SOURCES
        address_test.cc
        base64_test.cc
        email_module_test.cc
        email_type_test.cc
        mime_test.cc
        smtp_request_test.cc
        smtp_session_test.cc
        ustream_transport_test.cc
    LIBRARIES
        marmot_email
        marmot_email_transport
        marmot_sinks
        marmot_openwrt
        marmot_test_support
        owrt_ubox
)

# The test of the helper against a server that speaks SMTP, which is written in Python and needs the
# openssl tool for its certificates. It exists only where both are. The helper finds libustream-ssl
# on the library path, as the unit tests of Tls do.
if(MARMOT_BUILD_TESTS)
    find_program(MARMOT_PYTHON python3)
    find_program(MARMOT_OPENSSL openssl)
    if(MARMOT_PYTHON AND MARMOT_OPENSSL)
        get_filename_component(UCLIENT_LIBRARY_DIR "${UCLIENT_LIBRARY}" DIRECTORY)
        add_test(NAME smtp_interop
            COMMAND "${MARMOT_PYTHON}" -I "${CMAKE_CURRENT_SOURCE_DIR}/smtp_interop_test.py"
                    "$<TARGET_FILE:marmot-smtp>" "${MARMOT_OPENSSL}")
        set_tests_properties(smtp_interop PROPERTIES
            TIMEOUT 120
            ENVIRONMENT "LD_LIBRARY_PATH=${UCLIENT_LIBRARY_DIR}")
    else()
        message(STATUS "python3 or openssl not found, the interop test of the SMTP helper is skipped")
    endif()
endif()
