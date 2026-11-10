# Thin RAII wrappers over libubox, ubus, uci and dlopen. The C libraries stay behind imported
# targets that are local to this directory, and the public headers include no C headers.
find_library(UBOX_LIBRARY NAMES ubox REQUIRED)
find_path(UBOX_INCLUDE_DIR libubox/uloop.h REQUIRED)
add_library(owrt_ubox UNKNOWN IMPORTED)
set_target_properties(owrt_ubox PROPERTIES
    IMPORTED_LOCATION "${UBOX_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UBOX_INCLUDE_DIR}")

# blobmsg_json turns blobmsg into JSON text and back, with json-c as the parser.
find_library(BLOBMSG_JSON_LIBRARY NAMES blobmsg_json REQUIRED)
find_library(JSON_C_LIBRARY NAMES json-c REQUIRED)
find_path(JSON_C_INCLUDE_DIR json-c/json.h REQUIRED)
add_library(owrt_blobmsg_json UNKNOWN IMPORTED)
set_target_properties(owrt_blobmsg_json PROPERTIES
    IMPORTED_LOCATION "${BLOBMSG_JSON_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UBOX_INCLUDE_DIR};${JSON_C_INCLUDE_DIR}"
    INTERFACE_LINK_LIBRARIES "owrt_ubox;${JSON_C_LIBRARY}")

find_library(UBUS_LIBRARY NAMES ubus REQUIRED)
find_path(UBUS_INCLUDE_DIR libubus.h REQUIRED)
add_library(owrt_ubus UNKNOWN IMPORTED)
set_target_properties(owrt_ubus PROPERTIES
    IMPORTED_LOCATION "${UBUS_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UBUS_INCLUDE_DIR}"
    INTERFACE_LINK_LIBRARIES owrt_ubox)

# The header of uclient includes libubox/ustream-ssl.h, which comes with ustream-ssl.
find_library(UCLIENT_LIBRARY NAMES uclient REQUIRED)
find_path(UCLIENT_INCLUDE_DIR libubox/uclient.h REQUIRED)
add_library(owrt_uclient UNKNOWN IMPORTED)
set_target_properties(owrt_uclient PROPERTIES
    IMPORTED_LOCATION "${UCLIENT_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UCLIENT_INCLUDE_DIR}"
    INTERFACE_LINK_LIBRARIES owrt_ubox)

find_library(UCI_LIBRARY NAMES uci REQUIRED)
find_path(UCI_INCLUDE_DIR uci.h REQUIRED)
add_library(owrt_uci UNKNOWN IMPORTED)
set_target_properties(owrt_uci PROPERTIES
    IMPORTED_LOCATION "${UCI_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UCI_INCLUDE_DIR}")

add_library(marmot_openwrt STATIC
    blob.cc
    child_process.cc
    file.cc
    dynamic_library.cc
    http_client.cc
    helper_process.cc
    http_helper.cc
    tls.cc
    uci.cc
    ubus.cc
    netlink.cc
    uloop.cc
)
target_link_libraries(marmot_openwrt
    PUBLIC marmot_core
    PRIVATE marmot_defaults owrt_ubox owrt_blobmsg_json owrt_ubus owrt_uci owrt_uclient
            ${CMAKE_DL_LIBS})

# libustream-ssl is loaded by libuclient with dlopen, which looks on the library path and not in
# the RUNPATH of the test. It is installed next to libuclient.
get_filename_component(UCLIENT_LIBRARY_DIR "${UCLIENT_LIBRARY}" DIRECTORY)

marmot_add_unit_tests(marmot_openwrt_test
    LIBRARY_PATH "${UCLIENT_LIBRARY_DIR}"
    SOURCES
        blob_test.cc
        child_process_test.cc
        dynamic_library_test.cc
        file_test.cc
        helper_process_test.cc
        http_client_test.cc
        tls_test.cc
        uci_test.cc
        netlink_test.cc
        ubus_test.cc
        uloop_test.cc
    LIBRARIES
        marmot_openwrt
        marmot_test_support
        owrt_blobmsg_json
        owrt_ubox
        owrt_ubus
)

# Tests of other layers that talk to ubus themselves (the one of the daemon's API) use these.
foreach(target owrt_ubox owrt_blobmsg_json owrt_ubus)
    set_target_properties(${target} PROPERTIES IMPORTED_GLOBAL TRUE)
endforeach()
