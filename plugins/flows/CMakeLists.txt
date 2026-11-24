# marmot-mod-flows: flows from ipfixprobe, read with libtrap as UniRec records.
find_library(TRAP_LIBRARY NAMES trap REQUIRED)
find_path(TRAP_INCLUDE_DIR libtrap/trap.h REQUIRED)
find_library(UNIREC_LIBRARY NAMES unirec REQUIRED)
find_path(UNIREC_INCLUDE_DIR unirec/unirec.h REQUIRED)

# The code of the plugin, apart from its entry. It calls core functions that marmotd exports, so
# only the unit tests link marmot_core into it.
add_library(marmot_flows STATIC
    blocklist.cc
    blocklist_config.cc
    blocklists.cc
    enrichment.cc
    flow_pump.cc
    flow_reader.cc
    flow_record.cc
    flow_stats.cc
    flows_module.cc
    locality.cc
    os_observers.cc
    scan_detector.cc
    stats_reply.cc
    unirec.cc
)
set_target_properties(marmot_flows PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
# Includes are relative to plugins/ (flows/unirec.h) and to src/.
target_include_directories(marmot_flows PUBLIC "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/plugins")
target_include_directories(marmot_flows SYSTEM PUBLIC "${TRAP_INCLUDE_DIR}" "${UNIREC_INCLUDE_DIR}")
# The 64-bit atomic counters of FlowReader are calls into libatomic on 32-bit MIPS, and the
# plugin is loaded without it unless it is linked here.
target_link_libraries(marmot_flows PUBLIC
    marmot_defaults "${UNIREC_LIBRARY}" "${TRAP_LIBRARY}" atomic)

if(NOT MARMOT_TARGET_TESTS_ONLY)
    marmot_add_plugin(flows SOURCES flows_plugin.cc)
    target_link_libraries(flows PRIVATE marmot_flows)

    # The script that sets up the profile of ipfixprobe, which the module runs.
    install(PROGRAMS files/usr/libexec/marmot-flows-profile DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}")
    # The whitelist of the DNS-SD text that the profile gives to the dnssd plugin.
    install(FILES files/usr/share/marmot/dnssd-txt.conf DESTINATION "${CMAKE_INSTALL_DATADIR}/marmot")
endif()

marmot_add_unit_tests(marmot_flows_test
    TIMEOUT 60
    SOURCES
        blocklist_config_test.cc
        blocklist_test.cc
        flow_reader_test.cc
        flow_record_test.cc
        flow_stats_test.cc
        os_observers_test.cc
        scan_detector_test.cc
        trap_reader_test.cc
        test_lsan.cc
        unirec_test.cc
    LIBRARIES
        marmot_flows
        marmot_core
)
if(MARMOT_BUILD_TESTS)
    # The whitelist that the profile gives to ipfixprobe, which the parser has to agree with.
    target_compile_definitions(marmot_flows_test PRIVATE
        MARMOT_DNSSD_TXT="${CMAKE_CURRENT_SOURCE_DIR}/files/usr/share/marmot/dnssd-txt.conf")
    add_subdirectory(load_order)
endif()

# The tests below need the loop, the Core or the test support, so they are for the host only. The
# ones above are free of them, so that they can run on the target (scripts/cross-test.sh).
if(MARMOT_TARGET_TESTS_ONLY)
    return()
endif()

marmot_add_unit_tests(marmot_flows_host_test
    TIMEOUT 60
    SOURCES
        blocklist_file_test.cc
        blocklists_test.cc
        enrichment_test.cc
        flow_pump_test.cc
        memory_test.cc
        flows_module_test.cc
        stats_reply_test.cc
        test_lsan.cc
    LIBRARIES
        marmot_flows
        marmot_test_support
)

if(MARMOT_BUILD_TESTS)
    # The replay test runs the ipfixprobe of the host on the PCAP files, it is left out without one.
    find_program(MARMOT_IPFIXPROBE ipfixprobe)
    if(MARMOT_IPFIXPROBE)
        target_sources(marmot_flows_host_test PRIVATE flow_capture.cc flow_replay_test.cc)
        # The tool that prints the observations of a capture, which the replay test runs once.
        add_executable(flows_observe tools/flows_observe.cc flow_capture.cc)
        target_link_libraries(flows_observe PRIVATE marmot_flows marmot_core)
        add_dependencies(marmot_flows_host_test flows_observe)
        target_compile_definitions(marmot_flows_host_test PRIVATE
            MARMOT_FLOWS_OBSERVE="$<TARGET_FILE:flows_observe>"
            MARMOT_IPFIXPROBE="${MARMOT_IPFIXPROBE}"
            MARMOT_PCAP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/pcap"
            MARMOT_DNSSD_TXT="${CMAKE_CURRENT_SOURCE_DIR}/files/usr/share/marmot/dnssd-txt.conf")
    else()
        message(STATUS "ipfixprobe not found, the replay test of the flows is skipped")
    endif()

    # The script runs against the uci of the host prefix, which is skipped when there is none.
    find_program(MARMOT_UCI_CLI uci)
    if(MARMOT_UCI_CLI)
        get_filename_component(uci_dir "${MARMOT_UCI_CLI}" DIRECTORY)
        add_test(NAME flows_profile_script
            COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/profile_test.sh"
                "${CMAKE_CURRENT_SOURCE_DIR}/files/usr/libexec/marmot-flows-profile" "${uci_dir}")
        set_tests_properties(flows_profile_script PROPERTIES TIMEOUT 60)
    else()
        message(STATUS "uci not found, the test of marmot-flows-profile is skipped")
    endif()
endif()
