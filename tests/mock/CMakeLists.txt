# A stand-in for the ubus services of a router (netifd, odhcpd, dnsmasq, hostapd, rpcd iwinfo),
# driven by a scenario file. It is not installed. The integration test and a developer who runs
# marmotd on the host use it.
add_executable(marmot-mock-ubus marmot_mock_ubus.cc)
target_link_libraries(marmot-mock-ubus PRIVATE marmot_test_support marmot_openwrt marmot_defaults)
