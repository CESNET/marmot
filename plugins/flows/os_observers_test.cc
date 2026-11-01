#include "flows/os_observers.h"

#include <cstdint>
#include <optional>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "flows/flow_record.h"

namespace marmot::flows {
namespace {

/// Returns a TCP flow that starts with a SYN of @p size bytes, with the TTL @p ttl.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the TTL and the size.
FlowRecord syn(bool v6, uint8_t ttl, uint16_t size) {
    FlowRecord flow;
    flow.src_ip = v6 ? IpAddr::parse("fe80::1").value_or(IpAddr{})
                     : IpAddr::parse("192.168.1.10").value_or(IpAddr{});
    flow.protocol = kTcp;
    flow.ip_ttl = ttl;
    flow.tcp_syn_size = size;
    return flow;
}

TEST_CASE("the SYN of a client is an observation only with the SYN, the TTL and TCP", "[os]") {
    CHECK(isTcpSynObservation(syn(false, 64, 60)));
    CHECK_FALSE(isTcpSynObservation(syn(false, 0, 60)));
    CHECK_FALSE(isTcpSynObservation(syn(false, 64, 0)));
    FlowRecord udp = syn(false, 64, 60);
    udp.protocol = kUdp;
    CHECK_FALSE(isTcpSynObservation(udp));
}

TEST_CASE("the size and the TTL of a SYN give the label", "[os]") {
    CHECK(tcpSynLabel(syn(false, 128, 52)) == "windows_like");
    CHECK(tcpSynLabel(syn(false, 64, 60)) == "linux_android_like");
    CHECK(tcpSynLabel(syn(false, 64, 64)) == "macos_ios_like");
    CHECK(tcpSynLabel(syn(true, 128, 72)) == "windows_like");
    CHECK(tcpSynLabel(syn(true, 64, 80)) == "linux_android_like");
    CHECK(tcpSynLabel(syn(true, 64, 84)) == "macos_ios_like");
}

TEST_CASE("the TTL is rounded up to the initial one", "[os]") {
    // A packet that passed a router has a smaller TTL than the one it started with.
    CHECK(tcpSynLabel(syn(false, 63, 60)) == "linux_android_like");
    CHECK(tcpSynLabel(syn(false, 1, 60)) == "linux_android_like");
    CHECK(tcpSynLabel(syn(false, 127, 52)) == "windows_like");
    CHECK(tcpSynLabel(syn(false, 65, 52)) == "windows_like");
    // 255 matches nothing, and neither does 128 with a size of another system.
    CHECK_FALSE(tcpSynLabel(syn(false, 255, 60)).has_value());
    CHECK_FALSE(tcpSynLabel(syn(false, 200, 52)).has_value());
    CHECK_FALSE(tcpSynLabel(syn(false, 128, 60)).has_value());
}

TEST_CASE("the family matters, an unknown size matches nothing", "[os]") {
    CHECK_FALSE(tcpSynLabel(syn(true, 64, 60)).has_value());
    CHECK_FALSE(tcpSynLabel(syn(false, 64, 80)).has_value());
    CHECK_FALSE(tcpSynLabel(syn(false, 64, 40)).has_value());
    CHECK_FALSE(tcpSynLabel(syn(false, 64, 1500)).has_value());
}

TEST_CASE("IP options can move a size onto another rule, a known limitation", "[os]") {
    // A Linux SYN of 60 bytes with 4 bytes of IPv4 options is 64 bytes, which is the size of
    // an Apple SYN. The size is the IP length and not the length of the TCP header.
    CHECK(tcpSynLabel(syn(false, 64, 60 + 4)) == "macos_ios_like");
}

TEST_CASE("a user agent gives the label of the first rule that matches", "[os]") {
    CHECK(httpAgentLabel("Microsoft NCSI") == "windows");
    CHECK(httpAgentLabel("Microsoft-CryptoAPI/10.0") == "windows");
    CHECK(httpAgentLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 "
                         "Firefox/159.0") == "windows");
    CHECK(httpAgentLabel("Debian APT-HTTP/1.3 (3.0.3)") == "linux");
    CHECK(httpAgentLabel("Debian APT-HTTP/1.3 (3.2.0) non-interactive") == "linux");
    CHECK(httpAgentLabel("NetworkManager/1.46.0") == "linux");
    CHECK(httpAgentLabel(
              "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0") == "linux");
    CHECK(
        httpAgentLabel("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/126") ==
        "android");
    CHECK(httpAgentLabel("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                         "Safari/605.1.15") == "macos");
}

TEST_CASE("an iPad that sends a desktop agent reads as macOS, a known limitation", "[os]") {
    // iPadOS Safari asks for the desktop site by default, and says Macintosh.
    CHECK(httpAgentLabel("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                         "(KHTML, like Gecko) Version/17.5 Safari/605.1.15") == "macos");
    CHECK_FALSE(httpAgentLabel("CaptiveNetworkSupport-355.60.2 wispr").has_value());
}

TEST_CASE("the order of the user agent rules settles the conflicts", "[os]") {
    // The probe of Android claims desktop Linux and has to come before the Linux token.
    CHECK(httpAgentLabel("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/60.0.3112.32 Safari/537.36") == "android");
    // An iPhone says that it is like Mac OS X and has to come before the macOS token.
    CHECK(httpAgentLabel("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
                         "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 "
                         "Safari/604.1") == "ios");
    CHECK(httpAgentLabel("Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X)") == "ios");
    CHECK(httpAgentLabel("iPod touch") == "ios");
}

TEST_CASE("other user agents match nothing and the match is case-sensitive", "[os]") {
    CHECK_FALSE(httpAgentLabel("curl/8.5.0").has_value());
    CHECK_FALSE(httpAgentLabel("").has_value());
    CHECK_FALSE(httpAgentLabel("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/124").has_value());
    CHECK_FALSE(httpAgentLabel("windows").has_value());
    CHECK_FALSE(httpAgentLabel("Microsoft Edge").has_value());
}

}  // namespace
}  // namespace marmot::flows
