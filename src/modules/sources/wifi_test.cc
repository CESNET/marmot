#include "modules/sources/wifi.h"

#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "openwrt/blob.h"

namespace marmot {
namespace {

TEST_CASE("only the authorized stations of get_clients are read", "[wifi]") {
    // Rates are kbit/s times 100, as hostapd reports them.
    const auto reply = BlobBuilder::fromJson(R"({"freq":2412,"clients":{
        "02:5a:11:22:33:44":{"auth":true,"assoc":true,"authorized":true,
            "bytes":{"rx":10,"tx":20},"rate":{"rx":10000000,"tx":30000000},"signal":-55},
        "02:5a:11:22:33:55":{"authorized":false,"signal":-60,"rate":{"tx":100000}},
        "02:5a:11:22:33:66":{"authorized":true},
        "not a mac":{"authorized":true},
        "02:5a:11:22:33:77":{"signal":-40}}})");
    REQUIRE(reply.has_value());
    const std::vector<WifiClient> clients = parseClients(reply->view(), 100);
    REQUIRE(clients.size() == 2);
    CHECK(clients[0].mac.toString() == "02:5a:11:22:33:44");
    CHECK(clients[0].signal_dbm == -55);
    CHECK(clients[0].rate_kbps == 300000);
    // Without the data of the driver, signal and rate are 0.
    CHECK(clients[1].mac.toString() == "02:5a:11:22:33:66");
    CHECK(clients[1].signal_dbm == 0);
    CHECK(clients[1].rate_kbps == 0);

    // A reply without clients gives no stations.
    const auto none = BlobBuilder::fromJson(R"({"freq":2412})");
    REQUIRE(none.has_value());
    CHECK(parseClients(none->view(), 100).empty());
}

TEST_CASE("the list of stations stops at the limit", "[wifi]") {
    const auto reply = BlobBuilder::fromJson(R"({"clients":{
        "02:5a:11:22:33:44":{"authorized":true},"02:5a:11:22:33:45":{"authorized":true},
        "02:5a:11:22:33:46":{"authorized":true}}})");
    REQUIRE(reply.has_value());
    CHECK(parseClients(reply->view(), 2).size() == 2);
    CHECK(parseClients(reply->view(), 0).empty());
}

TEST_CASE("get_status gives the name, radio and channel", "[wifi]") {
    const auto reply = BlobBuilder::fromJson(
        R"({"status":"ENABLED","ssid":"marmot","phy":"phy0","freq":5180,"channel":36})");
    REQUIRE(reply.has_value());
    const WifiApStatus status = parseApStatus(reply->view());
    CHECK(status.ssid == "marmot");
    CHECK(status.phy == "phy0");
    CHECK(status.freq_mhz == 5180);
}

TEST_CASE("get_status with missing or wrong members stays empty", "[wifi]") {
    const auto reply = BlobBuilder::fromJson(R"({"ssid":5,"phy":true,"freq":-1})");
    REQUIRE(reply.has_value());
    const WifiApStatus status = parseApStatus(reply->view());
    CHECK(status.ssid.empty());
    CHECK(status.phy.empty());
    CHECK(status.freq_mhz == 0);
}

}  // namespace
}  // namespace marmot
