#include "modules/sources/wifi.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/notifying_ubus_object.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::milliseconds;
using std::chrono::seconds;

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

TEST_CASE("the survey gives the counters of the channel in use", "[wifi]") {
    const auto reply = BlobBuilder::fromJson(R"({"results":[
        {"mhz":2412,"noise":161,"active_time":1000,"busy_time":300,"busy_time_ext":0,
         "rx_time":100,"tx_time":50},
        {"mhz":2437,"active_time":2000,"busy_time":900}]})");
    REQUIRE(reply.has_value());
    const auto reading = parseSurvey(reply->view(), 2437);
    REQUIRE(reading.has_value());
    const WifiChannelTime channel = reading.value_or(WifiChannelTime{});
    CHECK(channel.active_ms == 2000);
    CHECK(channel.busy_ms == 900);
    CHECK_FALSE(parseSurvey(reply->view(), 5180).has_value());
}

TEST_CASE("an empty survey has no channel", "[wifi]") {
    const auto empty = BlobBuilder::fromJson(R"({"results":[]})");
    const auto none = BlobBuilder::fromJson(R"({})");
    REQUIRE(empty.has_value());
    REQUIRE(none.has_value());
    CHECK_FALSE(parseSurvey(empty->view(), 2412).has_value());
    CHECK_FALSE(parseSurvey(none->view(), 2412).has_value());
}

TEST_CASE("the busy share is the busy time of the active time between two readings", "[wifi]") {
    const WifiChannelTime before{.active_ms = 1000, .busy_ms = 100};
    CHECK(busyPercent(before, {.active_ms = 3000, .busy_ms = 1100}).value_or(-1) == 50.0);
    CHECK(busyPercent(before, {.active_ms = 2000, .busy_ms = 100}).value_or(-1) == 0.0);
    // More busy than active time cannot be, it is cut.
    CHECK(busyPercent(before, {.active_ms = 1100, .busy_ms = 500}).value_or(-1) == 100.0);
    // The radio did not listen, or a counter went back.
    CHECK_FALSE(busyPercent(before, {.active_ms = 1000, .busy_ms = 100}).has_value());
    CHECK_FALSE(busyPercent(before, {.active_ms = 500, .busy_ms = 100}).has_value());
    CHECK_FALSE(busyPercent(before, {.active_ms = 2000, .busy_ms = 50}).has_value());
}

/// The station of the tests.
const MacAddr kStation = MacAddr::parse("02:5a:11:22:33:44").value_or(MacAddr{});

/// The reply of get_clients with the station of the tests, authorized, at -55 dBm and 300 Mbit/s.
constexpr const char* kStationJson = R"({"freq":2412,"clients":{"02:5a:11:22:33:44":{
    "authorized":true,"rate":{"rx":1,"tx":30000000},"signal":-55}}})";

/// The reply of get_clients without stations.
constexpr const char* kNoClients = R"({"freq":2412,"clients":{}})";

/// How long hostapd has to answer in the tests.
constexpr milliseconds kTestTimeout{200};

/// Lets the loop run a little, for what does not happen or has no sign to wait for, such as an
/// object that the subscriber has not heard of yet.
void settle() { test::runFor(milliseconds{100}); }

/// A hostapd object of the bus: it answers get_status and get_clients with what the test sets, and
/// sends notifications.
struct FakeAp {
    /// Registers the object @p object on @p connection.
    FakeAp(UbusConnection& connection, const std::string& object) {
        std::vector<UbusObject::Method> methods;
        methods.push_back({"get_status", [this](const BlobView&, BlobBuilder& reply) {
                               ++status_calls;
                               if (fail_status) {
                                   return UbusStatus::kUnknownError;
                               }
                               reply = BlobBuilder::fromJson(status_json).value_or(BlobBuilder());
                               return UbusStatus::kOk;
                           }});
        methods.push_back({"get_clients", [this](const BlobView&, BlobBuilder& reply) {
                               ++clients_calls;
                               if (fail_clients) {
                                   return UbusStatus::kUnknownError;
                               }
                               reply = BlobBuilder::fromJson(clients_json).value_or(BlobBuilder());
                               return UbusStatus::kOk;
                           }});
        object_ = test::NotifyingUbusObject::add(connection, object, std::move(methods))
                      .value_or(nullptr);
        REQUIRE(object_ != nullptr);
    }

    /// Sends the notification @p type about the station @p mac.
    void notify(const char* type, const std::string& mac = "02:5a:11:22:33:44") const {
        BlobBuilder data;
        data.addString("address", mac);
        data.addString("ifname", "phy0-ap0");
        object_->notify(type, data);
    }

    std::string status_json = R"({"ssid":"marmot","phy":"phy0","freq":2412})";  ///< get_status.
    std::string clients_json = kNoClients;                                      ///< get_clients.
    bool fail_status = false;   ///< get_status fails.
    bool fail_clients = false;  ///< get_clients fails.
    int status_calls = 0;       ///< How often get_status was called.
    int clients_calls = 0;      ///< How often get_clients was called.

  private:
    std::unique_ptr<test::NotifyingUbusObject> object_;  ///< The object on the bus.
};

/// A private ubusd with fake hostapd objects and a running source on manual time.
struct Env {
    /// Starts everything, or fails the test.
    explicit Env(Duration call_timeout = WifiSource::kCallTimeout)
        : loop(Uloop::create().value()),
          ubusd(test::PrivateUbusd::start().value()),
          server(UbusConnection::connect(ubusd->socketPath()).value()),
          client(UbusConnection::connect(ubusd->socketPath()).value()),
          clock(test::ManualClock::MonotonicTime{hours{1}},
                test::ManualClock::WallTime{seconds{1'000'000}}),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}},
          source(*client, call_timeout) {
        core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {"phy0-ap0", "phy1-ap0"}});
        radio_sub = core.bus.subscribe<RadioSample>(
            [this](const RadioSample& sample) { radio_samples.push_back(sample); });
    }

    /// Adds the object `hostapd.<netdev>` on the radio @p phy.
    FakeAp& addAp(const std::string& netdev, const std::string& phy = "phy0") {
        auto& ap = aps[netdev];
        ap = std::make_unique<FakeAp>(*server, "hostapd." + netdev);
        ap->status_json = R"({"ssid":"marmot","phy":")" + phy + R"(","freq":2412})";
        return *ap;
    }

    /// Adds the object `iwinfo` of rpcd, which answers `survey` with survey_json.
    void addIwinfo() {
        std::vector<UbusObject::Method> methods;
        methods.push_back({"survey", [this](const BlobView&, BlobBuilder& reply) {
                               ++survey_calls;
                               if (survey_status != UbusStatus::kOk) {
                                   return survey_status;
                               }
                               reply = BlobBuilder::fromJson(survey_json).value_or(BlobBuilder());
                               return UbusStatus::kOk;
                           }});
        iwinfo =
            test::NotifyingUbusObject::add(*server, "iwinfo", std::move(methods)).value_or(nullptr);
        REQUIRE(iwinfo != nullptr);
    }

    /// Makes the survey say that the channel @p freq listened for @p active ms and was busy for
    /// @p busy ms in all.
    void survey(uint32_t freq, uint64_t active, uint64_t busy) {
        survey_json = R"({"results":[{"mhz":)" + std::to_string(freq) + R"(,"active_time":)" +
                      std::to_string(active) + R"(,"busy_time":)" + std::to_string(busy) + "}]}";
    }

    /// Polls, and waits until iwinfo was asked @p total times in all and the answer was handled.
    void pollSurvey(int total) {
        poll();
        Env::await([&] { return survey_calls == total; });
        settle();
    }

    /// Starts the source, which polls at once.
    void start() { REQUIRE(source.start(context).has_value()); }

    /// Starts the source and waits until it has the replies of the first poll.
    void startAndWait() {
        const std::optional<TimePoint> before = source.status().last_data;
        start();
        awaitData(before);
    }

    /// Waits until a reply of get_clients was handled after the time @p before.
    void awaitData(std::optional<TimePoint> before) const {
        REQUIRE(test::runUntil([&] { return source.status().last_data != before; }));
    }

    /// Runs one poll interval on the manual clock and waits for the replies.
    void poll() {
        const std::optional<TimePoint> before = source.status().last_data;
        timers.advance(WifiSource::kPollInterval);
        awaitData(before);
    }

    /// Waits until @p condition holds.
    static void await(const std::function<bool()>& condition) {
        REQUIRE(test::runUntil(condition));
    }

    /// Returns the Wi-Fi association of the station, if it has one.
    std::optional<WifiStation> wifi() const {
        const Device* device = core.inventory.device(kStation);
        return device == nullptr ? std::nullopt : device->wifi;
    }

    /// Stops the source and removes the objects, then lets the loop deliver what that queued.
    void finish() {
        source.stop();
        aps.clear();
        iwinfo.reset();
        test::settleUbus();
    }

    /// Returns a counter of the source.
    uint64_t counter(const std::string& name) const {
        const auto counters = source.status().counters;
        const auto found = counters.find(name);
        return found == counters.end() ? 0 : found->second;
    }

    std::unique_ptr<Uloop> loop;                         ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;           ///< The bus.
    std::unique_ptr<UbusConnection> server;              ///< Serves the fake objects.
    std::unique_ptr<UbusConnection> client;              ///< Listens and asks.
    test::ManualClock clock;                             ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};              ///< Timers of the Core and the source.
    Core core;                                           ///< Receives the observations.
    Context context;                                     ///< What the source runs with.
    WifiSource source;                                   ///< Under test.
    std::map<std::string, std::unique_ptr<FakeAp>> aps;  ///< The fake objects, by netdev.
    std::unique_ptr<test::NotifyingUbusObject> iwinfo;   ///< The fake rpcd object.
    std::string survey_json;                             ///< The reply of survey.
    UbusStatus survey_status = UbusStatus::kOk;          ///< How survey ends.
    int survey_calls = 0;                                ///< How often survey was called.
    std::vector<RadioSample> radio_samples;              ///< What the source published.
    Subscription radio_sub;                              ///< Collects the samples.
};

TEST_CASE("an authorized station is reported with the name, signal and rate", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();

    REQUIRE(env.wifi().has_value());
    const WifiStation station = env.wifi().value_or(WifiStation{});
    CHECK(station.ap_iface == "phy0-ap0");
    CHECK(station.ssid == "marmot");
    CHECK(station.signal_dbm == -55);
    CHECK(station.rate_kbps == 300000);
    CHECK(env.counter("objects") == 1);
    CHECK(env.counter("stations") == 1);
    env.finish();
}

TEST_CASE("a station that is not in the next poll is gone", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();
    REQUIRE(env.wifi().has_value());

    ap.clients_json = kNoClients;
    env.poll();
    CHECK_FALSE(env.wifi().has_value());
    CHECK(env.counter("stations") == 0);
    CHECK(env.core.inventory.device(kStation) != nullptr);
    env.finish();
}

TEST_CASE("an access point appears late and goes away with its stations", "[wifi]") {
    Env env;
    env.start();
    CHECK(env.counter("objects") == 0);

    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    settle();
    env.poll();
    CHECK(env.counter("objects") == 1);
    REQUIRE(env.wifi().has_value());

    env.aps.clear();
    settle();
    env.timers.advance(WifiSource::kPollInterval);
    CHECK(env.counter("objects") == 0);
    CHECK_FALSE(env.wifi().has_value());

    // hostapd restarts and the station comes back.
    FakeAp& again = env.addAp("phy0-ap0");
    again.clients_json = kStationJson;
    settle();
    env.timers.advance(WifiSource::kPollInterval);
    Env::await([&] { return env.wifi().has_value(); });
    env.finish();
}

TEST_CASE("a station that roamed is not touched by the access point it left", "[wifi]") {
    Env env;
    FakeAp& first = env.addAp("phy0-ap0");
    FakeAp& second = env.addAp("phy1-ap0", "phy1");
    second.clients_json = kStationJson;
    env.start();
    Env::await([&] { return env.wifi().has_value(); });
    Env::await([&] { return first.clients_calls == 1; });
    settle();
    CHECK(env.wifi().value_or(WifiStation{}).ap_iface == "phy1-ap0");

    // The objects are asked in order, so the new access point reports before the old one.
    first.clients_json = kStationJson;
    second.clients_json = kNoClients;
    env.timers.advance(WifiSource::kPollInterval);
    Env::await([&] { return first.clients_calls == 2 && second.clients_calls == 2; });
    settle();
    REQUIRE(env.wifi().has_value());
    CHECK(env.wifi().value_or(WifiStation{}).ap_iface == "phy0-ap0");
    CHECK(env.counter("stations") == 1);

    // A late disassoc of the old access point changes nothing either.
    second.notify("disassoc");
    Env::await([&] { return env.counter("notifications") == 1; });
    CHECK(env.wifi().has_value());
    env.finish();
}

TEST_CASE("a disassoc or a deauth makes the station gone at once", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();

    uint64_t sent = 0;
    for (const char* type : {"disassoc", "deauth", "local-deauth", "inactive-deauth"}) {
        INFO(type);
        // The next poll reports the station again.
        env.poll();
        REQUIRE(env.wifi().has_value());
        ap.notify(type);
        ++sent;
        Env::await([&] { return !env.wifi().has_value(); });
        CHECK(env.counter("stations") == 0);
        CHECK(env.counter("notifications") == sent);
    }
    env.finish();
}

TEST_CASE("a notification without an address or of another kind changes nothing", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();

    ap.notify("probe");
    ap.notify("assoc");
    ap.notify("disassoc", "nonsense");
    Env::await([&] { return env.counter("notifications") == 1; });
    settle();
    CHECK(env.wifi().has_value());
    CHECK(env.counter("notifications") == 1);
    env.finish();
}

TEST_CASE("a sta-authorized makes a poll follow a second later, once", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    env.startAndWait();
    CHECK(ap.clients_calls == 1);

    ap.clients_json = kStationJson;
    ap.notify("sta-authorized");
    ap.notify("sta-authorized");
    Env::await([&] { return env.counter("notifications") == 2; });
    CHECK(ap.clients_calls == 1);
    env.timers.advance(WifiSource::kAuthorizedDelay);
    Env::await([&] { return env.wifi().has_value(); });
    CHECK(ap.clients_calls == 2);

    env.timers.advance(WifiSource::kAuthorizedDelay);
    settle();
    CHECK(ap.clients_calls == 2);
    env.finish();
}

TEST_CASE("a sta-authorized does not move the regular poll", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    env.startAndWait();

    env.timers.advance(seconds{5});
    ap.notify("sta-authorized");
    Env::await([&] { return env.counter("notifications") == 1; });
    const std::optional<TimePoint> before = env.source.status().last_data;
    env.timers.advance(WifiSource::kAuthorizedDelay);
    env.awaitData(before);
    CHECK(ap.clients_calls == 2);

    // The regular poll comes 10 seconds after the start, not after the notification.
    env.timers.advance(seconds{4});
    Env::await([&] { return ap.clients_calls == 3; });
    env.finish();
}

TEST_CASE("a failing call is counted and the stations stay", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();

    ap.fail_clients = true;
    env.timers.advance(WifiSource::kPollInterval);
    Env::await([&] { return env.counter("call_failures") == 1; });
    CHECK(env.wifi().has_value());
    CHECK(env.counter("stations") == 1);

    // A failing get_status stops the poll of the object there.
    ap.fail_status = true;
    const int clients_before = ap.clients_calls;
    env.timers.advance(WifiSource::kPollInterval);
    Env::await([&] { return env.counter("call_failures") == 2; });
    CHECK(ap.clients_calls == clients_before);
    CHECK(env.wifi().has_value());

    // The next poll asks again.
    ap.fail_clients = false;
    ap.fail_status = false;
    env.poll();
    CHECK(env.counter("call_failures") == 2);
    env.finish();
}

TEST_CASE("an unanswered call is a failure after the timeout and is asked again", "[wifi]") {
    Env env(kTestTimeout);
    auto silent = test::DeferredUbusObject::add(
        *env.server, "hostapd.phy0-ap0", std::vector<std::string>{"get_status", "get_clients"});
    REQUIRE(silent.has_value());
    env.start();
    // The status is answered, the clients are not.
    Env::await([&] { return (*silent)->pending() == 1; });
    (*silent)->complete(BlobBuilder::fromJson(R"({"ssid":"marmot","phy":"phy0"})").value());
    Env::await([&] { return (*silent)->pending() == 1; });
    CHECK(env.counter("call_failures") == 0);
    Env::await([&] { return env.counter("call_failures") == 1; });

    // The call of the next poll is not blocked by the one that timed out.
    env.timers.advance(WifiSource::kPollInterval);
    Env::await([&] { return (*silent)->pending() == 2; });
    env.source.stop();
    silent->reset();
    test::settleUbus();
}

TEST_CASE("stopping the source cancels the calls in flight", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.startAndWait();
    REQUIRE(env.wifi().has_value());

    // The calls of the second poll, with the survey, are on their way when the source stops.
    env.timers.advance(WifiSource::kPollInterval);
    env.source.stop();
    settle();
    CHECK(env.source.status().state == ModuleState::kStopped);
    CHECK(env.counter("call_failures") == 0);
    CHECK(env.counter("objects") == 0);
    CHECK_FALSE(env.wifi().has_value());
    CHECK(ap.clients_calls == 1);
    CHECK(env.source.seriesIds().empty());

    // The clock moves on, so that a new reply is told from the old one.
    env.timers.advance(seconds{1});
    env.startAndWait();
    CHECK(env.wifi().has_value());
    env.finish();
}

TEST_CASE("stopping the source forgets the associations", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    ap.clients_json = kStationJson;
    env.startAndWait();
    REQUIRE(env.wifi().has_value());
    env.finish();
    CHECK_FALSE(env.wifi().has_value());
    CHECK(env.source.status().state == ModuleState::kStopped);
}

/// Returns the latest value of the series @p id of the source, or -1 if it has none.
double latest(const WifiSource& source, const std::string& id) {
    const Series* series = source.series(id);
    if (series == nullptr) {
        return -1;
    }
    return series->last().value_or(Series::Sample{.time = {}, .value = -1}).value;
}

TEST_CASE("the channel load is the busy share between two polls", "[wifi]") {
    Env env;
    env.addAp("phy0-ap0");
    env.addAp("phy0-ap1");
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.startAndWait();
    // The first poll learns the channel, the survey follows with the second.
    CHECK(env.survey_calls == 0);
    CHECK(env.source.seriesIds().empty());

    // Two access points are one radio, and the first reading has nothing to compare with.
    env.pollSurvey(1);
    CHECK(env.source.seriesIds() == std::vector<std::string>{"phy0/busy"});
    CHECK(latest(env.source, "phy0/busy") == -1);

    env.survey(2412, 11000, 2600);
    env.pollSurvey(2);
    CHECK(latest(env.source, "phy0/busy") == 25.0);
    // Only the reading that has something to compare with is published.
    REQUIRE(env.radio_samples.size() == 1);
    CHECK(env.radio_samples[0].phy == "phy0");
    CHECK(env.radio_samples[0].busy_percent == 25.0);
    CHECK(env.source.status().message.empty());
    CHECK(env.counter("call_failures") == 0);
    CHECK(env.source.series("phy0/other") == nullptr);
    CHECK(env.source.series("phy0") == nullptr);
    CHECK(env.source.series("phy1/busy") == nullptr);
    env.finish();
}

TEST_CASE("a channel change or a counter that went back starts the load again", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.startAndWait();
    env.pollSurvey(1);
    env.survey(2412, 2000, 600);
    env.pollSurvey(2);
    CHECK(latest(env.source, "phy0/busy") == 50.0);

    // The radio moves to another channel. The survey asks for the channel that the status named
    // before, so it takes two polls to compare the new one, and a reading of another channel is
    // not compared with.
    ap.status_json = R"({"ssid":"marmot","phy":"phy0","freq":2437})";
    env.survey(2437, 5000, 4000);
    env.pollSurvey(3);
    env.pollSurvey(4);
    CHECK(latest(env.source, "phy0/busy") == 50.0);
    env.survey(2437, 6000, 4100);
    env.pollSurvey(5);
    CHECK(latest(env.source, "phy0/busy") == 10.0);

    // The radio was reset, and a later reading is compared with the one after the reset.
    env.survey(2437, 100, 10);
    env.pollSurvey(6);
    CHECK(latest(env.source, "phy0/busy") == 10.0);
    env.survey(2437, 1100, 310);
    env.pollSurvey(7);
    CHECK(latest(env.source, "phy0/busy") == 30.0);

    // A survey without the channel gives no reading, and nothing to compare with next time.
    env.survey_json = R"({"results":[]})";
    env.pollSurvey(8);
    env.survey(2437, 2100, 410);
    env.pollSurvey(9);
    CHECK(latest(env.source, "phy0/busy") == 30.0);
    env.finish();
}

TEST_CASE("two radios have a series each, and one without an access point loses it", "[wifi]") {
    Env env;
    env.addAp("phy0-ap0");
    env.addAp("phy1-ap0", "phy1");
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.startAndWait();
    Env::await([&] { return env.aps["phy1-ap0"]->clients_calls == 1; });
    settle();
    env.pollSurvey(2);
    CHECK(env.source.seriesIds() == std::vector<std::string>{"phy0/busy", "phy1/busy"});

    env.aps.erase("phy1-ap0");
    settle();
    env.timers.advance(WifiSource::kPollInterval);
    CHECK(env.source.seriesIds() == std::vector<std::string>{"phy0/busy"});
    CHECK(env.source.series("phy1/busy") == nullptr);
    env.finish();
}

TEST_CASE("a router without iwinfo has no channel load and no failure", "[wifi]") {
    Env env;
    env.addAp("phy0-ap0");
    env.startAndWait();
    env.poll();
    CHECK(env.source.status().message.find("iwinfo") != std::string::npos);
    CHECK(env.source.seriesIds().empty());
    CHECK(env.counter("call_failures") == 0);

    // It shows up later, and the message goes.
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.pollSurvey(1);
    CHECK(env.source.status().message.empty());
    CHECK(env.source.seriesIds() == std::vector<std::string>{"phy0/busy"});
    env.finish();
}

TEST_CASE("a survey that fails is a failure, one that is not found is a message", "[wifi]") {
    Env env;
    env.addAp("phy0-ap0");
    env.addIwinfo();
    env.survey_status = UbusStatus::kUnknownError;
    env.startAndWait();
    env.pollSurvey(1);
    CHECK(env.counter("call_failures") == 1);
    CHECK(env.source.status().message.empty());
    CHECK(env.source.seriesIds().empty());

    // iwinfo does not know the device, which says the same as no iwinfo.
    env.survey_status = UbusStatus::kNotFound;
    env.pollSurvey(2);
    CHECK(env.counter("call_failures") == 1);
    CHECK(env.source.status().message.find("iwinfo") != std::string::npos);

    // The message goes with the last access point.
    env.aps.clear();
    settle();
    env.timers.advance(WifiSource::kPollInterval);
    CHECK(env.source.status().message.empty());
    env.finish();
}

TEST_CASE("a sta-authorized asks the stations but not the survey", "[wifi]") {
    Env env;
    FakeAp& ap = env.addAp("phy0-ap0");
    env.addIwinfo();
    env.survey(2412, 1000, 100);
    env.startAndWait();
    env.pollSurvey(1);

    const std::optional<TimePoint> before = env.source.status().last_data;
    ap.notify("sta-authorized");
    Env::await([&] { return env.counter("notifications") == 1; });
    env.timers.advance(WifiSource::kAuthorizedDelay);
    env.awaitData(before);
    settle();
    CHECK(env.survey_calls == 1);
    env.finish();
}

TEST_CASE("the source provides the radio samples", "[wifi]") {
    Env env;
    CHECK(env.source.inputs() == std::vector<Input>{Input::kRadioSamples});
}

}  // namespace
}  // namespace marmot
