#include "daemon/serialize.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "tests/support/manual_clock.h"

namespace marmot {
namespace {

using std::chrono::seconds;

constexpr int64_t kWallStart = 1'800'000'000;  ///< Epoch seconds of the test clock at its start.

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

IpAddr ip(const char* text) { return IpAddr::parse(text).value_or(IpAddr{}); }

/// A clock whose wall time is a realistic one.
struct Fixture {
    Fixture() { clock.setWallTime(Clock::WallTime{seconds{kWallStart}}); }

    /// A time @p secs after the start of the test clock.
    TimePoint at(int secs) const { return clock.monotonicNow() + seconds{secs}; }

    test::ManualClock clock;
    EventBus bus;
    Inventory inventory{clock, bus, Limits{.max_devices = 10}};  ///< Names the owners of addresses.
};

/// Parses a JSON object that the test knows to be valid.
BlobBuilder json(const char* text) {
    auto parsed = BlobBuilder::fromJson(text);
    REQUIRE(parsed.has_value());
    return std::move(parsed).value_or(BlobBuilder());
}

/// Writes with @p write, and reads the JSON line back into a builder.
template <typename Write>
BlobBuilder roundTrip(Write write) {
    BlobBuilder out;
    write(out);
    return json(out.toJson().c_str());
}

/// Returns the integer member @p key of the root, -1 if there is none.
int64_t intAt(const BlobBuilder& builder, const char* key) {
    const auto member = builder.view().find(key);
    return member ? member->asInt64().value_or(-1) : -1;
}

Device deviceOf(const BlobBuilder& line, const Fixture& f) {
    auto device = deviceFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()});
    REQUIRE(device.has_value());
    return std::move(device).value_or(Device(MacAddr{}));
}

Port portOf(const BlobBuilder& line, const Fixture& f) {
    auto port = portFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()});
    REQUIRE(port.has_value());
    return std::move(port).value_or(Port(PortRef{}));
}

Alert alertOf(const BlobBuilder& line, const Fixture& f) {
    const auto alert = alertFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()});
    REQUIRE(alert.has_value());
    return alert.value_or(Alert{});
}

/// Returns what @p source observed about @p device, or nullptr if nothing.
const OsFindings* osOf(const Device& device, OsSource source) {
    const auto& slot = device.os[static_cast<size_t>(source)];
    return slot ? &*slot : nullptr;
}

Device fullDevice(const Fixture& f) {
    Device device(mac(1));
    device.first_seen = f.at(-3600);
    device.last_seen = f.at(-10);
    device.online.restore(true, f.at(-3600));
    device.online.restore(false, f.at(-600));
    device.names.restore(Name{.source = NameSource::kMdns, .text = "printer"}, f.at(-3000),
                         f.at(-100));
    device.names.restore(Name{.source = NameSource::kDhcp, .text = "caf\xC3\xA9 \"x\""}, f.at(-20),
                         f.at(-5));
    device.addrs.restore(ip("192.168.1.20"), f.at(-3500), f.at(-50));
    device.addrs.restore(ip("fe80::1"), f.at(-40), f.at(-30));
    device.leases.restore(ip("192.168.1.20"), f.at(-3500), f.at(-50));
    device.client_id = "01aabbcc";
    device.attached.restore(PortRef{.switch_id = "sw1", .name = "Gi1/0/3"}, f.at(-3400));
    device.attached.restore(PortRef{.switch_id = "", .name = "lan2"}, f.at(-200));
    device.attached_seen = f.at(-15);
    device.services.insert(
        631, ServiceInfo{.first_seen = f.at(-900), .last_seen = f.at(-60), .banner = "CUPS"});
    device.services.insert(
        80, ServiceInfo{.first_seen = f.at(-800), .last_seen = f.at(-70), .banner = ""});
    auto& tcp = device.os[static_cast<size_t>(OsSource::kTcp)].emplace();
    tcp.since = f.at(-500);
    tcp.last_observed = f.at(-8);
    tcp.unmatched = 3;
    tcp.labels.insert("linux_like",
                      OsObservation{.count = 7, .first = f.at(-400), .last = f.at(-9)});
    device.os[static_cast<size_t>(OsSource::kSsh)].emplace().last_observed = f.at(-300);
    device.models.restore(
        DeviceModel{.service = "_ipp._tcp.local", .key = "ty", .text = "HL-L2350DW"}, f.at(-700),
        f.at(-20));
    return device;
}

TEST_CASE("a device survives the blob and the JSON line unchanged", "[serialize]") {
    const Fixture f;
    const Device device = fullDevice(f);
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(device, f.inventory, f.clock, out); });

    const Device restored = deviceOf(line, f);
    BlobBuilder again;
    toBlob(restored, f.inventory, f.clock, again);
    CHECK(again.toJson() == line.toJson());
}

TEST_CASE("a restored device has the values and times that were stored", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);

    CHECK(restored.mac == mac(1));
    CHECK(restored.first_seen == f.at(-3600));
    CHECK(restored.client_id == "01aabbcc");
    CHECK(restored.attached_seen == f.at(-15));
    CHECK(restored.online.size() == 2);
    CHECK(restored.services.size() == 2);
}

TEST_CASE("the OS findings of a device keep their counts and times", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);

    const OsFindings* tcp = osOf(restored, OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->since == f.at(-500));
    CHECK(tcp->last_observed == f.at(-8));
    CHECK(tcp->unmatched == 3);
    const OsObservation* label = tcp->labels.find("linux_like");
    REQUIRE(label != nullptr);
    CHECK(label->count == 7);
    CHECK(label->first == f.at(-400));
    CHECK(label->last == f.at(-9));
}

TEST_CASE("the models of a device keep their texts and times", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);
    REQUIRE(restored.models.size() == 1);
    const auto* entry = restored.models.find(
        DeviceModel{.service = "_ipp._tcp.local", .key = "ty", .text = "HL-L2350DW"});
    REQUIRE(entry != nullptr);
    CHECK(entry->first_seen == f.at(-700));
    CHECK(entry->last_seen == f.at(-20));
}

TEST_CASE("only the OS sources that have findings are stored", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);

    CHECK(osOf(restored, OsSource::kSsh) != nullptr);
    CHECK(osOf(restored, OsSource::kHttp) == nullptr);
}

TEST_CASE("a device without OS findings has no os member", "[serialize]") {
    const Fixture f;
    BlobBuilder line;
    toBlob(Device(mac(2)), f.inventory, f.clock, line);
    CHECK_FALSE(line.view().find("os").has_value());
}

TEST_CASE("a device that was never attached has no attachment time", "[serialize]") {
    const Fixture f;
    Device device(mac(2));
    BlobBuilder line;
    toBlob(device, f.inventory, f.clock, line);
    CHECK_FALSE(line.view().find("attached_seen").has_value());
    CHECK(deviceOf(line, f).attached_seen == TimePoint{});
}

TEST_CASE("the names and addresses of a device keep their times", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);

    const Name utf8_name{.source = NameSource::kDhcp, .text = "caf\xC3\xA9 \"x\""};
    const auto* name = restored.names.find(utf8_name);
    CHECK((name != nullptr && name->last_seen == f.at(-5)));
    const auto* addr = restored.addrs.find(ip("fe80::1"));
    CHECK((addr != nullptr && addr->first_seen == f.at(-40)));
    CHECK(restored.names.size() == 2);
    CHECK(restored.leases.size() == 1);
}

TEST_CASE("the newest entries and the services of a device are kept", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        roundTrip([&](BlobBuilder& out) { toBlob(fullDevice(f), f.inventory, f.clock, out); });
    const Device restored = deviceOf(line, f);

    const auto* online = restored.online.newest();
    CHECK((online != nullptr && !online->value));
    const auto* attached = restored.attached.newest();
    CHECK((attached != nullptr && attached->value.name == "lan2"));
    const auto* service = restored.services.find(631);
    CHECK((service != nullptr && service->banner == "CUPS"));
    // The learning period of the service rules counts from this time, so it must survive.
    CHECK((service != nullptr && service->first_seen == f.at(-900)));
    CHECK_FALSE(restored.online.current().has_value());
}

TEST_CASE("times are stored as epoch seconds of the wall clock", "[serialize]") {
    const Fixture f;
    Device device(mac(2));
    device.first_seen = f.at(-100);
    BlobBuilder out;
    toBlob(device, f.inventory, f.clock, out);
    CHECK(intAt(out, "first_seen") == kWallStart - 100);
}

TEST_CASE("the address that a device owns is marked, and read back as owned", "[serialize]") {
    Fixture f;
    Device first(mac(1));
    first.addrs.restore(ip("192.168.1.20"), f.at(-50), f.at(-10));
    first.addrs.restore(ip("192.168.1.21"), f.at(-50), f.at(-10));
    Device second(mac(2));
    second.addrs.restore(ip("192.168.1.21"), f.at(-50), f.at(-10));
    first.owned = {ip("192.168.1.20"), ip("192.168.1.21")};
    second.owned = {ip("192.168.1.21")};
    // The first one loaded owns an address that both flag.
    REQUIRE(f.inventory.restoreDevice(first));
    REQUIRE(f.inventory.restoreDevice(second));

    const BlobBuilder owner =
        roundTrip([&](BlobBuilder& out) { toBlob(first, f.inventory, f.clock, out); });
    CHECK(owner.toJson().find(R"("owner":true)") != std::string::npos);
    CHECK(deviceOf(owner, f).owned.size() == 2);

    const BlobBuilder other =
        roundTrip([&](BlobBuilder& out) { toBlob(second, f.inventory, f.clock, out); });
    CHECK(other.toJson().find("owner") == std::string::npos);
    CHECK(deviceOf(other, f).owned.empty());
}

TEST_CASE("a time after the latest second that is read is read as that second", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 42;
    alert.first = f.at(-10);
    alert.last = f.at(-200);
    alert.resolved = f.at(-5);
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(alert, f.clock, out); });

    const auto parsed = alertFromBlob(
        line.view(), LoadTimes{.offset = f.clock.wallOffset(), .latest = kWallStart - 100});
    REQUIRE(parsed.has_value());
    const Alert restored = parsed.value_or(Alert{});
    CHECK(restored.first == f.at(-100));
    CHECK(restored.last == f.at(-200));
    CHECK(restored.resolved == f.at(-100));
}

TEST_CASE("RAM-only state of a device is not stored", "[serialize]") {
    const Fixture f;
    Device device = fullDevice(f);
    device.lease = Lease{.ip = ip("192.168.1.20"), .expires = f.at(100)};
    device.wifi = WifiStation{.ap_iface = "phy0-ap0", .ssid = "home", .signal_dbm = -50};
    BlobBuilder out;
    toBlob(device, f.inventory, f.clock, out);
    const std::string text = out.toJson();
    CHECK(text.find("lease\"") == std::string::npos);
    CHECK(text.find("phy0-ap0") == std::string::npos);
    CHECK(text.find("signal") == std::string::npos);
}

TEST_CASE("a device reads with defaults for missing members and ignores unknown ones",
          "[serialize]") {
    const Fixture f;
    const BlobBuilder line = json(R"({"mac":"02:00:00:00:00:07","future":{"a":[1]}})");
    const Device device = deviceOf(line, f);
    CHECK(device.mac == mac(7));
    CHECK(device.names.empty());
    CHECK(device.online.empty());
    CHECK(device.client_id.empty());
    CHECK(device.services.size() == 0);
}

TEST_CASE("a device without a valid MAC address is rejected", "[serialize]") {
    const Fixture f;
    const BlobBuilder no_mac = json(R"({"first_seen":1})");
    CHECK_FALSE(
        deviceFromBlob(no_mac.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value());
    const BlobBuilder bad_mac = json(R"({"mac":"nonsense"})");
    CHECK_FALSE(
        deviceFromBlob(bad_mac.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value());
}

TEST_CASE("invalid entries of a device are skipped", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        json(R"({"mac":"02:00:00:00:00:01","names":[{"source":"bogus","text":"x"},)"
             R"({"source":"ssdp","text":"ok"}],"addrs":[{"ip":"not-an-ip"}],)"
             R"("services":[{"port":70000},{"port":22},{"port":22}],"online":"wrong"})");
    const Device device = deviceOf(line, f);
    CHECK(device.names.size() == 1);
    CHECK(device.addrs.empty());
    CHECK(device.services.size() == 1);
    CHECK(device.online.empty());
}

TEST_CASE("times far outside the usable range are clamped", "[serialize]") {
    const Fixture f;
    const BlobBuilder line =
        json(R"({"mac":"02:00:00:00:00:01","first_seen":-5,"last_seen":9000000000000000})");
    const Device device = deviceOf(line, f);
    BlobBuilder out;
    toBlob(device, f.inventory, f.clock, out);
    CHECK(intAt(out, "first_seen") == 0);
    CHECK(intAt(out, "last_seen") == 4102444800);
}

TEST_CASE("a port survives the blob and the JSON line", "[serialize]") {
    const Fixture f;
    Port port(PortRef{.switch_id = "sw1", .name = "Gi1/0/3"});
    port.last_seen = f.at(-5);
    port.link.restore(LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull},
                      f.at(-500));
    port.link.restore(LinkState{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown},
                      f.at(-100));
    port.counters.rx_bytes = 99;
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(port, f.clock, out); });

    const Port restored = portOf(line, f);
    CHECK(restored.ref == port.ref);
    CHECK(restored.last_seen == f.at(-5));
    CHECK(restored.link.size() == 2);
    CHECK(restored.link.begin()->value == port.link.begin()->value);
    CHECK(restored.counters.rx_bytes == 0);
}

TEST_CASE("a port without a name is rejected", "[serialize]") {
    const Fixture f;
    const BlobBuilder nameless = json(R"({"switch":"sw1"})");
    CHECK_FALSE(
        portFromBlob(nameless.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value());
}

TEST_CASE("an interface survives the blob and the JSON line", "[serialize]") {
    const Fixture f;
    Interface interface("lan");
    interface.device = "br-lan";
    interface.last_seen = f.at(-5);
    interface.up.restore(true, f.at(-500));
    interface.addrs.restore(IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{}), f.at(-400),
                            f.at(-10));
    interface.prefixes.push_back(IpPrefix::parse("10.0.0.1/8").value_or(IpPrefix{}));
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(interface, f.clock, out); });

    auto parsed = interfaceFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()});
    REQUIRE(parsed.has_value());
    const Interface restored = std::move(parsed).value_or(Interface(""));
    CHECK(restored.network == "lan");
    CHECK(restored.up.size() == 1);
    CHECK(restored.addrs.size() == 1);
    CHECK(restored.device.empty());
    CHECK(restored.prefixes.empty());
}

TEST_CASE("the network of an interface may have 64 bytes and no more", "[serialize]") {
    const Fixture f;
    for (const size_t length : {size_t{64}, size_t{65}}) {
        BlobBuilder line;
        line.addString("network", std::string(length, 'n'));
        CHECK(
            interfaceFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value() ==
            (length == 64));
    }
}

TEST_CASE("an interface with a name of 64 bytes survives the JSON line", "[serialize]") {
    const Fixture f;
    const Interface interface(std::string(64, 'n'));
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(interface, f.clock, out); });
    const auto restored = interfaceFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()});
    REQUIRE(restored.has_value());
    CHECK(restored.value_or(Interface("")).network == std::string(64, 'n'));
}

TEST_CASE("an annotation survives the blob and the JSON line", "[serialize]") {
    const UserAnnotation annotation{.name = "Printer", .important = true, .description = "hall"};
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(mac(9), annotation, out); });
    const auto restored = annotationFromBlob(line.view());
    REQUIRE(restored.has_value());
    const auto [restored_mac, restored_annotation] =
        restored.value_or(std::pair{MacAddr{}, UserAnnotation{}});
    CHECK(restored_mac == mac(9));
    CHECK(restored_annotation.name == "Printer");
    CHECK(restored_annotation.important);
    CHECK(restored_annotation.description == "hall");
}

TEST_CASE("the traffic thresholds of an annotation survive and unset ones stay out",
          "[serialize]") {
    UserAnnotation annotation{.name = "Camera", .important = false, .description = ""};
    annotation.download_warning_mbps = 50;
    annotation.upload_critical_mbps = 100000;
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(mac(9), annotation, out); });
    const auto restored = annotationFromBlob(line.view());
    REQUIRE(restored.has_value());
    const UserAnnotation note = restored.value_or(std::pair{MacAddr{}, UserAnnotation{}}).second;
    CHECK(note.download_warning_mbps == 50);
    CHECK(note.upload_critical_mbps == 100000);
    CHECK_FALSE(note.download_info_mbps.has_value());
    CHECK_FALSE(note.download_critical_mbps.has_value());
    CHECK_FALSE(note.upload_info_mbps.has_value());
    CHECK_FALSE(note.upload_warning_mbps.has_value());
}

TEST_CASE("an annotation with a threshold out of range or not a number is invalid", "[serialize]") {
    for (const char* bad : {R"({"mac":"02:00:00:00:00:09","upload_info_mbps":0})",
                            R"({"mac":"02:00:00:00:00:09","upload_info_mbps":100001})",
                            R"({"mac":"02:00:00:00:00:09","download_info_mbps":-5})",
                            R"({"mac":"02:00:00:00:00:09","download_critical_mbps":"9"})"}) {
        CHECK_FALSE(annotationFromBlob(json(bad).view()).has_value());
    }
}

TEST_CASE("an annotation without a MAC address is rejected", "[serialize]") {
    const BlobBuilder bad = json(R"({"name":"x"})");
    CHECK_FALSE(annotationFromBlob(bad.view()).has_value());
}

TEST_CASE("every kind of subject survives", "[serialize]") {
    const std::array subjects = {Subject{},
                                 Subject{mac(1)},
                                 Subject{ip("10.1.2.3")},
                                 Subject{ip("2001:db8::5")},
                                 Subject{PortRef{.switch_id = "sw", .name = "p1"}},
                                 Subject{PortRef{.switch_id = "", .name = "lan1"}},
                                 Subject{SwitchId{.id = "sw"}},
                                 Subject{NetworkName{.name = "wan"}}};
    for (const Subject& subject : subjects) {
        const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(subject, out); });
        CHECK(subjectFromBlob(line.view()) == std::optional<Subject>(subject));
    }
}

TEST_CASE("a subject with an unknown kind or a missing identity is rejected", "[serialize]") {
    const BlobBuilder unknown = json(R"({"kind":"planet"})");
    CHECK_FALSE(subjectFromBlob(unknown.view()).has_value());
    const BlobBuilder empty_port = json(R"({"kind":"port","switch":"sw"})");
    CHECK_FALSE(subjectFromBlob(empty_port.view()).has_value());
}

TEST_CASE("ignore rules survive", "[serialize]") {
    const std::array rules = {
        IgnoreRule{.id = 1, .type = std::nullopt, .subject = std::nullopt},
        IgnoreRule{.id = 2, .type = AlertType::kScan, .subject = std::nullopt},
        IgnoreRule{.id = 3, .type = std::nullopt, .subject = Subject{mac(4)}},
        IgnoreRule{.id = 4,
                   .type = AlertType::kPortDown,
                   .subject = Subject{PortRef{.switch_id = "s", .name = "p"}}},
    };
    for (const IgnoreRule& rule : rules) {
        const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(rule, out); });
        const auto restored = ignoreRuleFromBlob(line.view());
        REQUIRE(restored.has_value());
        const IgnoreRule value = restored.value_or(IgnoreRule{});
        CHECK(value.id == rule.id);
        CHECK(value.type == rule.type);
        CHECK(value.subject == rule.subject);
    }
}

TEST_CASE("an ignore rule without an id is dropped", "[serialize]") {
    const BlobBuilder no_id = json(R"({"alert_type":"scan"})");
    CHECK_FALSE(ignoreRuleFromBlob(no_id.view()).has_value());
    const BlobBuilder zero_id = json(R"({"id":0})");
    CHECK_FALSE(ignoreRuleFromBlob(zero_id.view()).has_value());
}

TEST_CASE("a time that is missing is read as the oldest one", "[serialize]") {
    const Fixture f;
    const BlobBuilder line = json(R"({"mac":"02:00:00:00:00:01"})");
    const Device device = deviceOf(line, f);
    BlobBuilder out;
    toBlob(device, f.inventory, f.clock, out);
    CHECK(intAt(out, "first_seen") == 0);
    CHECK(intAt(out, "last_seen") == 0);
}

TEST_CASE("an ignore rule that is not understood is dropped, not widened", "[serialize]") {
    const BlobBuilder unknown_type = json(R"({"id":5,"alert_type":"from_the_future"})");
    CHECK_FALSE(ignoreRuleFromBlob(unknown_type.view()).has_value());
    const BlobBuilder bad_subject = json(R"({"id":5,"subject":{"kind":"mac"}})");
    CHECK_FALSE(ignoreRuleFromBlob(bad_subject.view()).has_value());
}

TEST_CASE("an alert survives the blob and the JSON line", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 42;
    alert.type = AlertType::kDeviceGone;
    alert.severity = Severity::kCritical;
    alert.subject = mac(3);
    alert.key = "k";
    alert.count = 5;
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(alert, f.clock, out); });

    const Alert restored = alertOf(line, f);
    CHECK(restored.id == 42);
    CHECK(restored.type == AlertType::kDeviceGone);
    CHECK(restored.severity == Severity::kCritical);
    CHECK(restored.subject == Subject{mac(3)});
    CHECK(restored.key == "k");
    CHECK(restored.count == 5);
    CHECK(restored.summary.empty());
    CHECK(restored.details.empty());
}

TEST_CASE("the summary and details of an alert survive in order", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 42;
    alert.summary = "New device 192.168.1.23";
    alert.details = {{"ip", "192.168.1.23"}, {"name", "phone"}, {"interface", "br-lan"}};
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(alert, f.clock, out); });

    const Alert restored = alertOf(line, f);
    CHECK(restored.summary == alert.summary);
    REQUIRE(restored.details.size() == 3);
    CHECK(restored.details[0].key == "ip");
    CHECK(restored.details[1].value == "phone");
    CHECK(restored.details[2].key == "interface");
}

TEST_CASE("an alert record without summary and details loads with none", "[serialize]") {
    const Fixture f;
    const BlobBuilder old = json(R"({"id":5,"alert_type":"scan","subject":{"kind":"none"}})");
    const Alert restored = alertOf(old, f);
    CHECK(restored.summary.empty());
    CHECK(restored.details.empty());
}

TEST_CASE("the times of an alert survive and its hold does not", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 1;
    alert.first = f.at(-1000);
    alert.last = f.at(-500);
    alert.resolved = f.at(-100);
    alert.resolving_since = f.at(-200);
    const BlobBuilder line = roundTrip([&](BlobBuilder& out) { toBlob(alert, f.clock, out); });

    const Alert restored = alertOf(line, f);
    CHECK(restored.first == f.at(-1000));
    CHECK(restored.last == f.at(-500));
    CHECK(restored.resolved == f.at(-100));
    CHECK_FALSE(restored.resolving_since.has_value());
}

TEST_CASE("the peak of an alert survives, and a missing one is the severity", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 1;
    alert.subject = Subject{};
    alert.severity = Severity::kWarning;
    alert.peak = Severity::kCritical;
    BlobBuilder out;
    toBlob(alert, f.clock, out);
    CHECK(out.toJson().find(R"("peak":"critical")") != std::string::npos);
    CHECK(alertOf(out, f).peak == Severity::kCritical);

    const BlobBuilder without = json(R"({"id":1,"alert_type":"scan","severity":"warning",)"
                                     R"("subject":{"kind":"none"}})");
    CHECK(alertOf(without, f).peak == Severity::kWarning);
}

TEST_CASE("an open alert has no resolution", "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 1;
    alert.subject = Subject{};
    BlobBuilder out;
    toBlob(alert, f.clock, out);
    const Alert restored = alertOf(out, f);
    CHECK_FALSE(restored.resolved.has_value());
    CHECK(isOpen(restored) == isOpen(alert));
    CHECK(out.toJson().find("closure") == std::string::npos);
}

TEST_CASE("the closure of a resolved alert survives, and a missing one is recovered",
          "[serialize]") {
    const Fixture f;
    Alert alert;
    alert.id = 1;
    alert.subject = Subject{};
    alert.resolved = f.at(-100);
    for (const Closure closure :
         {Closure::kRecovered, Closure::kIgnored, Closure::kUntracked, Closure::kDisregarded}) {
        alert.closure = closure;
        BlobBuilder out;
        toBlob(alert, f.clock, out);
        CHECK(alertOf(out, f).closure == closure);
    }

    alert.closure = Closure::kIgnored;
    BlobBuilder out;
    toBlob(alert, f.clock, out);
    CHECK(out.toJson().find(R"("closure":"ignored")") != std::string::npos);
    alert.closure = Closure::kDisregarded;
    BlobBuilder disregarded;
    toBlob(alert, f.clock, disregarded);
    CHECK(disregarded.toJson().find(R"("closure":"disregarded")") != std::string::npos);
    const BlobBuilder without = json(R"({"id":1,"alert_type":"scan","subject":{"kind":"none"},)"
                                     R"("resolved":5})");
    CHECK(alertOf(without, f).closure == Closure::kRecovered);
}

TEST_CASE("an alert without a valid id, type or subject is rejected", "[serialize]") {
    const Fixture f;
    for (const char* bad : {R"({"id":0,"alert_type":"scan","subject":{"kind":"none"}})",
                            R"({"id":1,"alert_type":"nope","subject":{"kind":"none"}})",
                            R"({"id":1,"alert_type":"scan"})",
                            R"({"id":1,"alert_type":"scan","subject":{"kind":"ip","ip":"x"}})"}) {
        const BlobBuilder line = json(bad);
        CHECK_FALSE(
            alertFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value());
    }
}

TEST_CASE("the key and the subject of an alert may have 64 bytes and no more", "[serialize]") {
    const Fixture f;
    const std::string start = R"({"id":1,"alert_type":"scan",)";
    const auto accepted = [&](const std::string& rest) {
        const BlobBuilder line = json((start + rest + "}").c_str());
        return alertFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value();
    };
    // The text before and after the string that is long.
    const std::array<std::pair<std::string, std::string>, 5> shapes = {{
        {R"("subject":{"kind":"none"},"key":")", "\""},
        {R"("subject":{"kind":"port","switch":")", R"(","port":"p"})"},
        {R"("subject":{"kind":"port","port":")", R"("})"},
        {R"("subject":{"kind":"switch","switch":")", R"("})"},
        {R"("subject":{"kind":"network","network":")", R"("})"},
    }};
    for (const auto& [before, after] : shapes) {
        for (const size_t length : {size_t{64}, size_t{65}}) {
            std::string rest = before;
            rest += std::string(length, 'x');
            rest += after;
            CHECK(accepted(rest) == (length == 64));
        }
    }
}

TEST_CASE("an alert with an id outside [1, 2^53) is rejected", "[serialize]") {
    const Fixture f;
    for (const char* bad :
         {R"({"id":-1,"alert_type":"scan","subject":{"kind":"none"}})",
          R"({"id":9007199254740992,"alert_type":"scan","subject":{"kind":"none"}})",
          R"({"id":1.5,"alert_type":"scan","subject":{"kind":"none"}})"}) {
        const BlobBuilder line = json(bad);
        CHECK_FALSE(
            alertFromBlob(line.view(), LoadTimes{.offset = f.clock.wallOffset()}).has_value());
    }
    const BlobBuilder last =
        json(R"({"id":9007199254740991,"alert_type":"scan","subject":{"kind":"none"}})");
    CHECK(alertOf(last, f).id == kIdEnd - 1);
}

}  // namespace
}  // namespace marmot
