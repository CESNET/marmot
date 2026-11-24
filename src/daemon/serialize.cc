#include "daemon/serialize.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/history.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

constexpr std::array<std::string_view, 4> kNameSources = {"dhcp", "mdns", "netbios", "ssdp"};
constexpr std::array<std::string_view, kOsSourceCount> kOsSources = {"tcp", "http", "ssh"};
constexpr std::array<std::string_view, 3> kDuplexes = {"unknown", "half", "full"};
constexpr std::array<std::string_view, 4> kClosures = {"recovered", "ignored", "untracked",
                                                       "disregarded"};

/// Returns the name of the enumerator @p value of an enum with consecutive values from zero.
template <typename Enum, size_t N>
std::string_view enumName(const std::array<std::string_view, N>& names, Enum value) {
    return names[std::min(static_cast<size_t>(value), N - 1)];
}

/// Returns the enumerator called @p name, or std::nullopt.
template <typename Enum, size_t N>
std::optional<Enum> enumFromName(const std::array<std::string_view, N>& names,
                                 std::string_view name) {
    const auto it = std::ranges::find(names, name);
    if (it == names.end()) {
        return std::nullopt;
    }
    return static_cast<Enum>(it - names.begin());
}

/// Converts epoch seconds to a time, clamped to the years 1970 to times.latest.
TimePoint fromEpoch(const LoadTimes& times, int64_t seconds) {
    const int64_t clamped = std::clamp<int64_t>(seconds, 0, times.latest);
    return TimePoint(std::chrono::seconds(clamped) - times.offset);
}

/// Returns the string member @p key, or an empty string.
std::string getString(const BlobView& in, std::string_view key) {
    const auto member = in.find(key);
    return std::string(member ? member->asString().value_or("") : "");
}

/// Returns the integer member @p key, or @p fallback.
int64_t getInt(const BlobView& in, std::string_view key, int64_t fallback = 0) {
    const auto member = in.find(key);
    return member ? member->asInt64().value_or(fallback) : fallback;
}

/// Returns the integer member @p key if it lies in [0, @p max], else @p fallback.
uint32_t getUint(const BlobView& in, std::string_view key, uint32_t max, uint32_t fallback) {
    const int64_t value = getInt(in, key, -1);
    return value >= 0 && std::cmp_less_equal(value, max) ? static_cast<uint32_t>(value) : fallback;
}

/// Returns the alert id in the member "id", or std::nullopt if it is missing or not a whole number
/// in [1, kIdEnd).
std::optional<uint64_t> getAlertId(const BlobView& in) {
    const auto member = in.find("id");
    const auto number = member ? member->asInt64() : std::nullopt;
    if (!number || *number < 1 || std::cmp_greater_equal(*number, kIdEnd)) {
        return std::nullopt;
    }
    return static_cast<uint64_t>(*number);
}

/// Returns the boolean member @p key, or @p fallback.
bool getBool(const BlobView& in, std::string_view key, bool fallback = false) {
    const auto member = in.find(key);
    return member ? member->asBool().value_or(fallback) : fallback;
}

/// Returns the time member @p key, or the oldest time that is read back (1970) if it is missing,
/// so that a time that was lost never looks recent.
TimePoint getTime(const BlobView& in, std::string_view key, const LoadTimes& times) {
    const auto member = in.find(key);
    return fromEpoch(times, (member ? member->asInt64() : std::nullopt).value_or(0));
}

/// Returns the optional time member @p key.
std::optional<TimePoint> getOptionalTime(const BlobView& in, std::string_view key,
                                         const LoadTimes& times) {
    const auto member = in.find(key);
    const auto seconds = member ? member->asInt64() : std::nullopt;
    if (!seconds) {
        return std::nullopt;
    }
    return fromEpoch(times, *seconds);
}

/// Returns the items of the array member @p key, none if it is missing.
std::vector<BlobView> getItems(const BlobView& in, std::string_view key) {
    std::vector<BlobView> items;
    const auto member = in.find(key);
    if (member && member->isArray()) {
        for (const auto& [name, item] : member->children()) {
            items.push_back(item);
        }
    }
    return items;
}

/// Returns the IP address in the string member @p key.
std::optional<IpAddr> getIp(const BlobView& in, std::string_view key) {
    return IpAddr::parse(getString(in, key));
}

/// Adds a member with the epoch seconds of @p time.
void addTime(BlobBuilder& out, std::string_view key, const Clock& clock, TimePoint time) {
    out.addInt64(key, toEpochSeconds(clock, time));
}

/// Adds the items of @p history as an array of tables, with @p add filling the value.
template <typename T, typename AddValue>
void addHistory(BlobBuilder& out, std::string_view key, const History<T>& history,
                const Clock& clock, AddValue add) {
    const auto list = out.openArray(key);
    for (const auto& entry : history) {
        const auto item = out.openTable("");
        add(entry.value);
        addTime(out, "first", clock, entry.first_seen);
        addTime(out, "last", clock, entry.last_seen);
    }
}

/// Adds the entries of @p log as an array of tables, with @p add filling the value.
template <typename T, typename AddValue>
void addChangeLog(BlobBuilder& out, std::string_view key, const ChangeLog<T>& log,
                  const Clock& clock, AddValue add) {
    const auto list = out.openArray(key);
    for (const auto& entry : log) {
        const auto item = out.openTable("");
        add(entry.value);
        addTime(out, "since", clock, entry.since);
    }
}

/// Reads an IP history written by addHistory() with the address in `ip`.
void readIpHistory(const BlobView& in, std::string_view key, const LoadTimes& times,
                   History<IpAddr>& history) {
    for (const BlobView& item : getItems(in, key)) {
        if (const auto ip = getIp(item, "ip")) {
            history.restore(*ip, getTime(item, "first", times), getTime(item, "last", times));
        }
    }
}

/// Adds the table @p key with the findings of one OS source.
void addOsFindings(BlobBuilder& out, std::string_view key, const OsFindings& findings,
                   const Clock& clock) {
    const auto table = out.openTable(key);
    addTime(out, "since", clock, findings.since);
    addTime(out, "last_observed", clock, findings.last_observed);
    out.addInt64("unmatched", findings.unmatched);
    const auto labels = out.openArray("labels");
    findings.labels.forEach([&](const std::string& label, const OsObservation& observation) {
        const auto item = out.openTable("");
        out.addString("label", label);
        out.addInt64("count", observation.count);
        addTime(out, "first", clock, observation.first);
        addTime(out, "last", clock, observation.last);
    });
}

/// Adds the table `os` with the findings of the sources that have some, none if no source has.
void addOs(BlobBuilder& out, const Device& device, const Clock& clock) {
    const auto present = [](const std::optional<OsFindings>& slot) { return slot.has_value(); };
    if (std::ranges::none_of(device.os, present)) {
        return;
    }
    const auto os = out.openTable("os");
    for (size_t source = 0; source < kOsSourceCount; ++source) {
        if (const auto& findings = device.os[source]) {
            addOsFindings(out, kOsSources[source], *findings, clock);
        }
    }
}

/// Reads the findings of one OS source, with at most kMaxOsLabels distinct labels.
OsFindings osFindingsFromBlob(const BlobView& in, const LoadTimes& times) {
    OsFindings findings;
    findings.since = getTime(in, "since", times);
    findings.last_observed = getTime(in, "last_observed", times);
    findings.unmatched = getUint(in, "unmatched", std::numeric_limits<uint32_t>::max(), 0);
    for (const BlobView& item : getItems(in, "labels")) {
        std::string label = getString(item, "label");
        if (!label.empty() && findings.labels.find(label) == nullptr) {
            findings.labels.insert(
                std::move(label),
                OsObservation{
                    .count = getUint(item, "count", std::numeric_limits<uint32_t>::max(), 0),
                    .first = getTime(item, "first", times),
                    .last = getTime(item, "last", times)});
        }
    }
    return findings;
}

}  // namespace

int64_t toEpochSeconds(const Clock& clock, TimePoint time) {
    return std::chrono::duration_cast<std::chrono::seconds>(clock.toWall(time).time_since_epoch())
        .count();
}

void toBlob(const Subject& subject, BlobBuilder& out) {
    struct Visitor {
        BlobBuilder& out;
        void operator()(std::monostate /*none*/) const { out.addString("kind", "none"); }
        void operator()(const MacAddr& mac) const {
            out.addString("kind", "mac");
            out.addString("mac", mac.toString());
        }
        void operator()(const IpAddr& ip) const {
            out.addString("kind", "ip");
            out.addString("ip", ip.toString());
        }
        void operator()(const PortRef& port) const {
            out.addString("kind", "port");
            out.addString("switch", port.switch_id);
            out.addString("port", port.name);
        }
        void operator()(const SwitchId& sw) const {
            out.addString("kind", "switch");
            out.addString("switch", sw.id);
        }
        void operator()(const NetworkName& network) const {
            out.addString("kind", "network");
            out.addString("network", network.name);
        }
    };
    std::visit(Visitor{out}, subject);
}

std::optional<Subject> subjectFromBlob(const BlobView& in) {
    const std::string kind = getString(in, "kind");
    if (kind == "none") {
        return Subject{};
    }
    if (kind == "mac") {
        const auto mac = MacAddr::parse(getString(in, "mac"));
        return mac ? std::optional<Subject>(*mac) : std::nullopt;
    }
    if (kind == "ip") {
        const auto ip = getIp(in, "ip");
        return ip ? std::optional<Subject>(*ip) : std::nullopt;
    }
    if (kind == "port") {
        PortRef port{.switch_id = getString(in, "switch"), .name = getString(in, "port")};
        return port.name.empty() || !subjectWithinBounds(port)
                   ? std::nullopt
                   : std::optional<Subject>(std::move(port));
    }
    if (kind == "switch") {
        SwitchId sw{.id = getString(in, "switch")};
        return sw.id.empty() || !subjectWithinBounds(sw) ? std::nullopt
                                                         : std::optional<Subject>(std::move(sw));
    }
    if (kind == "network") {
        NetworkName network{.name = getString(in, "network")};
        return network.name.empty() || !subjectWithinBounds(network)
                   ? std::nullopt
                   : std::optional<Subject>(std::move(network));
    }
    return std::nullopt;
}

void toBlob(const Device& device, const Inventory& inventory, const Clock& clock,
            BlobBuilder& out) {
    out.addString("mac", device.mac.toString());
    addTime(out, "first_seen", clock, device.first_seen);
    addTime(out, "last_seen", clock, device.last_seen);
    addChangeLog(out, "online", device.online, clock,
                 [&](bool online) { out.addBool("online", online); });
    addHistory(out, "names", device.names, clock, [&](const Name& name) {
        out.addString("source", enumName(kNameSources, name.source));
        out.addString("text", name.text);
    });
    addHistory(out, "models", device.models, clock, [&](const DeviceModel& model) {
        out.addString("service", model.service);
        out.addString("key", model.key);
        out.addString("text", model.text);
    });
    addHistory(out, "addrs", device.addrs, clock, [&](const IpAddr& ip) {
        out.addString("ip", ip.toString());
        if (inventory.owner(ip) == device.mac) {
            out.addBool("owner", true);
        }
    });
    addHistory(out, "leases", device.leases, clock,
               [&](const IpAddr& ip) { out.addString("ip", ip.toString()); });
    out.addString("client_id", device.client_id);
    addChangeLog(out, "attached", device.attached, clock, [&](const PortRef& port) {
        out.addString("switch", port.switch_id);
        out.addString("port", port.name);
    });
    if (device.attached_seen != TimePoint{}) {
        addTime(out, "attached_seen", clock, device.attached_seen);
    }
    {
        const auto services = out.openArray("services");
        device.services.forEach([&](uint16_t number, const ServiceInfo& service) {
            const auto item = out.openTable("");
            out.addInt64("port", number);
            addTime(out, "first", clock, service.first_seen);
            addTime(out, "last", clock, service.last_seen);
            out.addString("banner", service.banner);
        });
    }
    addOs(out, device, clock);
}

std::optional<Device> deviceFromBlob(const BlobView& in, const LoadTimes& times) {
    const auto mac = MacAddr::parse(getString(in, "mac"));
    if (!mac) {
        return std::nullopt;
    }
    Device device(*mac);
    device.first_seen = getTime(in, "first_seen", times);
    device.last_seen = getTime(in, "last_seen", times);
    for (const BlobView& item : getItems(in, "online")) {
        device.online.restore(getBool(item, "online"), getTime(item, "since", times));
    }
    for (const BlobView& item : getItems(in, "names")) {
        const auto source = enumFromName<NameSource>(kNameSources, getString(item, "source"));
        if (source) {
            device.names.restore(Name{.source = *source, .text = getString(item, "text")},
                                 getTime(item, "first", times), getTime(item, "last", times));
        }
    }
    for (const BlobView& item : getItems(in, "models")) {
        device.models.restore(DeviceModel{.service = getString(item, "service"),
                                          .key = getString(item, "key"),
                                          .text = getString(item, "text")},
                              getTime(item, "first", times), getTime(item, "last", times));
    }
    readIpHistory(in, "addrs", times, device.addrs);
    for (const BlobView& item : getItems(in, "addrs")) {
        if (const auto address = getIp(item, "ip"); address && getBool(item, "owner")) {
            device.owned.push_back(*address);
        }
    }
    readIpHistory(in, "leases", times, device.leases);
    device.client_id = getString(in, "client_id");
    for (const BlobView& item : getItems(in, "attached")) {
        PortRef port{.switch_id = getString(item, "switch"), .name = getString(item, "port")};
        if (!port.name.empty()) {
            device.attached.restore(port, getTime(item, "since", times));
        }
    }
    device.attached_seen = getOptionalTime(in, "attached_seen", times).value_or(TimePoint{});
    if (const auto os = in.find("os")) {
        for (size_t source = 0; source < kOsSourceCount; ++source) {
            if (const auto item = os->find(kOsSources[source])) {
                device.os[source] = osFindingsFromBlob(*item, times);
            }
        }
    }
    for (const BlobView& item : getItems(in, "services")) {
        const uint32_t number = getUint(item, "port", std::numeric_limits<uint16_t>::max(), 0);
        if (number != 0 && device.services.find(static_cast<uint16_t>(number)) == nullptr) {
            device.services.insert(static_cast<uint16_t>(number),
                                   ServiceInfo{.first_seen = getTime(item, "first", times),
                                               .last_seen = getTime(item, "last", times),
                                               .banner = getString(item, "banner")});
        }
    }
    return device;
}

std::string_view duplexName(Duplex duplex) { return enumName(kDuplexes, duplex); }

void toBlob(const Port& port, const Clock& clock, BlobBuilder& out) {
    out.addString("switch", port.ref.switch_id);
    out.addString("port", port.ref.name);
    addTime(out, "last_seen", clock, port.last_seen);
    addChangeLog(out, "link", port.link, clock, [&](const LinkState& link) {
        out.addBool("carrier", link.carrier);
        out.addInt64("speed_mbps", link.speed_mbps);
        out.addString("duplex", duplexName(link.duplex));
    });
}

std::optional<Port> portFromBlob(const BlobView& in, const LoadTimes& times) {
    PortRef ref{.switch_id = getString(in, "switch"), .name = getString(in, "port")};
    if (ref.name.empty()) {
        return std::nullopt;
    }
    Port port(std::move(ref));
    port.last_seen = getTime(in, "last_seen", times);
    for (const BlobView& item : getItems(in, "link")) {
        LinkState link;
        link.carrier = getBool(item, "carrier");
        link.speed_mbps = getUint(item, "speed_mbps", std::numeric_limits<uint32_t>::max(), 0);
        link.duplex =
            enumFromName<Duplex>(kDuplexes, getString(item, "duplex")).value_or(Duplex::kUnknown);
        port.link.restore(link, getTime(item, "since", times));
    }
    return port;
}

void toBlob(const Interface& interface, const Clock& clock, BlobBuilder& out) {
    out.addString("network", interface.network);
    addTime(out, "last_seen", clock, interface.last_seen);
    addChangeLog(out, "up", interface.up, clock, [&](bool up) { out.addBool("up", up); });
    addHistory(out, "addrs", interface.addrs, clock,
               [&](const IpPrefix& prefix) { out.addString("prefix", prefix.toString()); });
}

std::optional<Interface> interfaceFromBlob(const BlobView& in, const LoadTimes& times) {
    std::string network = getString(in, "network");
    // The name is an identity, so a longer one is not restored instead of cut.
    if (network.empty() || network.size() > kMaxTextBytes) {
        return std::nullopt;
    }
    Interface interface(std::move(network));
    interface.last_seen = getTime(in, "last_seen", times);
    for (const BlobView& item : getItems(in, "up")) {
        interface.up.restore(getBool(item, "up"), getTime(item, "since", times));
    }
    for (const BlobView& item : getItems(in, "addrs")) {
        if (const auto prefix = IpPrefix::parse(getString(item, "prefix"))) {
            interface.addrs.restore(*prefix, getTime(item, "first", times),
                                    getTime(item, "last", times));
        }
    }
    return interface;
}

void toBlob(const MacAddr& mac, const UserAnnotation& annotation, BlobBuilder& out) {
    out.addString("mac", mac.toString());
    out.addString("name", annotation.name);
    out.addBool("watched", annotation.watched);
    out.addString("description", annotation.description);
    if (annotation.download_mbps) {
        out.addInt64("download_mbps", *annotation.download_mbps);
    }
    if (annotation.upload_mbps) {
        out.addInt64("upload_mbps", *annotation.upload_mbps);
    }
    if (annotation.traffic_severity) {
        out.addString("traffic_severity", severityName(*annotation.traffic_severity));
    }
}

std::optional<std::pair<MacAddr, UserAnnotation>> annotationFromBlob(const BlobView& in) {
    const auto mac = MacAddr::parse(getString(in, "mac"));
    if (!mac) {
        return std::nullopt;
    }
    UserAnnotation annotation{.name = getString(in, "name"),
                              .watched = getBool(in, "watched"),
                              .description = getString(in, "description")};
    // A threshold that is not a whole number in range, or a severity that is not one, makes the
    // record invalid.
    const std::array<std::pair<std::string_view, std::optional<uint32_t>*>, 2> thresholds = {
        {{"download_mbps", &annotation.download_mbps}, {"upload_mbps", &annotation.upload_mbps}}};
    for (const auto& [name, field] : thresholds) {
        if (const auto member = in.find(name)) {
            const auto value = member->asInt64();
            if (!value || *value < 1 || std::cmp_greater(*value, kMaxTrafficMbps)) {
                return std::nullopt;
            }
            *field = static_cast<uint32_t>(*value);
        }
    }
    if (in.find("traffic_severity")) {
        annotation.traffic_severity = severityFromName(getString(in, "traffic_severity"));
        if (!annotation.traffic_severity) {
            return std::nullopt;
        }
    }
    return std::pair{*mac, std::move(annotation)};
}

void toBlob(const IgnoreRule& rule, BlobBuilder& out) {
    out.addInt64("id", rule.id);
    if (rule.type) {
        out.addString("alert_type", alertTypeInfo(*rule.type).name);
    }
    if (rule.subject) {
        const auto subject = out.openTable("subject");
        toBlob(*rule.subject, out);
    }
}

void toBlob(const Mute& mute, BlobBuilder& out) {
    if (mute.until) {
        out.addInt64(
            "until",
            std::chrono::floor<std::chrono::seconds>(*mute.until).time_since_epoch().count());
    }
}

std::optional<Mute> muteFromBlob(const BlobView& in) {
    const auto until = in.find("until");
    if (!until) {
        return Mute{.until = std::nullopt};
    }
    const auto seconds = until->asInt64();
    if (!seconds || *seconds < 0 || *seconds > kMaxEpochSeconds) {
        return std::nullopt;
    }
    return Mute{.until = Clock::WallTime{std::chrono::seconds{*seconds}}};
}

std::optional<IgnoreRule> ignoreRuleFromBlob(const BlobView& in) {
    IgnoreRule rule;
    rule.id = getUint(in, "id", std::numeric_limits<uint32_t>::max(), 0);
    if (rule.id == 0) {
        // Rules are told apart by their id, and 0 is none.
        return std::nullopt;
    }
    if (const auto type = in.find("alert_type")) {
        rule.type = alertTypeFromName(type->asString().value_or(""));
        if (!rule.type) {
            // A rule that cannot be understood must not become a rule that matches more.
            return std::nullopt;
        }
    }
    if (const auto subject = in.find("subject")) {
        rule.subject = subjectFromBlob(*subject);
        if (!rule.subject) {
            return std::nullopt;
        }
    }
    return rule;
}

void toBlob(const Alert& alert, const Clock& clock, BlobBuilder& out) {
    out.addInt64("id", static_cast<int64_t>(alert.id));
    out.addString("alert_type", alertTypeInfo(alert.type).name);
    out.addString("severity", severityName(alert.severity));
    {
        const auto subject = out.openTable("subject");
        toBlob(alert.subject, out);
    }
    out.addString("key", alert.key);
    out.addString("summary", alert.summary);
    {
        const auto details = out.openTable("details");
        for (const Detail& detail : alert.details) {
            out.addString(detail.key, detail.value);
        }
    }
    addTime(out, "first", clock, alert.first);
    addTime(out, "last", clock, alert.last);
    out.addInt64("count", alert.count);
    if (alert.resolved) {
        addTime(out, "resolved", clock, *alert.resolved);
        out.addString("closure", enumName(kClosures, alert.closure));
    }
}

std::optional<Alert> alertFromBlob(const BlobView& in, const LoadTimes& times) {
    Alert alert;
    const auto id = getAlertId(in);
    const auto type = alertTypeFromName(getString(in, "alert_type"));
    const auto member = in.find("subject");
    const auto subject = member ? subjectFromBlob(*member) : std::nullopt;
    if (!id || !type || !subject) {
        return std::nullopt;
    }
    alert.id = *id;
    alert.type = *type;
    alert.subject = *subject;
    alert.severity =
        severityFromName(getString(in, "severity")).value_or(alertTypeInfo(*type).severity);
    alert.key = getString(in, "key");
    if (alert.key.size() > AlertManager::kMaxKeyBytes) {
        return std::nullopt;
    }
    alert.summary = getString(in, "summary");
    if (const auto details = in.find("details")) {
        // The details beyond the limit are dropped here, so that a long line does not allocate
        // them. The cut of the texts is left to AlertManager::restore().
        for (const auto& [key, value] : details->children()) {
            if (alert.details.size() >= AlertManager::kMaxDetails) {
                break;
            }
            if (const auto text = value.asString()) {
                alert.details.push_back(
                    Detail{.key = std::string(key), .value = std::string(*text)});
            }
        }
    }
    alert.first = getTime(in, "first", times);
    alert.last = getTime(in, "last", times);
    alert.count = getUint(in, "count", std::numeric_limits<uint32_t>::max(), 1);
    alert.resolved = getOptionalTime(in, "resolved", times);
    alert.closure =
        enumFromName<Closure>(kClosures, getString(in, "closure")).value_or(Closure::kRecovered);
    return alert;
}

}  // namespace marmot
