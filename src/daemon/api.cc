#include "daemon/api.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <map>
#include <memory>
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
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "core/utf8.h"
#include "daemon/serialize.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

namespace {

/// Answers with the status @p status and an `error` member that says why.
UbusStatus fail(BlobBuilder& reply, UbusStatus status, std::string_view message) {
    reply.addString("error", message);
    return status;
}

/// Answers a call that needs the storage while there is none.
UbusStatus storageUnavailable(BlobBuilder& reply) {
    return fail(reply, UbusStatus::kNotSupported, "storage unavailable");
}

/// Answers a call that changes user data while `user.jsonl` is kept as it is.
UbusStatus userFileDamaged(BlobBuilder& reply) {
    return fail(reply, UbusStatus::kNotSupported,
                "user data could not be completely restored: fix or remove user.jsonl, then "
                "restart marmotd");
}

/// Answers a call whose change is made in RAM but could not be written.
UbusStatus notSaved(BlobBuilder& reply, std::string_view reason) {
    return fail(reply, UbusStatus::kUnknownError,
                "changed in memory, not saved: " + std::string(reason));
}

/// Reads the optional string argument @p key. Returns false if it has another type.
bool readString(const BlobView& request, std::string_view key, std::optional<std::string>& out) {
    const auto member = request.find(key);
    if (!member) {
        return true;
    }
    const auto text = member->asString();
    if (!text) {
        return false;
    }
    out = std::string(*text);
    return true;
}

/// Reads the optional non-negative integer argument @p key. Returns false if it has another
/// type or is negative.
bool readCount(const BlobView& request, std::string_view key, std::optional<uint64_t>& out) {
    const auto member = request.find(key);
    if (!member) {
        return true;
    }
    const auto number = member->asInt64();
    if (!number || *number < 0) {
        return false;
    }
    out = static_cast<uint64_t>(*number);
    return true;
}

/// The settings of the traffic rule in a `device_set` request. One that is not given is empty,
/// 0 or an empty string clears.
struct TrafficArguments {
    std::optional<uint32_t> download_mbps;     ///< The download threshold.
    std::optional<uint32_t> upload_mbps;       ///< The upload threshold.
    std::optional<std::string> severity_name;  ///< The severity of the alerts.
};

/// Reads the threshold @p key of the traffic rule from @p request into @p out, 0 or from 1 to
/// kMaxTrafficMbps. Returns what is wrong, or std::nullopt.
std::optional<std::string> readThreshold(const BlobView& request, std::string_view key,
                                         std::optional<uint32_t>& out) {
    std::optional<uint64_t> value;
    if (!readCount(request, key, value) || value.value_or(0) > kMaxTrafficMbps) {
        return std::string(key) + " must be from 1 to " + std::to_string(kMaxTrafficMbps) +
               ", or 0 to clear it";
    }
    if (value) {
        out = static_cast<uint32_t>(*value);
    }
    return std::nullopt;
}

/// Reads the settings of the traffic rule from @p request into @p out. Returns what is wrong, or
/// std::nullopt.
std::optional<std::string> readTraffic(const BlobView& request, TrafficArguments& out) {
    if (const auto bad = readThreshold(request, "download_mbps", out.download_mbps)) {
        return bad;
    }
    if (const auto bad = readThreshold(request, "upload_mbps", out.upload_mbps)) {
        return bad;
    }
    if (!readString(request, "traffic_severity", out.severity_name) ||
        (out.severity_name && !out.severity_name->empty() &&
         !severityFromName(*out.severity_name))) {
        return "traffic_severity must be info, warning or critical, or empty to clear it";
    }
    return std::nullopt;
}

/// Tells whether @p traffic has a setting that is given.
bool anyTraffic(const TrafficArguments& traffic) {
    return traffic.download_mbps || traffic.upload_mbps || traffic.severity_name;
}

/// Sets the settings of @p traffic that are given in @p annotation, and clears the ones that are
/// 0 or empty.
void setTraffic(const TrafficArguments& traffic, UserAnnotation& annotation) {
    if (traffic.download_mbps) {
        annotation.download_mbps =
            *traffic.download_mbps == 0 ? std::nullopt : traffic.download_mbps;
    }
    if (traffic.upload_mbps) {
        annotation.upload_mbps = *traffic.upload_mbps == 0 ? std::nullopt : traffic.upload_mbps;
    }
    if (traffic.severity_name) {
        annotation.traffic_severity = severityFromName(*traffic.severity_name);
    }
}

/// Tells whether @p alert is in the state @p state of the call `alerts`: `open` are the open ones
/// and `resolved` all the others.
bool inState(const std::string& state, const Alert& alert) {
    return (state == "open") == isOpen(alert);
}

/// Reads the required argument `mac`.
std::optional<MacAddr> readMac(const BlobView& request) {
    const auto member = request.find("mac");
    const auto text = member ? member->asString() : std::nullopt;
    return text ? MacAddr::parse(*text) : std::nullopt;
}

/// The part of a list that a request asks for.
struct Page {
    size_t offset = 0;                 ///< Items to skip.
    size_t limit = kDefaultListLimit;  ///< Items to return, at most kMaxListLimit.
};

/// Reads `offset` and `limit` of a list call, or returns std::nullopt if one is not a count.
std::optional<Page> readPage(const BlobView& request) {
    std::optional<uint64_t> offset;
    std::optional<uint64_t> limit;
    if (!readCount(request, "offset", offset) || !readCount(request, "limit", limit)) {
        return std::nullopt;
    }
    Page page;
    // A count above what a size_t holds (a 32-bit router) is past every list anyway.
    page.offset = static_cast<size_t>(
        std::min<uint64_t>(offset.value_or(0), std::numeric_limits<size_t>::max()));
    page.limit =
        static_cast<size_t>(std::min<uint64_t>(limit.value_or(kDefaultListLimit), kMaxListLimit));
    return page;
}

/// Adds the members that every list reply has.
void addPage(BlobBuilder& reply, const Page& page, size_t total) {
    reply.addInt64("total", static_cast<int64_t>(total));
    reply.addInt64("offset", static_cast<int64_t>(page.offset));
    reply.addInt64("limit", static_cast<int64_t>(page.limit));
}

/// Returns the part of @p items that @p page selects.
template <typename Item>
std::vector<const Item*> slice(const std::vector<const Item*>& items, const Page& page) {
    if (page.offset >= items.size()) {
        return {};
    }
    const size_t end = std::min(items.size(), page.offset + page.limit);
    return {items.begin() + static_cast<std::ptrdiff_t>(page.offset),
            items.begin() + static_cast<std::ptrdiff_t>(end)};
}

/// Adds what a reader of a device wants besides its stored record: the display name, whether
/// the user watches it and its presence, if known.
void addDeviceExtras(BlobBuilder& out, const Inventory& inventory, const Device& device) {
    out.addString("name", inventory.displayName(device.mac));
    out.addBool("watched", inventory.watched(device.mac));
    if (const auto online = device.online.current()) {
        out.addBool("now_online", *online);
    }
}

/// Adds the summary of a device for a list: what a reader needs to show a row, none of the
/// timelines, services and histories, which `device` has.
void addDeviceSummary(BlobBuilder& out, const Inventory& inventory, const Device& device,
                      const Clock& clock) {
    out.addString("mac", device.mac.toString());
    out.addString("name", inventory.displayName(device.mac));
    out.addBool("watched", inventory.watched(device.mac));
    out.addBool("randomized", device.mac.locallyAdministered());
    out.addInt64("first_seen", toEpochSeconds(clock, device.first_seen));
    out.addInt64("last_seen", toEpochSeconds(clock, device.last_seen));
    if (const auto online = device.online.current()) {
        out.addBool("now_online", *online);
    }
    {
        const auto addresses = out.openArray("addresses");
        for (const auto& entry : device.addrs) {
            out.addString("", entry.value.toString());
        }
    }
    if (device.wifi) {
        out.addString("ssid", device.wifi->ssid);
    }
    if (const auto* port = device.attached.newest()) {
        const auto table = out.openTable("attached");
        out.addString("switch", port->value.switch_id);
        out.addString("port", port->value.name);
    }
}

/// Adds the annotation of @p mac as the table `annotation`, if it has one.
void addAnnotation(BlobBuilder& out, const Inventory& inventory, const MacAddr& mac) {
    const auto found = inventory.annotations().find(mac);
    if (found == inventory.annotations().end()) {
        return;
    }
    const auto table = out.openTable("annotation");
    out.addString("name", found->second.name);
    out.addBool("watched", found->second.watched);
    out.addString("description", found->second.description);
    if (found->second.download_mbps) {
        out.addInt64("download_mbps", *found->second.download_mbps);
    }
    if (found->second.upload_mbps) {
        out.addInt64("upload_mbps", *found->second.upload_mbps);
    }
    if (found->second.traffic_severity) {
        out.addString("traffic_severity", severityName(*found->second.traffic_severity));
    }
}

/// Adds the state of a device that is only in RAM: the lease and the Wi-Fi association.
void addCurrentState(BlobBuilder& out, const Device& device, const Clock& clock) {
    if (device.lease) {
        const auto table = out.openTable("lease");
        out.addString("ip", device.lease->ip.toString());
        out.addInt64("expires", toEpochSeconds(clock, device.lease->expires));
    }
    if (device.wifi) {
        const auto table = out.openTable("wifi");
        out.addString("ap_iface", device.wifi->ap_iface);
        out.addString("ssid", device.wifi->ssid);
        out.addInt64("signal_dbm", device.wifi->signal_dbm);
        out.addInt64("rate_kbps", device.wifi->rate_kbps);
    }
    if (const auto port = device.attached.current()) {
        const auto table = out.openTable("attached_now");
        out.addString("switch", port->switch_id);
        out.addString("port", port->name);
    }
}

/// Adds the current link state, the counters and the online devices of a port, which are only
/// in RAM.
void addPortState(BlobBuilder& out, const Inventory& inventory, const Port& port,
                  const std::vector<const Device*>& devices) {
    if (const auto link = port.link.current()) {
        const auto table = out.openTable("link_now");
        out.addBool("carrier", link->carrier);
        out.addInt64("speed_mbps", link->speed_mbps);
        out.addString("duplex", duplexName(link->duplex));
    }
    {
        const auto list = out.openArray("devices");
        for (const Device* device : devices) {
            const auto entry = out.openTable("");
            out.addString("mac", device->mac.toString());
            out.addString("name", inventory.displayName(device->mac));
        }
    }
    if (!port.neighbor.empty()) {
        out.addString("neighbor", port.neighbor);
    }
    const auto table = out.openTable("counters");
    out.addInt64("rx_bytes", static_cast<int64_t>(port.counters.rx_bytes));
    out.addInt64("tx_bytes", static_cast<int64_t>(port.counters.tx_bytes));
    out.addInt64("rx_packets", static_cast<int64_t>(port.counters.rx_packets));
    out.addInt64("tx_packets", static_cast<int64_t>(port.counters.tx_packets));
    out.addInt64("rx_errors", static_cast<int64_t>(port.counters.rx_errors));
    out.addInt64("tx_errors", static_cast<int64_t>(port.counters.tx_errors));
}

/// Tells whether @p text has a control character: C0 or DEL.
bool hasControlCharacter(std::string_view text) {
    return std::ranges::any_of(text, [](char c) {
        const auto byte = static_cast<unsigned char>(c);
        return byte < 0x20U || byte == 0x7FU;
    });
}

/// Checks a text that the user sets: valid UTF-8, no control characters and at most
/// @p max_bytes. Returns the reason if it is not.
std::optional<std::string> textProblem(std::string_view field, const std::string& text,
                                       size_t max_bytes) {
    if (text.size() > max_bytes) {
        return std::string(field) + " is longer than " + std::to_string(max_bytes) + " bytes";
    }
    if (!isValidUtf8(text)) {
        return std::string(field) + " is not valid UTF-8";
    }
    if (hasControlCharacter(text)) {
        return std::string(field) + " has a control character";
    }
    return std::nullopt;
}

/// Checks the strings of a subject that the user names, as for any text. Returns the reason if
/// one is not fine.
std::optional<std::string> subjectProblem(const Subject& subject) {
    if (const auto* port = std::get_if<PortRef>(&subject)) {
        return textProblem("switch", port->switch_id, kMaxTextBytes).or_else([&] {
            return textProblem("port", port->name, kMaxTextBytes);
        });
    }
    if (const auto* sw = std::get_if<SwitchId>(&subject)) {
        return textProblem("switch", sw->id, kMaxTextBytes);
    }
    if (const auto* network = std::get_if<NetworkName>(&subject)) {
        return textProblem("network", network->name, kMaxTextBytes);
    }
    return std::nullopt;
}

/// The shortest and the longest period of a `metrics` query, in seconds.
constexpr uint64_t kMinMetricsPeriod = 60;
constexpr uint64_t kMaxMetricsPeriod = 86400;
/// The period of a `metrics` query that names none, in seconds.
constexpr uint64_t kDefaultMetricsPeriod = 3600;
/// The most points that a `metrics` query returns, and how many it returns by default.
constexpr uint64_t kMaxMetricsPoints = 360;
constexpr uint64_t kDefaultMetricsPoints = 120;

/// Tells whether something happened to @p a later than to @p b, with the higher id deciding a tie.
/// The activity of an alert is when it resolved, or else when it opened.
bool happenedLater(const Alert& a, const Alert& b) {
    const TimePoint at = a.resolved.value_or(a.first);
    const TimePoint bt = b.resolved.value_or(b.first);
    return at != bt ? at > bt : a.id > b.id;
}

}  // namespace

MarmotApi::~MarmotApi() = default;

std::expected<std::unique_ptr<MarmotApi>, std::string> MarmotApi::create(UbusConnection& connection,
                                                                         ApiServices services) {
    std::unique_ptr<MarmotApi> api(new MarmotApi(std::move(services)));
    auto object = UbusObject::add(connection, "marmot", api->methods());
    if (!object) {
        return std::unexpected(std::move(object.error()));
    }
    api->object_ = std::move(*object);
    return api;
}

std::vector<UbusObject::Method> MarmotApi::methods() {
    using Handler = UbusStatus (MarmotApi::*)(const BlobView&, BlobBuilder&) const;
    const std::array<std::pair<const char*, Handler>, 16> table = {{
        {"status", &MarmotApi::status},
        {"devices", &MarmotApi::devices},
        {"device", &MarmotApi::device},
        {"ports", &MarmotApi::ports},
        {"alerts", &MarmotApi::alerts},
        {"metrics", &MarmotApi::metrics},
        {"module_device", &MarmotApi::moduleDevice},
        {"reload", &MarmotApi::reload},
        {"device_set", &MarmotApi::deviceSet},
        {"alert_disregard", &MarmotApi::alertDisregard},
        {"ignore_list", &MarmotApi::ignoreList},
        {"ignore_add", &MarmotApi::ignoreAdd},
        {"ignore_del", &MarmotApi::ignoreDel},
        {"forget_device", &MarmotApi::forgetDevice},
        {"test_notification", &MarmotApi::testNotification},
        {"notifications_mute", &MarmotApi::notificationsMute},
    }};
    std::vector<UbusObject::Method> methods;
    methods.reserve(table.size());
    for (const auto& [name, handler] : table) {
        methods.push_back(UbusObject::Method{
            .name = name, .handler = [this, handler](const BlobView& request, BlobBuilder& reply) {
                return (this->*handler)(request, reply);
            }});
    }
    return methods;
}

UbusStatus MarmotApi::status(const BlobView& /*request*/, BlobBuilder& reply) const {
    services_.status(reply);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::devices(const BlobView& request, BlobBuilder& reply) const {
    const auto page = readPage(request);
    if (!page) {
        return fail(reply, UbusStatus::kInvalidArgument, "offset and limit must be counts");
    }
    const Inventory& inventory = services_.core.inventory;
    std::vector<const Device*> all;
    inventory.devices().forEach([&](const MacAddr&, const Device& item) { all.push_back(&item); });
    addPage(reply, *page, all.size());
    const auto list = reply.openArray("devices");
    for (const Device* item : slice(all, *page)) {
        const auto entry = reply.openTable("");
        addDeviceSummary(reply, inventory, *item, services_.clock);
    }
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::device(const BlobView& request, BlobBuilder& reply) const {
    const auto mac = readMac(request);
    if (!mac) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "mac must be an address aa:bb:cc:dd:ee:ff");
    }
    const Inventory& inventory = services_.core.inventory;
    const Device* found = inventory.device(*mac);
    if (found == nullptr && !inventory.annotations().contains(*mac)) {
        return fail(reply, UbusStatus::kNotFound, "no such device");
    }
    if (found != nullptr) {
        toBlob(*found, inventory, services_.clock, reply);
        addDeviceExtras(reply, inventory, *found);
        addCurrentState(reply, *found, services_.clock);
        // A module that is named like a member of the core, such as `wifi`, must not hide it,
        // so the tables of the modules are inside one of their own.
        const auto modules = reply.openTable("modules");
        for (const Module* module : services_.modules()) {
            const auto table = reply.openTable(module->name());
            module->deviceDetail(*mac, reply);
        }
    } else {
        reply.addString("mac", mac->toString());
    }
    addAnnotation(reply, inventory, *mac);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::moduleDevice(const BlobView& request, BlobBuilder& reply) const {
    std::optional<std::string> name;
    const auto mac = readMac(request);
    if (!readString(request, "module", name) || !name || !mac) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "module must be a name, mac an address aa:bb:cc:dd:ee:ff");
    }
    const Module* module = services_.module(*name);
    if (module == nullptr) {
        return fail(reply, UbusStatus::kNotFound, "no such running module");
    }
    if (services_.core.inventory.device(*mac) == nullptr) {
        return fail(reply, UbusStatus::kNotFound, "no such device");
    }
    module->deviceQuery(*mac, reply);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::ports(const BlobView& request, BlobBuilder& reply) const {
    const auto page = readPage(request);
    if (!page) {
        return fail(reply, UbusStatus::kInvalidArgument, "offset and limit must be counts");
    }
    std::optional<std::string> switch_id;
    std::optional<std::string> port_name;
    if (!readString(request, "switch", switch_id) || !readString(request, "port", port_name) ||
        (switch_id && !port_name)) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "switch and port must be strings, switch only with port");
    }
    if (port_name) {
        if (const auto problem =
                subjectProblem(PortRef{.switch_id = switch_id.value_or(""), .name = *port_name})) {
            return fail(reply, UbusStatus::kInvalidArgument, *problem);
        }
    }
    const Inventory& inventory = services_.core.inventory;
    std::map<PortRef, std::vector<const Device*>> attached;
    inventory.devices().forEach([&](const MacAddr&, const Device& item) {
        if (const auto port = item.attached.current(); port && item.online.current() == true) {
            attached[*port].push_back(&item);
        }
    });
    std::vector<const Port*> all;
    inventory.ports().forEach([&](const PortRef& ref, const Port& item) {
        if (!port_name || ref == PortRef{.switch_id = switch_id.value_or(""), .name = *port_name}) {
            all.push_back(&item);
        }
    });
    addPage(reply, *page, all.size());
    {
        const auto list = reply.openArray("ports");
        for (const Port* item : slice(all, *page)) {
            const auto entry = reply.openTable("");
            toBlob(*item, services_.clock, reply);
            const auto found = attached.find(item->ref);
            addPortState(reply, inventory, *item,
                         found == attached.end() ? std::vector<const Device*>{} : found->second);
        }
    }
    {
        const auto list = reply.openArray("switches");
        for (const auto& [id, item] : inventory.switches()) {
            const auto entry = reply.openTable("");
            reply.addString("id", id);
            reply.addString("address", item.addr.toString());
            reply.addString("name", item.sys_name);
        }
    }
    const auto interfaces = reply.openArray("interfaces");
    inventory.interfaces().forEach([&](const std::string&, const Interface& item) {
        const auto entry = reply.openTable("");
        toBlob(item, services_.clock, reply);
        if (const auto up = item.up.current()) {
            reply.addBool("up_now", *up);
        }
        reply.addBool("monitored", std::ranges::any_of(inventory.monitoredNetworks(),
                                                       [&](const NetworkName& network) {
                                                           return network.name == item.network;
                                                       }));
    });
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::alerts(const BlobView& request, BlobBuilder& reply) const {
    const auto page = readPage(request);
    std::optional<std::string> state;
    if (!page || !readString(request, "state", state) ||
        (state && *state != "open" && *state != "resolved" && *state != "all")) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "offset and limit must be counts, state open, resolved or all");
    }
    std::optional<Subject> subject;
    if (const auto member = request.find("subject")) {
        subject = subjectFromBlob(*member);
        if (!subject || std::holds_alternative<std::monostate>(*subject)) {
            return fail(reply, UbusStatus::kInvalidArgument, "invalid subject");
        }
        if (const auto problem = subjectProblem(*subject)) {
            return fail(reply, UbusStatus::kInvalidArgument, *problem);
        }
    }
    std::vector<const Alert*> matching;
    services_.core.alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if ((!subject || alert.subject == *subject) &&
            (!state || *state == "all" || inState(*state, alert))) {
            matching.push_back(&alert);
        }
    });
    std::ranges::sort(matching,
                      [](const Alert* a, const Alert* b) { return happenedLater(*a, *b); });
    addPage(reply, *page, matching.size());
    const auto list = reply.openArray("alerts");
    for (const Alert* alert : slice(matching, *page)) {
        const auto entry = reply.openTable("");
        toBlob(*alert, services_.clock, reply);
        reply.addBool("open", isOpen(*alert));
        reply.addBool("disregardable", isOpen(*alert) && alertTypeInfo(alert->type).disregardable);
        reply.addBool("resolution_pending", alert->resolving_since.has_value());
    }
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::metrics(const BlobView& request, BlobBuilder& reply) const {
    std::optional<std::string> name;
    std::optional<std::string> id;
    std::optional<uint64_t> period;
    std::optional<uint64_t> points;
    if (!readString(request, "module", name) || !name || !readString(request, "series", id) ||
        !readCount(request, "period", period) || !readCount(request, "points", points)) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "module and series must be names, period and points counts");
    }
    if (period.value_or(kDefaultMetricsPeriod) < kMinMetricsPeriod ||
        period.value_or(kDefaultMetricsPeriod) > kMaxMetricsPeriod ||
        points.value_or(kDefaultMetricsPoints) < 1 ||
        points.value_or(kDefaultMetricsPoints) > kMaxMetricsPoints) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "period must be 60 to 86400 seconds, points 1 to 360");
    }
    const Module* module = services_.module(*name);
    if (module == nullptr) {
        return fail(reply, UbusStatus::kNotFound, "no such running module");
    }
    if (!id) {
        const auto list = reply.openArray("series");
        module->forEachSeries([&](std::string_view series_id, const Series& series) {
            const auto entry = reply.openTable("");
            reply.addString("id", series_id);
            if (const auto last = series.last()) {
                reply.addDouble("last", last->value);
                reply.addInt64("time", toEpochSeconds(services_.clock, last->time));
            }
        });
        return UbusStatus::kOk;
    }
    const Series* series = module->series(*id);
    if (series == nullptr) {
        return fail(reply, UbusStatus::kNotFound, "no such series");
    }
    const TimePoint now = services_.clock.monotonicNow();
    const auto result = series->query(
        now - std::chrono::seconds(static_cast<int64_t>(period.value_or(kDefaultMetricsPeriod))),
        now, static_cast<size_t>(points.value_or(kDefaultMetricsPoints)));
    reply.addString("id", *id);
    reply.addInt64("step", std::chrono::duration_cast<std::chrono::seconds>(result.step).count());
    const auto list = reply.openArray("points");
    for (const SeriesPoint& point : result.points) {
        const auto pair = reply.openArray("");
        reply.addInt64("", toEpochSeconds(services_.clock, point.time));
        reply.addDouble("", point.value);
    }
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::reload(const BlobView& /*request*/, BlobBuilder& reply) const {
    const ReloadResult result = services_.reload();
    reply.addBool("ok", result.accepted);
    const auto list = reply.openArray("warnings");
    for (const std::string& warning : result.warnings) {
        reply.addString("", warning);
    }
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::testNotification(const BlobView& request, BlobBuilder& reply) const {
    std::optional<std::string> channel;
    if (!readString(request, "channel", channel) || !channel ||
        textProblem("channel", *channel, kMaxTextBytes)) {
        return fail(reply, UbusStatus::kInvalidArgument, "channel must be the name of a channel");
    }
    switch (services_.test_notification(*channel)) {
        case TestStart::kStarted:
            break;
        case TestStart::kNoChannel:
            return fail(reply, UbusStatus::kNotFound, "no such channel, or it is disabled");
        case TestStart::kBusy:
            return fail(reply, UbusStatus::kNotSupported,
                        "a test of this channel is still running");
    }
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::notificationsMute(const BlobView& request, BlobBuilder& reply) const {
    const auto member = request.find("mute");
    const std::optional<bool> requested = member ? member->asBool() : std::nullopt;
    // Used only once the request is known to have it.
    const bool mute = requested.value_or(false);
    std::optional<uint64_t> minutes;
    if (!requested || !readCount(request, "minutes", minutes) ||
        (minutes && (!mute || *minutes < 1 || *minutes > kMaxMuteMinutes))) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "mute must be a boolean, minutes a count from 1 to 1440 with mute true");
    }
    if (!services_.persistence.storageAvailable()) {
        return storageUnavailable(reply);
    }
    if (!services_.persistence.userWritable()) {
        return userFileDamaged(reply);
    }
    if (mute) {
        services_.core.mute = Mute{.until = minutes.transform([&](uint64_t count) {
            return services_.clock.wallNow() + std::chrono::minutes{count};
        })};
        services_.discard_notifications();
    } else {
        services_.core.mute.reset();
    }
    if (const auto saved = services_.persistence.userChanged(); !saved) {
        return notSaved(reply, saved.error());
    }
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::deviceSet(const BlobView& request, BlobBuilder& reply) const {
    const auto mac = readMac(request);
    std::optional<std::string> name;
    std::optional<std::string> description;
    if (!mac || !readString(request, "name", name) ||
        !readString(request, "description", description)) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "mac must be an address, name and description strings");
    }
    std::optional<bool> watched;
    if (const auto member = request.find("watched")) {
        watched = member->asBool();
        if (!watched) {
            return fail(reply, UbusStatus::kInvalidArgument, "watched must be a boolean");
        }
    }
    TrafficArguments traffic;
    if (const auto bad = readTraffic(request, traffic)) {
        return fail(reply, UbusStatus::kInvalidArgument, *bad);
    }
    if (!name && !description && !watched && !anyTraffic(traffic)) {
        return fail(reply, UbusStatus::kInvalidArgument, "nothing to set");
    }
    const auto problem =
        (name ? textProblem("name", *name, kMaxTextBytes) : std::nullopt).or_else([&] {
            return description ? textProblem("description", *description, kMaxDescriptionBytes)
                               : std::nullopt;
        });
    if (problem) {
        return fail(reply, UbusStatus::kInvalidArgument, *problem);
    }
    if (!services_.persistence.storageAvailable()) {
        return storageUnavailable(reply);
    }
    if (!services_.persistence.userWritable()) {
        return userFileDamaged(reply);
    }
    Inventory& inventory = services_.core.inventory;
    UserAnnotation annotation;
    if (const auto existing = inventory.annotations().find(*mac);
        existing != inventory.annotations().end()) {
        annotation = existing->second;
    }
    annotation.name = name.value_or(annotation.name);
    annotation.description = description.value_or(annotation.description);
    annotation.watched = watched.value_or(annotation.watched);
    setTraffic(traffic, annotation);
    if (annotation.empty()) {
        // Nothing is left to keep.
        inventory.removeAnnotation(*mac);
    } else if (!inventory.annotate(*mac, std::move(annotation))) {
        return fail(reply, UbusStatus::kNotSupported, "too many annotated devices");
    }
    services_.persistence.importantChange();
    if (const auto saved = services_.persistence.userChanged(); !saved) {
        return notSaved(reply, saved.error());
    }
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::alertDisregard(const BlobView& request, BlobBuilder& reply) const {
    std::optional<uint64_t> id;
    if (!readCount(request, "id", id) || !id) {
        return fail(reply, UbusStatus::kInvalidArgument, "id must be an alert id");
    }
    const Alert* alert = services_.core.alerts.find(*id);
    if (alert == nullptr) {
        return fail(reply, UbusStatus::kNotFound, "no such alert");
    }
    const AlertType type = alert->type;
    const Subject subject = alert->subject;
    if (!services_.core.alerts.disregard(*id)) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "the alert is not open or cannot be disregarded");
    }
    services_.core.bus.publish(AlertDisregarded{.type = type, .subject = subject});
    services_.persistence.importantChange();
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::ignoreList(const BlobView& /*request*/, BlobBuilder& reply) const {
    const auto list = reply.openArray("rules");
    for (const IgnoreRule& rule : services_.core.alerts.ignoreRules()) {
        const auto entry = reply.openTable("");
        toBlob(rule, reply);
    }
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::ignoreAdd(const BlobView& request, BlobBuilder& reply) const {
    std::optional<std::string> type_name;
    std::optional<AlertType> type;
    std::optional<Subject> subject;
    bool valid = readString(request, "alert_type", type_name);
    if (valid && type_name) {
        type = alertTypeFromName(*type_name);
        valid = type.has_value();
    }
    if (const auto member = request.find("subject"); valid && member) {
        subject = subjectFromBlob(*member);
        valid = subject.has_value() && !std::holds_alternative<std::monostate>(*subject);
        if (valid) {
            if (const auto problem = subjectProblem(*subject)) {
                return fail(reply, UbusStatus::kInvalidArgument, *problem);
            }
        }
    }
    if (!valid || (!type && !subject)) {
        return fail(reply, UbusStatus::kInvalidArgument, "invalid alert_type, subject or both");
    }
    if (!services_.persistence.storageAvailable()) {
        return storageUnavailable(reply);
    }
    if (!services_.persistence.userWritable()) {
        return userFileDamaged(reply);
    }
    const auto id = services_.core.alerts.addIgnore(type, std::move(subject));
    if (!id) {
        return fail(reply, UbusStatus::kNotSupported, "too many ignore rules");
    }
    services_.persistence.importantChange();
    if (const auto saved = services_.persistence.userChanged(); !saved) {
        return notSaved(reply, saved.error());
    }
    reply.addInt64("id", *id);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::ignoreDel(const BlobView& request, BlobBuilder& reply) const {
    std::optional<uint64_t> id;
    if (!readCount(request, "id", id) || !id || *id > std::numeric_limits<uint32_t>::max()) {
        return fail(reply, UbusStatus::kInvalidArgument, "id must be a rule id");
    }
    if (!services_.persistence.storageAvailable()) {
        return storageUnavailable(reply);
    }
    if (!services_.persistence.userWritable()) {
        return userFileDamaged(reply);
    }
    if (!services_.core.alerts.removeIgnore(static_cast<uint32_t>(*id))) {
        return fail(reply, UbusStatus::kNotFound, "no such rule");
    }
    if (const auto saved = services_.persistence.userChanged(); !saved) {
        return notSaved(reply, saved.error());
    }
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

UbusStatus MarmotApi::forgetDevice(const BlobView& request, BlobBuilder& reply) const {
    const auto mac = readMac(request);
    if (!mac) {
        return fail(reply, UbusStatus::kInvalidArgument,
                    "mac must be an address aa:bb:cc:dd:ee:ff");
    }
    if (!services_.persistence.storageAvailable()) {
        return storageUnavailable(reply);
    }
    if (!services_.persistence.userWritable()) {
        return userFileDamaged(reply);
    }
    if (!services_.core.inventory.forgetDevice(*mac)) {
        return fail(reply, UbusStatus::kNotFound, "no such device");
    }
    services_.persistence.importantChange();
    if (const auto saved = services_.persistence.userChanged(); !saved) {
        return notSaved(reply, saved.error());
    }
    reply.addBool("ok", true);
    return UbusStatus::kOk;
}

}  // namespace marmot
