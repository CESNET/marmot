#include "core/inventory.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/capped.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/history.h"
#include "core/input.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "core/utf8.h"

namespace marmot {
namespace {

using std::chrono::minutes;

constexpr Duration kAttachmentHold = minutes{5};

/// How long an OS label or a source stays without a new observation.
constexpr Duration kOsExpiry = std::chrono::hours{24 * 7};

/// Adds one to @p count unless it is at the largest value already.
void increment(uint32_t& count) {
    if (count < std::numeric_limits<uint32_t>::max()) {
        ++count;
    }
}

/// Moves @p time back by @p correction if it is earlier than @p limit.
void shift(TimePoint& time, TimePoint limit, Duration correction) {
    if (time < limit) {
        time -= correction;
    }
}

/// Cuts the labels of loaded OS findings, and drops the ones that are empty or now equal.
void cutLabels(OsFindings& findings) {
    CappedMap<std::string, OsObservation> labels(kMaxOsLabels);
    findings.labels.forEach([&](const std::string& label, const OsObservation& observation) {
        const std::string text = cutUtf8(label, kMaxTextBytes);
        if (!text.empty() && labels.find(text) == nullptr) {
            labels.insert(text, observation);
        }
    });
    findings.labels = std::move(labels);
}

/// Returns @p model with its texts cut, or std::nullopt if a part is empty then.
std::optional<DeviceModel> cutModel(const DeviceModel& model) {
    DeviceModel cut{.service = cutUtf8(model.service, kMaxTextBytes),
                    .key = cutUtf8(model.key, kMaxTextBytes),
                    .text = cutUtf8(model.text, kMaxTextBytes)};
    if (cut.service.empty() || cut.key.empty() || cut.text.empty()) {
        return std::nullopt;
    }
    return cut;
}

/// Cuts the strings of a loaded device like the mutators cut what they are given.
void cutStrings(Device& dev) {
    dev.client_id = cutUtf8(dev.client_id, kMaxTextBytes);
    History<Name> names(kMaxNames);
    for (const auto& entry : dev.names) {
        std::string text = cutUtf8(entry.value.text, kMaxTextBytes);
        if (!text.empty()) {
            names.restore(Name{.source = entry.value.source, .text = std::move(text)},
                          entry.first_seen, entry.last_seen);
        }
    }
    dev.names = std::move(names);
    History<DeviceModel> models(kMaxModels);
    for (const auto& entry : dev.models) {
        if (const auto cut = cutModel(entry.value)) {
            models.restore(*cut, entry.first_seen, entry.last_seen);
        }
    }
    dev.models = std::move(models);
    ChangeLog<PortRef> attached(kMaxAttachedEntries);
    for (const auto& entry : dev.attached) {
        attached.restore(cutPort(entry.value), entry.since);
    }
    dev.attached = std::move(attached);
    dev.services.forEach([](uint16_t, ServiceInfo& service) {
        service.banner = cutUtf8(service.banner, kMaxBannerBytes);
    });
    for (std::optional<OsFindings>& slot : dev.os) {
        if (slot) {
            cutLabels(*slot);
        }
    }
}

}  // namespace

Inventory::Inventory(const Clock& clock, EventBus& bus, const Limits& limits)
    : clock_(clock),
      bus_(bus),
      start_(clock.monotonicNow()),
      devices_(limits.max_devices),
      max_annotations_(limits.max_annotations),
      restore_annotations_(limits.restore_annotations),
      ports_(kMaxPorts),
      interfaces_(kMaxInterfaces) {
    available_.fill(true);
}

void Inventory::setLimits(const Limits& limits) {
    devices_.setCapacity(limits.max_devices);
    max_annotations_ = limits.max_annotations;
    restore_annotations_ = limits.restore_annotations;
}

void Inventory::setMonitoredNetworks(std::vector<NetworkName> networks) {
    monitored_ = std::move(networks);
}

bool Inventory::monitoredNetdev(std::string_view netdev) const {
    // An interface without a device has an empty one, which is no netdev.
    if (netdev.empty()) {
        return false;
    }
    return std::ranges::any_of(monitored_, [&](const NetworkName& network) {
        const Interface* interface = interfaces_.find(network.name);
        return interface != nullptr &&
               (interface->device == netdev ||
                std::ranges::find(interface->members, netdev) != interface->members.end());
    });
}

bool Inventory::monitoredIp(const IpAddr& ip) const {
    return std::ranges::any_of(monitored_, [&](const NetworkName& network) {
        const Interface* interface = interfaces_.find(network.name);
        return interface != nullptr &&
               std::ranges::any_of(interface->prefixes,
                                   [&](const IpPrefix& prefix) { return prefix.contains(ip); });
    });
}

bool Inventory::monitoredPort(const PortRef& port) const {
    return !port.switch_id.empty() || monitoredNetdev(port.name);
}

bool Inventory::monitoredNetwork(const std::string& network) const {
    return std::ranges::any_of(monitored_,
                               [&](const NetworkName& name) { return name.name == network; });
}

Device* Inventory::findOrCreate(const MacAddr& mac, bool& created) {
    if (Device* known = devices_.find(mac)) {
        return known;
    }
    if (devices_.overfull()) {
        // The limit was lowered: nothing is evicted, and new devices wait until there are fewer.
        ++devices_dropped_;
        return nullptr;
    }
    if (devices_.full()) {
        // The device seen longest ago among those that are offline or unknown and unannotated.
        const std::optional<MacAddr> victim = devices_.victim(
            [this](const MacAddr& key, const Device& dev) -> std::optional<TimePoint> {
                if (dev.online.current().value_or(false) || annotations_.contains(key)) {
                    return std::nullopt;
                }
                return dev.last_seen;
            });
        if (!victim) {
            ++devices_dropped_;
            return nullptr;
        }
        removeDevice(*victim);
    }
    Device* dev = devices_.insert(mac, Device(mac));
    if (dev == nullptr) {
        return nullptr;
    }
    dev->first_seen = clock_.monotonicNow();
    dev->last_seen = dev->first_seen;
    created = true;
    return dev;
}

void Inventory::publishAdded(const MacAddr& mac, bool created) {
    if (created) {
        bus_.publish(DeviceAdded{.mac = mac});
    }
}

void Inventory::markSeen(Device& dev) {
    const TimePoint now = clock_.monotonicNow();
    dev.last_seen = now;
    const std::optional<bool> before = dev.online.current();
    if (dev.online.report(true, now)) {
        bus_.publish(PresenceChanged{.mac = dev.mac, .before = before, .online = true});
    }
}

void Inventory::observeAddress(Device& dev, const IpAddr& ip) {
    if (const std::optional<IpAddr> evicted = dev.addrs.observe(ip, clock_.monotonicNow())) {
        dropOwnership(*evicted, dev.mac);
    }
    const auto it = owners_.find(ip);
    if (it != owners_.end() && it->second == dev.mac) {
        return;
    }
    owners_.insert_or_assign(ip, dev.mac);
    bus_.publish(AddressAssigned{.mac = dev.mac, .ip = ip});
}

void Inventory::dropOwnership(const IpAddr& ip, const MacAddr& mac) {
    const auto it = owners_.find(ip);
    if (it != owners_.end() && it->second == mac) {
        owners_.erase(it);
    }
}

void Inventory::restoreOwnership(const Device& dev, const std::vector<IpAddr>& owned) {
    for (const IpAddr& ip : owned) {
        if (dev.addrs.find(ip) != nullptr) {
            owners_.try_emplace(ip, dev.mac);
        }
    }
}

void Inventory::removeDevice(const MacAddr& mac) {
    const Device* dev = devices_.find(mac);
    if (dev == nullptr) {
        return;
    }
    for (const auto& entry : dev->addrs) {
        dropOwnership(entry.value, mac);
    }
    devices_.erase(mac);
    notifyRemoved(mac);
    bus_.publish(DeviceRemoved{.mac = mac});
}

void Inventory::notifyRemoved(const Subject& subject) {
    if (on_removed_) {
        on_removed_(subject);
    }
}

void Inventory::addName(Device& dev, const Name& name) {
    std::string text = cutUtf8(name.text, kMaxTextBytes);
    if (text.empty()) {
        return;
    }
    Name cut{.source = name.source, .text = std::move(text)};
    const TimePoint now = clock_.monotonicNow();
    static_cast<void>(dev.names.observe(cut, now));
}

void Inventory::modelSeen(const MacAddr& mac, const DeviceModel& model) {
    Device* dev = devices_.find(mac);
    const std::optional<DeviceModel> cut = cutModel(model);
    if (dev != nullptr && cut) {
        static_cast<void>(dev->models.observe(*cut, clock_.monotonicNow()));
    }
}

void Inventory::neighborSeen(const MacAddr& mac, const IpAddr& ip, std::string_view netdev) {
    if (!monitoredNetdev(netdev)) {
        return;
    }
    bool created = false;
    if (Device* dev = findOrCreate(mac, created)) {
        markSeen(*dev);
        observeAddress(*dev, ip);
        publishAdded(mac, created);
    }
}

void Inventory::leaseSeen(const MacAddr& mac, const LeaseObservation& lease) {
    if (!monitoredIp(lease.ip)) {
        return;
    }
    bool created = false;
    Device* dev = lease.observed ? findOrCreate(mac, created) : devices_.find(mac);
    if (dev == nullptr) {
        return;
    }
    if (lease.observed) {
        markSeen(*dev);
        observeAddress(*dev, lease.ip);
    }
    const TimePoint now = clock_.monotonicNow();
    if (lease.observed) {
        static_cast<void>(dev->leases.observe(lease.ip, now));
    } else {
        dev->leases.restore(lease.ip, now, now);
    }
    if (!lease.ip.v6) {
        dev->lease = Lease{.ip = lease.ip, .expires = lease.expires};
    }
    if (!lease.client_id.empty()) {
        dev->client_id = cutUtf8(lease.client_id, kMaxTextBytes);
    }
    addName(*dev, Name{.source = NameSource::kDhcp, .text = std::string(lease.hostname)});
    publishAdded(mac, created);
}

void Inventory::observeAttachment(const MacAddr& mac, const PortRef& reported,
                                  const WifiStation* station) {
    const PortRef port = cutPort(reported);
    if (!monitoredPort(port)) {
        return;
    }
    bool created = false;
    Device* dev = findOrCreate(mac, created);
    if (dev == nullptr) {
        return;
    }
    // The device was seen either way.
    markSeen(*dev);
    recordAttachment(*dev, port, station);
    publishAdded(mac, created);
}

void Inventory::recordAttachment(Device& dev, const PortRef& port, const WifiStation* station) {
    // A current association is authoritative, a report from the FDB does not move the device.
    if (station == nullptr && dev.wifi) {
        return;
    }
    // Stored before the report, so that a subscriber sees the association.
    if (station != nullptr) {
        dev.wifi = *station;
        dev.wifi->ap_iface = port.name;
        dev.wifi->ssid = cutUtf8(station->ssid, kMaxTextBytes);
    }

    // A device that fell back to a router port while the switch was not reported has an unknown
    // place on the switch again, so that its return is no move.
    if (dev.left_switch && !port.switch_id.empty()) {
        dev.attached.setUnknown();
        dev.left_switch = false;
    }
    const TimePoint now = clock_.monotonicNow();
    const std::optional<PortRef> current = dev.attached.current();
    // A device behind a switch is also learned on the router port towards the switch. After a
    // restart the newest loaded entry counts, and the hold starts at the process start, which
    // gives the switch source time to report. Without a source of the switch ports the router
    // port is where the device is.
    const auto* newest = dev.attached.newest();
    const bool switch_ports = inputAvailable(Input::kSwitchLinks);
    const bool was_on_switch = newest != nullptr && !newest->value.switch_id.empty();
    const bool on_switch = switch_ports && was_on_switch &&
                           now - std::max(dev.attached_seen, start_) < kAttachmentHold;
    if (station == nullptr && port.switch_id.empty() && on_switch) {
        return;
    }
    if (!switch_ports && was_on_switch && port.switch_id.empty()) {
        dev.left_switch = true;
    }
    if (dev.attached.report(port, now)) {
        bus_.publish(AttachmentChanged{.mac = dev.mac, .before = current, .after = port});
    }
    dev.attached_seen = now;
}

void Inventory::fdbEntry(const MacAddr& mac, const PortRef& port) {
    observeAttachment(mac, port, nullptr);
}

void Inventory::wifiStation(const MacAddr& mac, const WifiStation& station) {
    observeAttachment(mac, PortRef{.switch_id = "", .name = station.ap_iface}, &station);
}

void Inventory::wifiGone(const MacAddr& mac, std::string_view ap_iface) {
    Device* dev = devices_.find(mac);
    if (dev != nullptr && dev->wifi && dev->wifi->ap_iface == cutUtf8(ap_iface, kMaxTextBytes)) {
        dev->wifi.reset();
    }
}

void Inventory::nameSeen(const MacAddr& mac, const Name& name) {
    if (Device* dev = devices_.find(mac)) {
        addName(*dev, name);
    }
}

void Inventory::serviceSeen(const MacAddr& mac, const IpAddr& ip, uint16_t tcp_port,
                            std::string_view banner) {
    // The address must be one of a monitored network and the device its owner, as for traffic.
    // A routed connection has the MAC of the next hop with the address of the remote server.
    if (!monitoredIp(ip) || owner(ip) != mac) {
        return;
    }
    Device* dev = devices_.find(mac);
    if (dev == nullptr) {
        return;
    }
    const TimePoint now = clock_.monotonicNow();
    std::string text = cutUtf8(banner, kMaxBannerBytes);
    if (ServiceInfo* service = dev->services.find(tcp_port)) {
        service->last_seen = now;
        // A flow without a payload must not erase a banner that was seen before.
        if (!text.empty()) {
            service->banner = std::move(text);
        }
        return;
    }
    if (dev->services.full()) {
        const std::optional<uint16_t> oldest = dev->services.victim(
            [](uint16_t, const ServiceInfo& service) { return std::optional(service.last_seen); });
        dev->services.erase(oldest.value_or(0));
    }
    if (dev->services.insert(tcp_port, ServiceInfo{.first_seen = now,
                                                   .last_seen = now,
                                                   .banner = std::move(text)}) == nullptr) {
        return;
    }
    bus_.publish(ServiceOpened{.mac = mac, .tcp_port = tcp_port});
}

void Inventory::osObserved(const MacAddr& mac, OsSource source,
                           std::optional<std::string_view> label) {
    Device* dev = devices_.find(mac);
    if (dev == nullptr) {
        return;
    }
    const TimePoint now = clock_.monotonicNow();
    std::optional<OsFindings>& slot = dev->os[static_cast<size_t>(source)];
    if (!slot) {
        slot.emplace();
        slot->since = now;
    }
    slot->last_observed = now;
    if (!label) {
        increment(slot->unmatched);
        return;
    }
    const std::string text = cutUtf8(*label, kMaxTextBytes);
    if (OsObservation* seen = slot->labels.find(text)) {
        increment(seen->count);
        seen->last = now;
        return;
    }
    // A file from an older version may hold as many labels as the limit, the one that was not
    // seen for the longest time makes room.
    if (slot->labels.full()) {
        const std::optional<std::string> oldest = slot->labels.victim(
            [](const std::string&, const OsObservation& item) { return std::optional(item.last); });
        slot->labels.erase(oldest.value_or(""));
    }
    slot->labels.insert(text, OsObservation{.count = 1, .first = now, .last = now});
}

void Inventory::trafficSeen(const MacAddr& mac, const IpAddr& ip) {
    if (!monitoredIp(ip)) {
        return;
    }
    Device* dev = devices_.find(mac);
    if (dev == nullptr) {
        return;
    }
    markSeen(*dev);
    // Flow data is spoofable: it never changes the owner.
    if (owner(ip) == mac) {
        observeAddress(*dev, ip);
    }
}

bool Inventory::interfaceState(const InterfaceState& state) {
    if (state.network.empty() || state.network.size() > kMaxTextBytes) {
        return false;
    }
    const TimePoint now = clock_.monotonicNow();
    Interface* interface = interfaces_.find(state.network);
    if (interface == nullptr) {
        if (interfaces_.full()) {
            const std::optional<std::string> oldest =
                interfaces_.victim([this](const std::string& network,
                                          const Interface& other) -> std::optional<TimePoint> {
                    if (monitoredNetwork(network)) {
                        return std::nullopt;
                    }
                    return other.last_seen;
                });
            if (!oldest) {
                return true;
            }
            interfaces_.erase(*oldest);
            notifyRemoved(NetworkName{.name = *oldest});
        }
        interface = interfaces_.insert(state.network, Interface(state.network));
        if (interface == nullptr) {
            return true;
        }
    }
    interface->device = state.device;
    interface->prefixes = state.prefixes;
    interface->members = state.members;
    for (const IpPrefix& prefix : state.prefixes) {
        static_cast<void>(interface->addrs.observe(prefix, now));
    }
    interface->last_seen = now;
    const std::optional<bool> before = interface->up.current();
    if (interface->up.report(state.up, now)) {
        bus_.publish(InterfaceChanged{
            .network = NetworkName{.name = state.network}, .before = before, .up = state.up});
    }
    return true;
}

void Inventory::portState(const PortRef& reported, const LinkState& link,
                          const Counters64& counters, std::string_view neighbor) {
    const PortRef port = cutPort(reported);
    const TimePoint now = clock_.monotonicNow();
    Port* stored = ports_.find(port);
    if (stored == nullptr) {
        if (ports_.full()) {
            const std::optional<PortRef> oldest = ports_.victim(
                [](const PortRef&, const Port& other) { return std::optional(other.last_seen); });
            if (oldest) {
                ports_.erase(*oldest);
                notifyRemoved(*oldest);
            }
        }
        stored = ports_.insert(port, Port(port));
        if (stored == nullptr) {
            return;
        }
    }
    stored->counters = counters;
    stored->neighbor = cutUtf8(neighbor, kMaxTextBytes);
    stored->last_seen = now;
    const std::optional<LinkState> before = stored->link.current();
    if (stored->link.report(link, now)) {
        bus_.publish(LinkChanged{.port = port, .before = before, .after = link});
    }
}

void Inventory::switchState(const Switch& sw) {
    Switch stored = sw;
    stored.id = cutUtf8(sw.id, kMaxTextBytes);
    stored.sys_name = cutUtf8(sw.sys_name, kMaxTextBytes);
    switches_.insert_or_assign(stored.id, std::move(stored));
}

void Inventory::switchRemoved(const SwitchId& requested) {
    const SwitchId id{.id = cutUtf8(requested.id, kMaxTextBytes)};
    switches_.erase(id.id);
    std::vector<PortRef> removed;
    ports_.forEach([&](const PortRef& ref, const Port&) {
        if (ref.switch_id == id.id) {
            removed.push_back(ref);
        }
    });
    for (const PortRef& ref : removed) {
        ports_.erase(ref);
        notifyRemoved(ref);
    }
    notifyRemoved(id);
}

bool Inventory::annotate(const MacAddr& mac, UserAnnotation annotation) {
    annotation.name = cutUtf8(annotation.name, kMaxTextBytes);
    annotation.description = cutUtf8(annotation.description, kMaxDescriptionBytes);
    if (!annotations_.contains(mac) && annotations_.size() >= max_annotations_) {
        return false;
    }
    annotations_.insert_or_assign(mac, std::move(annotation));
    return true;
}

bool Inventory::restoreAnnotation(const MacAddr& mac, UserAnnotation annotation) {
    if (!annotations_.contains(mac) && annotations_.size() >= restore_annotations_) {
        return false;
    }
    annotation.name = cutUtf8(annotation.name, kMaxTextBytes);
    annotation.description = cutUtf8(annotation.description, kMaxDescriptionBytes);
    annotations_.insert_or_assign(mac, std::move(annotation));
    return true;
}

bool Inventory::removeAnnotation(const MacAddr& mac) { return annotations_.erase(mac) != 0; }

bool Inventory::forgetDevice(const MacAddr& mac) {
    const bool had_device = devices_.find(mac) != nullptr;
    removeDevice(mac);
    if (!had_device) {
        // The request is about the MAC address, so alerts about it end even if only an
        // annotation or nothing is left of it.
        notifyRemoved(mac);
    }
    const bool had_annotation = annotations_.erase(mac) != 0;
    return had_device || had_annotation;
}

void Inventory::expire() {
    const TimePoint now = clock_.monotonicNow();
    std::vector<PresenceChanged> changes;
    devices_.forEach([&](const MacAddr& mac, Device& dev) {
        const std::optional<bool> before = dev.online.current();
        if (before && !*before) {
            return;
        }
        // A loaded device gets the same time to show up as a new one.
        if (now - std::max(dev.last_seen, start_) < tuning_.offline_after) {
            return;
        }
        dev.online.report(false, now);
        changes.push_back(PresenceChanged{.mac = mac, .before = before, .online = false});
    });
    for (const PresenceChanged& change : changes) {
        bus_.publish(change);
    }
    expireOs(now);
}

void Inventory::expireOs(TimePoint now) {
    devices_.forEach([&](const MacAddr&, Device& dev) {
        for (std::optional<OsFindings>& findings : dev.os) {
            if (!findings) {
                continue;
            }
            if (now - findings->last_observed > kOsExpiry) {
                findings.reset();
                continue;
            }
            std::vector<std::string> old;
            findings->labels.forEach([&](const std::string& label, const OsObservation& item) {
                if (now - item.last > kOsExpiry) {
                    old.push_back(label);
                }
            });
            for (const std::string& label : old) {
                findings->labels.erase(label);
            }
        }
    });
}

void Inventory::age() {
    const TimePoint now = clock_.monotonicNow();

    std::vector<MacAddr> old_devices;
    devices_.forEach([&](const MacAddr& mac, const Device& dev) {
        if (now - dev.last_seen > tuning_.forget_after && !annotations_.contains(mac)) {
            old_devices.push_back(mac);
        }
    });
    for (const MacAddr& mac : old_devices) {
        removeDevice(mac);
    }

    std::vector<PortRef> old_ports;
    ports_.forEach([&](const PortRef& ref, const Port& port) {
        if (now - port.last_seen > tuning_.forget_after) {
            old_ports.push_back(ref);
        }
    });
    for (const PortRef& ref : old_ports) {
        ports_.erase(ref);
        notifyRemoved(ref);
    }

    std::vector<std::string> old_interfaces;
    interfaces_.forEach([&](const std::string& network, const Interface& interface) {
        if (now - interface.last_seen > tuning_.forget_after && !monitoredNetwork(network)) {
            old_interfaces.push_back(network);
        }
    });
    for (const std::string& network : old_interfaces) {
        interfaces_.erase(network);
        notifyRemoved(NetworkName{.name = network});
    }
}

void Inventory::correctTimes(Duration correction) {
    const TimePoint limit = start_;
    devices_.forEach([&](const MacAddr&, Device& dev) {
        shift(dev.first_seen, limit, correction);
        shift(dev.last_seen, limit, correction);
        if (dev.attached_seen != TimePoint{}) {
            shift(dev.attached_seen, limit, correction);
        }
        dev.online.shiftBefore(limit, correction);
        dev.names.shiftBefore(limit, correction);
        dev.models.shiftBefore(limit, correction);
        dev.addrs.shiftBefore(limit, correction);
        dev.leases.shiftBefore(limit, correction);
        dev.attached.shiftBefore(limit, correction);
        if (dev.lease) {
            shift(dev.lease->expires, limit, correction);
        }
        dev.services.forEach([&](uint16_t, ServiceInfo& service) {
            shift(service.first_seen, limit, correction);
            shift(service.last_seen, limit, correction);
        });
        for (std::optional<OsFindings>& findings : dev.os) {
            if (!findings) {
                continue;
            }
            shift(findings->since, limit, correction);
            shift(findings->last_observed, limit, correction);
            findings->labels.forEach([&](const std::string&, OsObservation& item) {
                shift(item.first, limit, correction);
                shift(item.last, limit, correction);
            });
        }
    });
    ports_.forEach([&](const PortRef&, Port& port) {
        shift(port.last_seen, limit, correction);
        port.link.shiftBefore(limit, correction);
    });
    interfaces_.forEach([&](const std::string&, Interface& interface) {
        shift(interface.last_seen, limit, correction);
        interface.up.shiftBefore(limit, correction);
        interface.addrs.shiftBefore(limit, correction);
    });
}

bool Inventory::setInputAvailable(Input input, bool available) {
    bool& slot = available_[static_cast<size_t>(input)];
    const bool released = slot && !available;
    slot = available;
    if (!released) {
        return false;
    }
    const auto on_switch = [](const PortRef& port) { return !port.switch_id.empty(); };
    switch (input) {
        case Input::kRouterLinks:
            ports_.forEach([&](const PortRef& ref, Port& port) {
                if (!on_switch(ref)) {
                    port.link.setUnknown();
                }
            });
            interfaces_.forEach(
                [](const std::string&, Interface& interface) { interface.up.setUnknown(); });
            break;
        case Input::kSwitchLinks:
            ports_.forEach([&](const PortRef& ref, Port& port) {
                if (on_switch(ref)) {
                    port.link.setUnknown();
                }
            });
            devices_.forEach([&](const MacAddr&, Device& dev) {
                const std::optional<PortRef> current = dev.attached.current();
                if (current && on_switch(*current)) {
                    dev.attached.setUnknown();
                }
            });
            break;
        case Input::kLeases:
            devices_.forEach([](const MacAddr&, Device& dev) { dev.lease.reset(); });
            break;
        case Input::kSystemSamples:
        case Input::kTrafficSamples:
        case Input::kRadioSamples:
            break;
    }
    return true;
}

bool Inventory::restoreDevice(Device dev) {
    const MacAddr mac = dev.mac;
    if (devices_.find(mac) != nullptr || devices_.full()) {
        return false;
    }
    cutStrings(dev);
    const std::vector<IpAddr> owned = std::exchange(dev.owned, {});
    dev.online.setUnknown();
    dev.attached.setUnknown();
    dev.lease.reset();
    dev.wifi.reset();
    dev.left_switch = false;
    const Device* stored = devices_.insert(mac, std::move(dev));
    restoreOwnership(*stored, owned);
    return true;
}

bool Inventory::restorePort(Port port) {
    port.ref = cutPort(port.ref);
    const PortRef ref = port.ref;
    if (ports_.find(ref) != nullptr || ports_.full()) {
        return false;
    }
    port.link.setUnknown();
    port.counters = Counters64{};
    port.neighbor.clear();
    ports_.insert(ref, std::move(port));
    return true;
}

bool Inventory::restoreInterface(Interface interface) {
    const std::string network = interface.network;
    if (interfaces_.find(network) != nullptr || interfaces_.full()) {
        return false;
    }
    interface.up.setUnknown();
    interface.device.clear();
    interface.prefixes.clear();
    interface.members.clear();
    interfaces_.insert(network, std::move(interface));
    return true;
}

std::optional<MacAddr> Inventory::owner(const IpAddr& ip) const {
    const auto it = owners_.find(ip);
    if (it == owners_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::string Inventory::displayName(const MacAddr& mac) const {
    if (const auto annotation = annotations_.find(mac);
        annotation != annotations_.end() && !annotation->second.name.empty()) {
        return annotation->second.name;
    }
    if (const Device* dev = devices_.find(mac)) {
        constexpr std::array kPriority = {NameSource::kDhcp, NameSource::kMdns,
                                          NameSource::kNetbios, NameSource::kSsdp};
        for (const NameSource source : kPriority) {
            // Entries are least recently seen first, so the last match is the newest.
            const Name* newest = nullptr;
            for (const auto& entry : dev->names) {
                if (entry.value.source == source) {
                    newest = &entry.value;
                }
            }
            if (newest != nullptr) {
                return newest->text;
            }
        }
    }
    return mac.toString();
}

bool Inventory::watched(const MacAddr& mac) const {
    const auto annotation = annotations_.find(mac);
    return annotation != annotations_.end() && annotation->second.watched;
}

}  // namespace marmot
