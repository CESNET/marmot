#include "modules/analyzers/inventory_rules.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iterator>
#include <string>
#include <utility>
#include <variant>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/option_reader.h"

namespace marmot {

namespace {

/// How often the rules that look at the state run.
constexpr Duration kTickInterval = std::chrono::minutes{1};

/// How long a new device waits for its DHCP lease before its alert is decided.
constexpr Duration kNewDeviceDelay = std::chrono::minutes{1};

/// The most new devices that wait, further ones raise their alert at once.
constexpr size_t kMaxPending = 256;

}  // namespace

std::expected<void, std::string> InventoryRules::start(Context& context) {
    context_ = &context;
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    // What the last run reported is carried on, so that the first decided level resolves it.
    gone_.clear();
    pending_.clear();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kDeviceGone)) {
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            gone_.insert(*mac);
        }
    }
    unleased_.clear();
    const TimePoint now = context.clock.monotonicNow();
    for (const Alert& alert : openAlerts(context.core.alerts, AlertType::kIpWithoutLease)) {
        const auto* mac = std::get_if<MacAddr>(&alert.subject);
        const auto ip = IpAddr::parse(alert.key);
        if (mac != nullptr && ip) {
            unleased_[{*mac, *ip}] = Unleased{.since = now, .active = true};
        }
    }
    applyConfig(context.config);
    device_added_ = context.core.bus.subscribe<DeviceAdded>(
        [this](const DeviceAdded& added) { onDeviceAdded(added.mac); });
    service_opened_ = context.core.bus.subscribe<ServiceOpened>(
        [this](const ServiceOpened& opened) { onServiceOpened(opened.mac, opened.tcp_port); });
    timer_ = context.timers.create([this] { tick(); });
    timer_->start(kTickInterval);
    return {};
}

void InventoryRules::reload(const ModuleConfig& config) { applyConfig(config); }

void InventoryRules::stop() {
    // A device that waits for its lease is decided now, so that a restart does not lose its alert.
    if (context_ != nullptr) {
        for (const PendingDevice& device : pending_) {
            decideNewDevice(device.mac);
        }
    }
    pending_.clear();
    timer_.reset();
    device_added_.reset();
    service_opened_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus InventoryRules::status() const { return status_; }

void InventoryRules::applyConfig(const ModuleConfig& config) {
    OptionReader options(config);
    new_device_enabled_ = options.flag("new_device_enabled", true);
    device_gone_enabled_ = options.flag("device_gone_enabled", true);
    lease_enabled_ = options.flag("ip_without_lease_enabled", true);
    lease_grace_ = options.minutes("lease_grace_min", 1, 1440, std::chrono::minutes{30});
    open_port_enabled_ = options.flag("new_open_port_enabled", true);
    learning_ = options.hours("service_learning_h", 1, 720, std::chrono::hours{24});
    status_.message = options.message();
    if (!new_device_enabled_) {
        pending_.clear();
    }
    if (!device_gone_enabled_) {
        resolveOpen(context_->core.alerts, AlertType::kDeviceGone);
        gone_.clear();
    }
    if (!lease_enabled_) {
        resolveOpen(context_->core.alerts, AlertType::kIpWithoutLease);
        unleased_.clear();
    }
}

void InventoryRules::onDeviceAdded(const MacAddr& mac) {
    if (!new_device_enabled_) {
        return;
    }
    if (pending_.size() >= kMaxPending) {
        raiseNewDevice(mac);
        return;
    }
    pending_.push_back(PendingDevice{.mac = mac, .added = context_->clock.monotonicNow()});
}

void InventoryRules::onServiceOpened(const MacAddr& mac, uint16_t port) {
    const Device* device = context_->core.inventory.device(mac);
    if (!open_port_enabled_ || device == nullptr) {
        return;
    }
    // The services of the first hours are the ones the device runs, a later one is news.
    const TimePoint now = context_->clock.monotonicNow();
    TimePoint oldest = now;
    device->services.forEach([&](uint16_t, const ServiceInfo& service) {
        oldest = std::min(oldest, service.first_seen);
    });
    if (now - oldest < learning_) {
        return;
    }
    const std::string port_text = std::to_string(port);
    Details details = {{"mac", mac.toString()}, {"port", port_text}};
    const ServiceInfo* service = device->services.find(port);
    if (service != nullptr && !service->banner.empty()) {
        details.push_back({"banner", service->banner});
    }
    context_->core.alerts.fire(
        AlertType::kNewOpenPort, mac, port_text,
        context_->core.inventory.displayName(mac) + " opened TCP port " + port_text,
        std::move(details));
    ++status_.counters["alerts"];
    status_.last_data = now;
}

bool InventoryRules::knownByDhcp(const Device& device) const {
    bool known = false;
    context_->core.inventory.devices().forEach([&](const MacAddr& /*mac*/, const Device& other) {
        // Only a device that was there first makes this one known.
        if (known || other.first_seen >= device.first_seen) {
            return;
        }
        known = !device.client_id.empty() && other.client_id == device.client_id;
        for (const auto& entry : device.names) {
            known =
                known || (entry.value.source == NameSource::kDhcp && !entry.value.text.empty() &&
                          other.names.find(entry.value) != nullptr);
        }
    });
    return known;
}

void InventoryRules::decideNewDevice(const MacAddr& mac) {
    const Device* device = context_->core.inventory.device(mac);
    if (device == nullptr) {
        return;
    }
    if (mac.locallyAdministered() && knownByDhcp(*device)) {
        ++status_.counters["suppressed"];
        return;
    }
    raiseNewDevice(mac);
}

namespace {

/// Returns the address of @p device that names it best, which must have one.
///
/// This is the most recently seen IPv4 address, else the most recently seen one that is not IPv6
/// link-local, else the most recent one.
IpAddr bestAddr(const Device& device) {
    const IpAddr* v4 = nullptr;
    const IpAddr* routable = nullptr;
    // The history runs from the least to the most recently seen.
    for (const auto& entry : device.addrs) {
        if (!entry.value.v6) {
            v4 = &entry.value;
        } else if (!entry.value.isLinkLocalV6()) {
            routable = &entry.value;
        }
    }
    if (v4 != nullptr) {
        return *v4;
    }
    return routable != nullptr ? *routable : std::prev(device.addrs.end())->value;
}

}  // namespace

void InventoryRules::raiseNewDevice(const MacAddr& mac) {
    Core& core = context_->core;
    const std::string mac_text = mac.toString();
    const std::string display = core.inventory.displayName(mac);
    Details details = {{"mac", mac_text}};
    std::string subject = display;
    const Device* device = core.inventory.device(mac);
    if (device != nullptr && !device->addrs.empty()) {
        const std::string ip = bestAddr(*device).toString();
        details.push_back({"ip", ip});
        // Without a name the address says more than the MAC.
        if (display == mac_text) {
            subject = ip;
        }
    }
    if (display != mac_text) {
        details.push_back({"name", display});
    }
    core.alerts.fire(AlertType::kNewDevice, mac, "", "New device " + subject, std::move(details));
    ++status_.counters["alerts"];
    status_.last_data = context_->clock.monotonicNow();
}

void InventoryRules::tick() {
    timer_->start(kTickInterval);
    const TimePoint now = context_->clock.monotonicNow();
    while (!pending_.empty() && now - pending_.front().added >= kNewDeviceDelay) {
        const MacAddr mac = pending_.front().mac;
        pending_.pop_front();
        decideNewDevice(mac);
    }
    if (device_gone_enabled_) {
        checkDevicesGone();
    }
    if (lease_enabled_) {
        checkLeases();
    }
}

void InventoryRules::checkDevicesGone() {
    Core& core = context_->core;
    for (const auto& [mac, note] : core.inventory.annotations()) {
        const Device* device = core.inventory.device(mac);
        if (!note.important || device == nullptr) {
            continue;
        }
        // An unknown presence decides nothing.
        if (device->online.current() == false) {
            const std::string device_name = core.inventory.displayName(mac);
            core.alerts.set(AlertType::kDeviceGone, mac, "", true, device_name + " is offline",
                            {{"mac", mac.toString()}});
            if (gone_.insert(mac).second) {
                ++status_.counters["alerts"];
                status_.last_data = context_->clock.monotonicNow();
            }
        }
    }
    // The device left the Inventory, is online, or is not important any more.
    for (auto it = gone_.begin(); it != gone_.end();) {
        const Device* device = core.inventory.device(*it);
        const bool important = device != nullptr && core.inventory.important(*it);
        if (important && device->online.current() != true) {
            ++it;
            continue;
        }
        if (important) {
            core.alerts.set(AlertType::kDeviceGone, *it, "", false);
        } else {
            const Subject subject = *it;
            core.alerts.resolveUntracked([&](const Alert& alert) {
                return alert.type == AlertType::kDeviceGone && alert.subject == subject;
            });
        }
        it = gone_.erase(it);
    }
}

bool InventoryRules::unleased(const Device& device, const IpAddr& ip, TimePoint now) const {
    const Inventory& inventory = context_->core.inventory;
    const auto* seen = device.addrs.find(ip);
    if (ip.v6 || device.online.current() != true || seen == nullptr ||
        inventory.owner(ip) != device.mac ||
        now - seen->last_seen > inventory.tuning().offline_after) {
        return false;
    }
    return !device.lease || device.lease->ip != ip || device.lease->expires <= now;
}

void InventoryRules::checkLeases() {
    Core& core = context_->core;
    if (!core.wallTimeUsable()) {
        return;
    }
    const TimePoint now = context_->clock.monotonicNow();
    for (auto it = unleased_.begin(); it != unleased_.end();) {
        const auto& [mac, ip] = it->first;
        Unleased& state = it->second;
        const Device* device = core.inventory.device(mac);
        // An unknown presence decides nothing.
        if (device != nullptr && !device->online.current().has_value()) {
            ++it;
        } else if (device == nullptr || !unleased(*device, ip, now)) {
            if (state.active) {
                core.alerts.set(AlertType::kIpWithoutLease, mac, ip.toString(), false);
            }
            it = unleased_.erase(it);
        } else {
            if (state.active || now - state.since >= lease_grace_) {
                const std::string ip_text = ip.toString();
                core.alerts.set(
                    AlertType::kIpWithoutLease, mac, ip_text, true,
                    core.inventory.displayName(mac) + " uses " + ip_text + " without a DHCP lease",
                    {{"mac", mac.toString()}, {"ip", ip_text}});
                if (!state.active) {
                    state.active = true;
                    ++status_.counters["alerts"];
                    status_.last_data = now;
                }
            }
            ++it;
        }
    }
    core.inventory.devices().forEach([&](const MacAddr& mac, const Device& device) {
        for (const auto& entry : device.addrs) {
            if (unleased(device, entry.value, now)) {
                unleased_.try_emplace({mac, entry.value}, Unleased{.since = now, .active = false});
            }
        }
    });
}

}  // namespace marmot
