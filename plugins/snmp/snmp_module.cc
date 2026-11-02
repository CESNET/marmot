#include "snmp/snmp_module.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "core/utf8.h"
#include "openwrt/file.h"
#include "snmp/client.h"
#include "snmp/poller.h"
#include "snmp/snapshot.h"
#include "snmp/targets.h"

namespace marmot::snmp {
namespace {

/// The longest message that the status shows.
constexpr size_t kMaxStatusBytes = 1024;

/// A MAC address in a sysfs file is at most 17 characters and a newline.
constexpr size_t kMaxAddressFileBytes = 32;

/// Cuts the trailing whitespace of @p text.
std::string_view trimmed(std::string_view text) {
    while (!text.empty() && (text.back() == '\n' || text.back() == ' ' || text.back() == '\r')) {
        text.remove_suffix(1);
    }
    return text;
}

/// Appends @p text to @p message, after a separator if there is a message already.
void append(std::string& message, const std::string& text) {
    if (!message.empty()) {
        message += ". ";
    }
    message += text;
}

}  // namespace

std::expected<void, std::string> SnmpModule::start(Context& context) {
    context_ = &context;
    confdir_ = context.config.confdir;
    config_error_.clear();
    last_data_.reset();
    state_ = ModuleState::kRunning;
    applyTargets();
    return {};
}

void SnmpModule::reload(const ModuleConfig& config) {
    confdir_ = config.confdir;
    applyTargets();
}

void SnmpModule::retire(const Managed& managed) { retired_ += managed.poller->counters(); }

void SnmpModule::stop() {
    for (const auto& [id, managed] : switches_) {
        retire(managed);
    }
    switches_.clear();
    state_ = ModuleState::kStopped;
    context_ = nullptr;
}

ModuleStatus SnmpModule::status() const {
    ModuleStatus status{.state = state_, .last_data = last_data_, .message = {}, .counters = {}};
    std::string unreachable;
    std::string message = config_error_;
    for (const std::string& warning : warnings_) {
        append(message, warning);
    }
    ClientCounters sum = retired_;
    for (const auto& [id, managed] : switches_) {
        if (managed.unreachable) {
            unreachable += unreachable.empty() ? "" : ", ";
            unreachable += id;
        }
        for (const std::string& note : managed.notes) {
            append(message, std::format("{}: {}", id, note));
        }
        sum += managed.poller->counters();
    }
    if (!unreachable.empty()) {
        append(message, "Unreachable: " + unreachable);
    }
    status.message = cutUtf8(message, kMaxStatusBytes);
    status.counters = {
        {"switches", switches_.size()},      {"polls", polls_},
        {"poll_failures", poll_failures_},   {"requests", sum.requests},
        {"timeouts", sum.timeouts},          {"dropped_replies", sum.dropped_replies},
        {"socket_errors", sum.socket_errors}};
    return status;
}

std::vector<std::string> SnmpModule::seriesIds() const {
    std::vector<std::string> ids;
    for (const auto& [id, managed] : switches_) {
        for (const auto& [port, series] : managed.ports) {
            ids.push_back(std::format("{}/{}/rx", id, port));
            ids.push_back(std::format("{}/{}/tx", id, port));
        }
    }
    return ids;
}

const Series* SnmpModule::series(std::string_view id) const {
    // The switch id has no slash, the port name may have some.
    const size_t first = id.find('/');
    const size_t last = id.rfind('/');
    if (first == std::string_view::npos || last == first) {
        return nullptr;
    }
    const auto managed = switches_.find(std::string(id.substr(0, first)));
    if (managed == switches_.end()) {
        return nullptr;
    }
    const auto port =
        managed->second.ports.find(std::string(id.substr(first + 1, last - first - 1)));
    const std::string_view direction = id.substr(last + 1);
    if (port == managed->second.ports.end() || (direction != "rx" && direction != "tx")) {
        return nullptr;
    }
    return direction == "rx" ? &port->second.rx : &port->second.tx;
}

void SnmpModule::applyTargets() {
    const auto read = readTargets(confdir_);
    if (!read) {
        // The switches keep being polled with what they had.
        config_error_ = "The configuration cannot be read: " + read.error();
        return;
    }
    config_error_.clear();
    warnings_ = read->warnings;
    std::set<std::string> wanted;
    for (const Target& target : read->targets) {
        wanted.insert(target.id);
    }
    // A switch that is gone, or has another address, starts from nothing.
    for (auto it = switches_.begin(); it != switches_.end();) {
        const auto target = std::ranges::find(read->targets, it->first, &Target::id);
        if (target != read->targets.end() && target->address == it->second.target.address) {
            ++it;
            continue;
        }
        const std::string id = it->first;
        retire(it->second);
        it = switches_.erase(it);
        context_->core.inventory.switchRemoved(SwitchId{.id = id});
    }
    removeUnconfigured(wanted);
    for (const Target& target : read->targets) {
        const auto found = switches_.find(target.id);
        if (found == switches_.end()) {
            addSwitch(target);
        } else if (!(found->second.target == target)) {
            found->second.target = target;
            found->second.poller->retarget(target);
        }
    }
}

void SnmpModule::removeUnconfigured(const std::set<std::string>& wanted) {
    std::set<std::string> gone;
    const Inventory& inventory = context_->core.inventory;
    for (const auto& [id, sw] : inventory.switches()) {
        gone.insert(id);
    }
    inventory.ports().forEach([&gone](const PortRef& ref, const Port&) {
        if (!ref.switch_id.empty()) {
            gone.insert(ref.switch_id);
        }
    });
    context_->core.alerts.alerts().forEach([&gone](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kSwitchUnreachable && isOpen(alert)) {
            if (const auto* sw = std::get_if<SwitchId>(&alert.subject)) {
                gone.insert(sw->id);
            }
        }
    });
    for (const std::string& id : gone) {
        if (!wanted.contains(id)) {
            context_->core.inventory.switchRemoved(SwitchId{.id = id});
        }
    }
}

void SnmpModule::addSwitch(const Target& target) {
    context_->core.inventory.switchState(
        Switch{.id = target.id, .addr = target.address, .sys_name = ""});
    Managed managed;
    managed.target = target;
    managed.poller = Poller::create(
        context_->timers, context_->clock, target,
        [this, id = target.id](const PollOutcome& outcome) { onPoll(id, outcome); }, times_);
    switches_.emplace(target.id, std::move(managed));
}

void SnmpModule::onPoll(const std::string& id, const PollOutcome& outcome) {
    const auto found = switches_.find(id);
    if (found == switches_.end()) {
        return;
    }
    Managed& managed = found->second;
    Core& core = context_->core;
    managed.notes.clear();
    if (outcome.kind == PollKind::kOk) {
        ++polls_;
        managed.unreachable = false;
        core.alerts.set(AlertType::kSwitchUnreachable, SwitchId{.id = id}, "", false);
        managed.notes = outcome.result.warnings;
        applyResult(managed, outcome.result);
        return;
    }
    ++poll_failures_;
    dropOldSeries(managed);
    if (outcome.kind == PollKind::kUnreachable) {
        managed.unreachable = true;
        core.alerts.set(AlertType::kSwitchUnreachable, SwitchId{.id = id}, "", true,
                        "Switch " + id + " does not answer",
                        {{"address", managed.target.address.toString()}});
        return;
    }
    managed.notes.push_back(outcome.message);
}

void SnmpModule::applyResult(Managed& managed, const PollResult& result) {
    const TimePoint now = context_->clock.monotonicNow();
    last_data_ = now;
    if (result.uptime_ticks) {
        // The ticks are hundredths of a second.
        // The uptime is that of the moment that it arrived, which may be long after the poll began.
        const TimePoint boot =
            result.uptime_at -
            std::chrono::milliseconds(static_cast<int64_t>(*result.uptime_ticks) * 10);
        if (managed.boot && boot > *managed.boot + kRestartSlack) {
            ++managed.epoch;
        }
        managed.boot = boot;
    }
    managed.bridge_mac = result.bridge_mac;
    if (!result.sys_name.empty()) {
        managed.sys_name = result.sys_name;
    }
    context_->core.inventory.switchState(Switch{
        .id = managed.target.id, .addr = managed.target.address, .sys_name = managed.sys_name});
    reportPorts(managed, result);
    attachDevices(managed, result);
}

void SnmpModule::dropOldSeries(Managed& managed) {
    const TimePoint now = context_->clock.monotonicNow();
    std::erase_if(managed.ports, [now](const auto& entry) {
        return entry.second.last && now - entry.second.last->time > kSeriesWindow;
    });
}

void SnmpModule::reportPorts(Managed& managed, const PollResult& result) {
    dropOldSeries(managed);
    bool cut = false;
    for (const PortData& port : result.ports) {
        Counters64 counters = port.counters;
        counters.epoch = managed.epoch;
        context_->core.inventory.portState(
            PortRef{.switch_id = managed.target.id, .name = port.name}, port.link, counters,
            port.neighbor);
        if (managed.ports.contains(port.name) || managed.ports.size() < kMaxSeriesPorts) {
            addRates(managed, port);
        } else {
            cut = true;
        }
    }
    if (cut) {
        managed.notes.push_back("series are kept for " + std::to_string(kMaxSeriesPorts) +
                                " ports only");
    }
}

void SnmpModule::addRates(Managed& managed, const PortData& port) {
    const TimePoint now = context_->clock.monotonicNow();
    auto found = managed.ports.find(port.name);
    if (found == managed.ports.end()) {
        found = managed.ports
                    .emplace(port.name, PortSeries{.rx = Series(defaultTiers()),
                                                   .tx = Series(defaultTiers()),
                                                   .last = std::nullopt})
                    .first;
    }
    PortSeries& series = found->second;
    const std::optional<Traffic> before =
        std::exchange(series.last, Traffic{.time = now,
                                           .epoch = managed.epoch,
                                           .rx_bytes = port.counters.rx_bytes,
                                           .tx_bytes = port.counters.tx_bytes});
    // The first look, a restart (another epoch, also for a port that was away meanwhile), a
    // counter that went back and a long gap only set the reference.
    if (!before || before->epoch != managed.epoch || now <= before->time ||
        port.counters.rx_bytes < before->rx_bytes || port.counters.tx_bytes < before->tx_bytes ||
        now - before->time > 3 * managed.target.interval) {
        return;
    }
    const double seconds = std::chrono::duration<double>(now - before->time).count();
    series.rx.add(now, static_cast<double>(port.counters.rx_bytes - before->rx_bytes) / seconds);
    series.tx.add(now, static_cast<double>(port.counters.tx_bytes - before->tx_bytes) / seconds);
}

void SnmpModule::attachDevices(const Managed& managed, const PollResult& result) {
    if (!result.fdb_usable) {
        return;
    }
    const std::set<MacAddr> uplink_macs = uplinkMacs(managed.target.id);
    std::set<uint32_t> uplinks;
    // Static entries (the router, a switch) mark an uplink too, though they attach nothing.
    for (const FdbRow& row : result.fdb) {
        if (uplink_macs.contains(row.mac)) {
            uplinks.insert(row.if_index);
        }
    }
    Inventory& inventory = context_->core.inventory;
    // The ports that a known device was learned on, apart from the uplinks, whether the poll
    // reports them or not. An address on several of them (in several FDBs, or a loop) has no port
    // to say, so it is left as it is.
    std::map<MacAddr, std::set<uint32_t>> candidates;
    for (const FdbRow& row : result.fdb) {
        if (row.learned && !uplinks.contains(row.if_index) &&
            inventory.device(row.mac) != nullptr) {
            candidates[row.mac].insert(row.if_index);
        }
    }
    for (const auto& [mac, ports] : candidates) {
        if (ports.size() != 1) {
            continue;
        }
        // The one port may be one that the poll did not report, then the device stays as it is.
        const auto port = std::ranges::find(result.ports, *ports.begin(), &PortData::if_index);
        if (port != result.ports.end()) {
            inventory.fdbEntry(mac, PortRef{.switch_id = managed.target.id, .name = port->name});
        }
    }
}

std::set<MacAddr> SnmpModule::uplinkMacs(const std::string& except) const {
    std::set<MacAddr> macs = routerMacs();
    for (const auto& [id, managed] : switches_) {
        if (id != except && managed.bridge_mac) {
            macs.insert(*managed.bridge_mac);
        }
    }
    return macs;
}

std::set<MacAddr> SnmpModule::routerMacs() const {
    std::set<MacAddr> macs;
    const Inventory& inventory = context_->core.inventory;
    for (const NetworkName& network : inventory.monitoredNetworks()) {
        const Interface* interface = inventory.interfaces().find(network.name);
        if (interface == nullptr || interface->device.empty()) {
            continue;
        }
        const auto text =
            readFile(sysfs_ + "/class/net/" + interface->device + "/address", kMaxAddressFileBytes);
        if (const auto mac = text ? MacAddr::parse(trimmed(*text)) : std::nullopt) {
            macs.insert(*mac);
        }
    }
    return macs;
}

}  // namespace marmot::snmp
