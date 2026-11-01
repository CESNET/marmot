#include "flows/flows_module.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "flows/enrichment.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "flows/scan_detector.h"
#include "flows/unirec.h"
#include "openwrt/blob.h"
#include "openwrt/child_process.h"
#include "openwrt/uci.h"

namespace marmot::flows {

namespace {

/// Ends the summary of a scan: the alert folds the further findings of the scan into itself.
constexpr const char* kFurther = ", further findings add to the count";

/// Adds the table @p key with the totals @p total.
void addTotal(BlobBuilder& out, std::string_view key, const FlowStats::Total& total) {
    const auto table = out.openTable(key);
    out.addInt64("records", static_cast<int64_t>(total.records));
    out.addInt64("sent", static_cast<int64_t>(total.sent));
    out.addInt64("received", static_cast<int64_t>(total.received));
}

/// Adds the counters of @p row, which are the same for a peer and a service.
template <typename Row>
void addCounters(BlobBuilder& out, const Row& row) {
    out.addInt64("estimate", static_cast<int64_t>(row.estimate()));
    out.addInt64("error", static_cast<int64_t>(row.error));
    out.addInt64("sent", static_cast<int64_t>(row.sent));
    out.addInt64("received", static_cast<int64_t>(row.received));
    out.addInt64("records", static_cast<int64_t>(row.records));
}

}  // namespace

std::expected<void, std::string> FlowsModule::start(Context& context) {
    start_error_.clear();
    last_data_.reset();
    // The statistics and the scans are RAM only, and a device that left the Inventory while the
    // module was stopped must not bring its old figures back.
    stats_ = FlowStats{};
    scans_ = ScanDetector{};
    // The check uses libunirec, which is not thread safe, so it comes before the thread starts.
    if (const auto table = checkUnirecTable(); !table) {
        state_ = ModuleState::kError;
        start_error_ = table.error();
        return std::unexpected(start_error_);
    }
    auto reader = FlowReader::create(ifc_spec_);
    if (!reader) {
        releaseUnirecTable();
        state_ = ModuleState::kError;
        start_error_ = reader.error();
        return std::unexpected(start_error_);
    }
    reader_ = std::move(*reader);
    auto pump = FlowPump::create(
        *reader_, context.timers, [this, &context](std::span<const FlowRecord> flows) {
            enrichInventory(context.core.inventory, flows);
            const TimePoint now = context.clock.monotonicNow();
            stats_.add(context.core.inventory, flows, now);
            for (const ScanFinding& finding : scans_.add(context.core.inventory, flows, now)) {
                raiseScan(finding);
            }
            last_data_ = now;
        });
    if (!pump) {
        reader_.reset();
        releaseUnirecTable();
        state_ = ModuleState::kError;
        start_error_ = pump.error();
        return std::unexpected(start_error_);
    }
    pump_ = std::move(*pump);
    context_ = &context;
    confdir_ = context.config.confdir;
    applyOptions(context.config);
    helper_error_.clear();
    force_ = true;
    // The dump of netifd is applied interface by interface, so the check waits for the loop to be
    // idle again, when the whole dump is in.
    interface_changed_ = context.core.bus.subscribe<InterfaceChanged>(
        [this](const InterfaceChanged&) { timer_->start(std::chrono::seconds{0}); });
    device_removed_ = context.core.bus.subscribe<DeviceRemoved>([this](const DeviceRemoved& event) {
        stats_.forget(event.mac);
        scans_.forget(event.mac);
    });
    timer_ = context.timers.create([this] { onTick(); });
    onTick();
    state_ = ModuleState::kRunning;
    return {};
}

void FlowsModule::reload(const ModuleConfig& config) {
    if (context_ == nullptr) {
        return;
    }
    confdir_ = config.confdir;
    applyOptions(config);
    syncProfile();
    checkOffloading();
}

void FlowsModule::stop() {
    // The child finishes on its own, nobody waits for it.
    interface_changed_.reset();
    device_removed_.reset();
    timer_.reset();
    child_.reset();
    running_ = false;
    context_ = nullptr;
    // The pump goes first, it uses the descriptor of the reader.
    pump_.reset();
    reader_.reset();
    // The thread of the reader is gone, nothing uses libunirec now.
    releaseUnirecTable();
    state_ = ModuleState::kStopped;
}

std::vector<std::string> FlowsModule::monitoredDevices() const {
    const Inventory& inventory = context_->core.inventory;
    std::vector<std::string> devices;
    for (const NetworkName& network : inventory.monitoredNetworks()) {
        const Interface* interface = inventory.interfaces().find(network.name);
        // A network that is down may keep a netdev that does not exist, and ipfixprobe fails the
        // whole profile for such a netdev.
        if (interface != nullptr && !interface->device.empty() && interface->up.current() == true) {
            devices.push_back(interface->device);
        }
    }
    std::ranges::sort(devices);
    const auto duplicates = std::ranges::unique(devices);
    devices.erase(duplicates.begin(), duplicates.end());
    return devices;
}

bool FlowsModule::netifdReported() const {
    bool reported = false;
    context_->core.inventory.interfaces().forEach(
        [&reported](const std::string&, const Interface& interface) {
            reported = reported || interface.up.current().has_value();
        });
    return reported;
}

void FlowsModule::syncProfile() {
    // A change during a run is seen when the run ends. Before netifd reports, as after a restart
    // with the saved state, the netdevs are unknown, and no netdevs would disable the profile.
    if (running_ || !netifdReported()) {
        return;
    }
    const std::vector<std::string> devices = monitoredDevices();
    std::vector<std::string> argv{helper_, "-c", confdir_};
    if (force_) {
        argv.emplace_back("-f");
    }
    argv.emplace_back("--");
    argv.insert(argv.end(), devices.begin(), devices.end());
    auto child =
        ChildProcess::start(argv, [this, devices](int status) { onHelperExit(devices, status); });
    if (!child) {
        helper_error_ = "cannot set up the ipfixprobe profile: " + child.error();
        return;
    }
    child_ = std::move(*child);
    running_ = true;
}

void FlowsModule::onHelperExit(const std::vector<std::string>& netdevs, int status) {
    running_ = false;
    if (status != 0) {
        helper_error_ = "cannot set up the ipfixprobe profile, the script exited with " +
                        std::to_string(status);
        force_ = true;
        return;
    }
    helper_error_.clear();
    force_ = false;
    // The networks may have changed during the run, the timer checks that on the next turn. The
    // child object cannot be replaced from its own callback.
    if (monitoredDevices() != netdevs) {
        timer_->start(std::chrono::seconds{0});
    }
}

void FlowsModule::checkOffloading() {
    offloading_ = false;
    // No firewall file means no offloading.
    const auto firewall = UciPackage::load(confdir_, "firewall");
    if (!firewall) {
        return;
    }
    for (const UciSection& defaults : (*firewall)->sections("defaults")) {
        if (defaults.option("flow_offloading") == "1" ||
            defaults.option("flow_offloading_hw") == "1") {
            offloading_ = true;
        }
    }
}

void FlowsModule::applyOptions(const ModuleConfig& config) {
    OptionReader options(config);
    const ScanThresholds defaults;
    // The options are at most 1000, so they fit a size_t of 32 bits.
    const auto threshold = [&options](std::string_view name, size_t fallback) {
        return static_cast<size_t>(options.number(name, 2, 1000, fallback));
    };
    scans_.setThresholds(
        ScanThresholds{.ports = threshold("scan_ports", defaults.ports),
                       .hosts_inside = threshold("scan_hosts_inside", defaults.hosts_inside),
                       .hosts_outside = threshold("scan_hosts_outside", defaults.hosts_outside)});
    option_message_ = options.message();
}

void FlowsModule::raiseScan(const ScanFinding& finding) {
    const std::string name = context_->core.inventory.displayName(finding.source);
    const std::string count = std::to_string(finding.count);
    const std::string window = std::to_string(
        std::chrono::duration_cast<std::chrono::minutes>(ScanDetector::kWindow).count());
    Details details = {
        {"mac", finding.source.toString()}, {"count", count}, {"window_min", window}};
    std::string key;
    std::string summary;
    if (finding.kind == ScanKind::kVertical) {
        const std::string host = finding.host.toString();
        key = "ports";
        summary = name + " probed " + count + " TCP ports of " + host + " within " + window +
                  " minutes" + kFurther;
        details.push_back({"kind", "ports"});
        details.push_back({"target", host});
    } else {
        const std::string port = std::to_string(finding.port);
        const std::string where = finding.inside ? "inside" : "outside";
        key = "hosts:" + where;
        summary = name + " probed TCP port " + port + " on " + count + " hosts " + where +
                  " the monitored networks within " + window + " minutes" + kFurther;
        details.push_back({"kind", "hosts"});
        details.push_back({"target", port});
        details.push_back({"location", where});
    }
    context_->core.alerts.fire(AlertType::kScan, finding.source, key, std::move(summary),
                               std::move(details));
    ++scan_findings_;
}

void FlowsModule::deviceDetail(const MacAddr& mac, BlobBuilder& reply) const {
    if (context_ == nullptr) {
        return;
    }
    const Clock& clock = context_->clock;
    const auto summary = stats_.summary(mac, clock.monotonicNow());
    if (!summary) {
        return;
    }
    const auto stats = reply.openTable("stats");
    reply.addInt64("since", wallEpochSeconds(clock.toWall(summary->since)));
    addTotal(reply, "inside", summary->inside);
    addTotal(reply, "outside", summary->outside);
    {
        const auto peers = reply.openArray("peers");
        for (const FlowStats::PeerSummary& peer : summary->peers) {
            const auto item = reply.openTable("");
            reply.addString("ip", peer.row.key.toString());
            {
                const auto names = reply.openArray("names");
                for (const std::string& name : peer.names) {
                    reply.addString("", name);
                }
            }
            addCounters(reply, peer.row);
        }
    }
    const auto services = reply.openArray("services");
    for (const FlowStats::ServiceRow& service : summary->services) {
        const auto item = reply.openTable("");
        reply.addString("protocol", service.key.protocol == kTcp ? "tcp" : "udp");
        reply.addInt64("port", service.key.port);
        addCounters(reply, service);
    }
}

void FlowsModule::onTick() {
    scans_.prune(context_->clock.monotonicNow());
    syncProfile();
    checkOffloading();
    timer_->start(kSyncInterval);
}

ModuleStatus FlowsModule::status() const {
    ModuleStatus status{
        .state = state_, .last_data = last_data_, .message = start_error_, .counters = {}};
    if (reader_) {
        // Everything that applies, the most important first.
        std::string message = reader_->error();
        if (!message.empty()) {
            status.state = ModuleState::kError;
        }
        const auto add = [&message](const std::string& text) {
            if (!text.empty()) {
                message += message.empty() ? "" : ". ";
                message += text;
            }
        };
        add(helper_error_);
        add(option_message_);
        add(offloading_ ? "Flow offloading is on, so most packets bypass the flow capture" : "");
        add(reader_->note());
        status.message = std::move(message);
        status.counters = {{"records", reader_->records()},
                           {"dropped", reader_->dropped()},
                           {"malformed", reader_->malformed()},
                           {"scan_findings", scan_findings_},
                           {"scan_untracked", scans_.untracked()}};
    }
    return status;
}

}  // namespace marmot::flows
