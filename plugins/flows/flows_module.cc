#include "flows/flows_module.h"

#include <algorithm>
#include <chrono>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "flows/enrichment.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "flows/unirec.h"
#include "openwrt/child_process.h"
#include "openwrt/uci.h"

namespace marmot::flows {

std::expected<void, std::string> FlowsModule::start(Context& context) {
    start_error_.clear();
    last_data_.reset();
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
    auto pump = FlowPump::create(*reader_, context.timers,
                                 [this, &context](std::span<const FlowRecord> flows) {
                                     enrichInventory(context.core.inventory, flows);
                                     last_data_ = context.clock.monotonicNow();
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
    helper_error_.clear();
    force_ = true;
    // The dump of netifd is applied interface by interface, so the check waits for the loop to be
    // idle again, when the whole dump is in.
    interface_changed_ = context.core.bus.subscribe<InterfaceChanged>(
        [this](const InterfaceChanged&) { timer_->start(std::chrono::seconds{0}); });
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
    syncProfile();
    checkOffloading();
}

void FlowsModule::stop() {
    // The child finishes on its own, nobody waits for it.
    interface_changed_.reset();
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

void FlowsModule::onTick() {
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
        add(offloading_ ? "Flow offloading is on, so most packets bypass the flow capture" : "");
        add(reader_->note());
        status.message = std::move(message);
        status.counters = {{"records", reader_->records()},
                           {"dropped", reader_->dropped()},
                           {"malformed", reader_->malformed()}};
    }
    return status;
}

}  // namespace marmot::flows
