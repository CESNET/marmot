#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "tests/support/counting_ids.h"
#include "tests/support/event_recorder.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot::test {

/// Returns a MAC address that differs from others in the last byte only.
inline MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x00, 0x11, 0x22, 0x33, 0x44, last}}; }

/// Parses an IP address that the test knows to be valid.
inline IpAddr ip(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

/// Returns a port of the router itself.
inline PortRef routerPort(std::string name) {
    return PortRef{.switch_id = "", .name = std::move(name)};
}

/// Returns a port of the switch `sw1`.
inline PortRef switchPort(std::string name) {
    return PortRef{.switch_id = "sw1", .name = std::move(name)};
}

/// Returns a count of days.
inline Duration days(int count) { return std::chrono::hours{24 * count}; }

/// A Core on manual time with a monitored `lan`, and a stub analyzer.
///
/// The `lan` network has the bridge `br-lan`, the members `lan1` to `lan4` and the prefix
/// 192.168.1.1/24. The stub analyzer keeps a `kDeviceGone` condition for every important
/// device: active while the device is offline.
class Scenario {
  public:
    /// Starts with an empty Core that can hold @p max_devices devices.
    explicit Scenario(size_t max_devices = 100) : max_devices_(max_devices) {
        start();
        configureLan();
        events->clear();
    }

    Scenario(const Scenario&) = delete;
    Scenario& operator=(const Scenario&) = delete;
    ~Scenario() = default;

    /// Moves time forward, running the housekeeping timer on the way.
    void advance(Duration duration) { timers.advance(duration); }

    /// Simulates a restart of the daemon on the same state.
    ///
    /// Builds a new Core and loads the devices, ports, interfaces, annotations, alerts and ignore
    /// rules of the old one as persistence will, without events. The `lan` is then configured
    /// again, as the first interface report after the start, so the new recorder holds exactly
    /// that InterfaceChanged. The notifications of the old Core are cleared, and the clock keeps
    /// running.
    void restart() {
        std::vector<Device> devices;
        core->inventory.devices().forEach([&](const MacAddr&, const Device& device) {
            devices.push_back(device);
            // The addresses that the saved file marks as owned.
            for (const auto& entry : device.addrs) {
                if (core->inventory.owner(entry.value) == device.mac) {
                    devices.back().owned.push_back(entry.value);
                }
            }
        });
        std::vector<Port> ports;
        core->inventory.ports().forEach(
            [&](const PortRef&, const Port& port) { ports.push_back(port); });
        std::vector<Interface> interfaces;
        core->inventory.interfaces().forEach([&](const std::string&, const Interface& interface) {
            interfaces.push_back(interface);
        });
        const auto annotations = core->inventory.annotations();
        const std::vector<IgnoreRule> rules = core->alerts.ignoreRules();
        std::vector<Alert> alerts;
        core->alerts.alerts().forEach(
            [&](uint64_t, const Alert& alert) { alerts.push_back(alert); });

        notified.clear();
        stub_.reset();
        events.reset();
        core.reset();
        start();

        for (const Device& device : devices) {
            core->inventory.restoreDevice(device);
        }
        for (const Port& port : ports) {
            core->inventory.restorePort(port);
        }
        for (const Interface& interface : interfaces) {
            core->inventory.restoreInterface(interface);
        }
        for (const auto& [address, note] : annotations) {
            core->inventory.restoreAnnotation(address, note);
        }
        for (const IgnoreRule& rule : rules) {
            core->alerts.restoreRule(rule);
        }
        for (Alert& alert : alerts) {
            core->alerts.restore(std::move(alert));
        }
        configureLan();
    }

    ManualClock clock;                      ///< Starts unsynced, like a router after boot.
    ManualTimerFactory timers{clock};       ///< Runs the Core's housekeeping.
    std::vector<Alert> notified;            ///< What the sinks were handed, as it was then.
    std::unique_ptr<Core> core;             ///< The system under test.
    std::unique_ptr<EventRecorder> events;  ///< Domain events since the last clear().

  private:
    /// Creates the Core, the recorder and the stub analyzer.
    void start() {
        core = std::make_unique<Core>(
            clock, timers, Limits{.max_devices = max_devices_, .max_annotations = max_devices_ / 2},
            [this](const Alert& alert) { notified.push_back(alert); }, countingIds());
        events = std::make_unique<EventRecorder>(core->bus);
        stub_ = core->bus.subscribe<PresenceChanged>([this](const PresenceChanged& change) {
            if (core->inventory.important(change.mac)) {
                core->alerts.set(AlertType::kDeviceGone, change.mac, "", !change.online);
            }
        });
    }

    /// Tells the Inventory about the monitored `lan`.
    void configureLan() const {
        core->inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        InterfaceState lan{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {"lan1", "lan2", "lan3", "lan4"}};
        core->inventory.interfaceState(lan);
    }

    size_t max_devices_;  ///< Device limit of every Core.
    Subscription stub_;   ///< The stub analyzer.
};

}  // namespace marmot::test
