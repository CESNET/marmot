#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

#include "core/address.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"

namespace marmot::flows::test {

/// A clock that stands still, the code under test gets its times from the test.
class StillClock final : public Clock {
  public:
    MonotonicTime monotonicNow() const noexcept override {
        return MonotonicTime() + std::chrono::hours(1000);
    }
    WallTime wallNow() const noexcept override { return {}; }
};

/// Returns a MAC address that differs from others in the last byte only.
inline MacAddr deviceMac(uint8_t last) {
    return MacAddr{.bytes = {0x00, 0x11, 0x22, 0x33, 0x44, last}};
}

/// Parses an address that the test knows to be valid.
inline IpAddr address(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

/// A bare Inventory with a monitored `lan` (192.168.1.1/24 on br-lan), free of the loop and of
/// the test support, so that tests that use it also run on the target.
struct BareInventory {
    /// Sets up the network, which knows no device yet.
    BareInventory() : inventory(clock, bus, Limits{.max_devices = 200}) {
        inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {}});
    }

    /// Lets the Inventory know the device @p last, which owns `192.168.1.<last>`.
    void addDevice(uint8_t last) {
        inventory.neighborSeen(deviceMac(last), address("192.168.1." + std::to_string(last)),
                               "br-lan");
    }

    StillClock clock;     ///< The clock of the Inventory.
    EventBus bus;         ///< Where the Inventory publishes.
    Inventory inventory;  ///< The Inventory.
};

}  // namespace marmot::flows::test
