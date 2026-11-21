#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/input.h"
#include "core/link_state.h"
#include "core/subject.h"

namespace marmot {

// Domain events are raised when the Inventory observes a change, or by the API after the user
// acted (AlertDisregarded). A `before` of nullopt means the previous state is unknown, as for the
// first report after a start.

/// A MAC address was observed for the first time. The first observation is already recorded,
/// so a subscriber reading the Inventory sees the address, the name or the attachment.
struct DeviceAdded {
    MacAddr mac;  ///< The new device.
};

/// A device left the Inventory: it was forgotten, evicted for room or aged out.
///
/// It is published right after the device is gone, so a subscriber that keeps data about the device
/// can drop it. A MAC address that is seen again afterwards is a new device with a new
/// DeviceAdded. It is not published for a MAC address that has no device.
///
/// The removal hook (the alerts) runs first. The event can be published from inside a mutator of
/// the Inventory, such as an eviction for room or ageing, so a subscriber must not change the
/// Inventory.
struct DeviceRemoved {
    MacAddr mac;  ///< The device that is gone.
};

/// A device went online or offline.
struct PresenceChanged {
    MacAddr mac;                 ///< The device.
    std::optional<bool> before;  ///< Previous presence.
    bool online = false;         ///< Current presence.
};

/// An IP address got a new owner.
struct AddressAssigned {
    MacAddr mac;  ///< The new owner.
    IpAddr ip;    ///< The address.
};

/// The port a device is attached to changed.
struct AttachmentChanged {
    MacAddr mac;                    ///< The device.
    std::optional<PortRef> before;  ///< Previous port.
    PortRef after;                  ///< Current port.
};

/// The link state of a port changed.
struct LinkChanged {
    PortRef port;                     ///< The port.
    std::optional<LinkState> before;  ///< Previous state.
    LinkState after;                  ///< Current state.
};

/// The user disregarded an open alert, which closed it (AlertManager::disregard()).
///
/// The analyzer of the type accepts the current state of the subject.
struct AlertDisregarded {
    AlertType type = AlertType::kNewDevice;  ///< The type of the alert.
    Subject subject;                         ///< What the alert was about.
};

/// The source of an input stopped, so the Inventory no longer holds live state of it
/// (Core::setInputAvailable()).
///
/// The state that a rule keeps about the input is stale. A rule drops it, and what it reported
/// from it is already closed.
struct InputReleased {
    Input input = Input::kRouterLinks;  ///< The input that is no longer provided.
};

/// A logical interface went up or down.
struct InterfaceChanged {
    NetworkName network;         ///< The interface.
    std::optional<bool> before;  ///< Previous state.
    bool up = false;             ///< Current state.
};

/// A TCP port that was not open before was seen on a device.
struct ServiceOpened {
    MacAddr mac;            ///< The device.
    uint16_t tcp_port = 0;  ///< The port number.
};

/// The free space of a filesystem.
struct StorageSample {
    uint64_t total_bytes = 0;  ///< Size.
    uint64_t free_bytes = 0;   ///< Free space.
};

/// What the source `system` read in one poll. A value that could not be read is empty.
///
/// Unlike the domain events, a sample is a reading of the router and not a change.
struct SystemSample {
    /// Share of the time busy since the last poll.
    std::optional<double> cpu_percent = std::nullopt;
    /// Share of the memory in use.
    std::optional<double> mem_percent = std::nullopt;
    /// Highest temperature, empty without sensors.
    std::optional<double> temperature_c = std::nullopt;
    /// The flash, only on the polls that read it.
    std::optional<StorageSample> flash = std::nullopt;
};

/// The traffic of one device in a sample.
struct DeviceRate {
    MacAddr mac;                  ///< The device.
    double rx_bytes_per_s = 0.0;  ///< What it received.
    double tx_bytes_per_s = 0.0;  ///< What it sent.
};

/// The rates of the devices over the time between two dumps of the source `traffic`.
///
/// Published at the end of every dump that gives rates. A device that had no traffic is in it
/// with 0 once it had any.
struct TrafficSample {
    std::vector<DeviceRate> devices;  ///< The devices that have rates.
    double seconds = 0.0;             ///< The time that the rates cover.
};

/// The rate of the WAN interface over the time between two complete link dumps of the source
/// `links` that are about a minute apart.
///
/// It is the rate of the L3 device of the interface that the option `wan_interface` names, as
/// netifd reports it (`eth1`, `pppoe-wan`), from the statistics of the kernel. It is published at
/// the end of a dump when both dumps found the same device with counters that did not go back, so
/// about once a minute.
struct WanSample {
    double rx_bytes_per_s = 0.0;  ///< What it received, the download.
    double tx_bytes_per_s = 0.0;  ///< What it sent, the upload.
};

/// How busy the channel of a radio was, as the source `wifi` read it.
struct RadioSample {
    std::string phy;            ///< The radio.
    double busy_percent = 0.0;  ///< Share of the time that the channel was busy.
};

}  // namespace marmot
