#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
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
#include "core/input.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "core/tuning.h"

namespace marmot {

/// Size limits of the Inventory.
///
/// The defaults of the annotation limits mean no limit. The daemon always sets them.
struct Limits {
    size_t max_devices = 0;  ///< Maximum number of devices, at least 2.
    /// Maximum number of annotations that annotate() adds. A lower value than the number held
    /// keeps them and refuses new ones.
    size_t max_annotations = std::numeric_limits<size_t>::max();
    /// Maximum number of annotations that restoreAnnotation() holds, so that a lower limit of
    /// the two above never drops loaded ones.
    size_t restore_annotations = std::numeric_limits<size_t>::max();
};

/// What a DHCP server reports about a lease.
struct LeaseObservation {
    IpAddr ip;                   ///< Leased address.
    std::string_view hostname;   ///< Name the client sent (may be empty).
    std::string_view client_id;  ///< DHCP client ID (may be empty).
    TimePoint expires;           ///< When the lease runs out.
    /// Whether a DHCP exchange just happened. A lease that only sits in a lease file is not
    /// presence, because the file keeps the leases of devices that left long ago.
    bool observed = true;
};

/// What a source reports about a logical interface.
struct InterfaceState {
    std::string network;               ///< Network name, such as `lan`.
    std::string device;                ///< Layer 3 netdev, empty if the network has none.
    bool up = false;                   ///< Current state.
    std::vector<IpPrefix> prefixes;    ///< Current prefixes.
    std::vector<std::string> members;  ///< Bridge member netdevs.
};

/// What the router knows about the network: devices, ports, switches and interfaces.
///
/// Sources report observations through the mutators. Each mutator records what changed and
/// publishes a domain event on a transition, never while loading with the restore functions.
/// Event handlers must not call mutators. Strings that come from the network are cut to a safe
/// length (names of ports and switches included, see cutPort()). Observations from networks that
/// are not monitored are dropped.
class Inventory {
  public:
    /// Maximum number of ports. A new one evicts the port with the oldest report.
    static constexpr size_t kMaxPorts = 1024;
    /// Maximum number of interfaces.
    ///
    /// They come from the local configuration, so this is only a safety bound. A new one evicts
    /// the interface with the oldest report that is not monitored.
    static constexpr size_t kMaxInterfaces = 64;

    /// Creates an empty Inventory. The creation time is the process start.
    Inventory(const Clock& clock, EventBus& bus, const Limits& limits);

    Inventory(const Inventory&) = delete;
    Inventory& operator=(const Inventory&) = delete;
    ~Inventory() = default;

    /// Changes the size limits, for a reload of the configuration.
    ///
    /// Nothing is removed: with a lower device limit the devices that are there stay, and new
    /// ones are refused (and counted) until there are fewer than the limit, and evict as usual
    /// once there are exactly as many.
    void setLimits(const Limits& limits);

    /// Changes the timing, for a reload of the configuration. It applies from the next expire()
    /// and age(), so a shorter time can take effect on what is already stored.
    void setTuning(const Tuning& tuning) { tuning_ = tuning; }

    /// Returns the timing in use.
    const Tuning& tuning() const { return tuning_; }

    /// Sets the function that is told about every subject that leaves the Inventory.
    ///
    /// It is called for each removal: a capacity eviction, ageing, forgetDevice() (also for an
    /// address that has no device) and switchRemoved() (for the switch and each of its ports),
    /// right after the subject is gone.
    /// The Core uses it to resolve the alerts about the subject. It must not call mutators.
    void setRemovalHook(std::move_only_function<void(const Subject&)> hook) {
        on_removed_ = std::move(hook);
    }

    /// Tells whether the source of @p input runs. All inputs are available until released.
    bool inputAvailable(Input input) const { return available_[static_cast<size_t>(input)]; }

    /// Sets whether the source of @p input runs.
    ///
    /// When it goes from available to unavailable the live state of the input becomes unknown, as
    /// after a restart, and the history stays. The router links are the link of the router ports
    /// and the state of the interfaces, the switch links are the link of the switch ports and the
    /// attachment of the devices to them, the leases are the current leases of the devices. The
    /// inputs of the samples (system, traffic and Wi-Fi) have no live state in the Inventory. It
    /// publishes no event and resolves no alert, Core::setInputAvailable() does.
    /// @return True if the input was released by this call.
    bool setInputAvailable(Input input, bool available);

    /// Sets the networks whose devices are tracked, from the configuration.
    void setMonitoredNetworks(std::vector<NetworkName> networks);

    /// A neighbour table entry on @p netdev: a presence observation.
    void neighborSeen(const MacAddr& mac, const IpAddr& ip, std::string_view netdev);

    /// A DHCP lease: a presence observation, and the hostname is a DHCP name.
    ///
    /// Only the IPv4 lease becomes the device's current lease. A lease that is not observed is not
    /// presence: it only updates an existing device (unknown devices are ignored) with the lease,
    /// the DHCP name and the client ID, a lease without a client ID keeps the known one. The lease
    /// is added to its history if it is missing there, the times of a known one stay, so that its
    /// last time seen means the last DHCP exchange. The name is always observed, so it becomes the
    /// newest DHCP name.
    void leaseSeen(const MacAddr& mac, const LeaseObservation& lease);

    /// A bridge FDB entry or a switch port report: a presence observation.
    ///
    /// A router port is ignored as an attachment while the device is on a switch port that was
    /// confirmed in the last 5 minutes, because it is also learned on the port towards the switch.
    /// While the device has a Wi-Fi association, the report only counts as presence.
    void fdbEntry(const MacAddr& mac, const PortRef& port);

    /// A Wi-Fi association: attaches the device to the AP interface, whatever the switch ports
    /// reported, and stores the station data.
    void wifiStation(const MacAddr& mac, const WifiStation& station);

    /// Forgets the Wi-Fi association of an existing device, but only while it is on the AP
    /// interface @p ap_iface. A device that roamed to another one keeps its association.
    void wifiGone(const MacAddr& mac, std::string_view ap_iface);

    /// Adds a name to an existing device (unknown devices are ignored).
    void nameSeen(const MacAddr& mac, const Name& name);

    /// An open TCP port at @p ip of an existing device (publishes ServiceOpened for a new port).
    ///
    /// Like traffic, it counts only when @p ip is in a monitored prefix and @p mac owns it. A
    /// routed connection arrives with the MAC of the next hop and the address of the remote
    /// server, which must not give the router a service. An address without a known owner is
    /// ignored too, a later flow brings the port again.
    void serviceSeen(const MacAddr& mac, const IpAddr& ip, uint16_t tcp_port,
                     std::string_view banner);

    /// Adds a model that an existing device announced (unknown devices are ignored).
    ///
    /// The three texts are cut to kMaxTextBytes. A model with an empty part is ignored. It is not
    /// a presence observation and it publishes no event.
    void modelSeen(const MacAddr& mac, const DeviceModel& model);

    /// Counts an observation about the operating system of an existing device (unknown devices
    /// are ignored).
    ///
    /// @p label names what the observation matched, std::nullopt means that it matched nothing.
    /// The label is cut to kMaxTextBytes. A source has at most kMaxOsLabels labels, a new one
    /// replaces the one that was observed least recently when they are all taken. The counts
    /// stop at their largest value. It is not a presence observation and it publishes no event.
    void osObserved(const MacAddr& mac, OsSource source, std::optional<std::string_view> label);

    /// Traffic from an existing device: a presence observation.
    ///
    /// Flow data is spoofable, so it refreshes an address the device owns and never moves one.
    void trafficSeen(const MacAddr& mac, const IpAddr& ip);

    /// Creates or updates an interface and reports its up state.
    ///
    /// The name of the network is an identity, so an empty one or one longer than kMaxTextBytes is
    /// refused, nothing is stored and no event is published.
    /// @return False if the name was refused, true otherwise (even if there was no room).
    bool interfaceState(const InterfaceState& state);

    /// Creates or updates a port, reports its link state and replaces its counters.
    ///
    /// @p neighbor is the name of the LLDP neighbor of the port, empty if there is none. It is
    /// cut to kMaxTextBytes and replaces the stored one. It is only shown, so a change of it
    /// publishes nothing.
    void portState(const PortRef& reported, const LinkState& link, const Counters64& counters,
                   std::string_view neighbor = {});

    /// Creates or updates a switch.
    void switchState(const Switch& sw);

    /// Removes a switch and its ports.
    void switchRemoved(const SwitchId& requested);

    /// Sets the user's annotation of a device, which may not exist (yet).
    /// @return False if the annotation is new and half the device limit (at most 500) is reached.
    bool annotate(const MacAddr& mac, UserAnnotation annotation);

    /// Removes the annotation of a device, which stays otherwise.
    /// @return Whether there was one.
    bool removeAnnotation(const MacAddr& mac);

    /// Removes a device with its annotation and address ownership.
    ///
    /// The removal hook is told about @p mac in any case, so the alerts about an address that has
    /// only an annotation or nothing left are resolved too.
    /// @return Whether the device or its annotation was there.
    bool forgetDevice(const MacAddr& mac);

    /// Marks devices offline that were not seen for 10 minutes. Call it every minute.
    ///
    /// The time is counted from the later of the last observation and the process start. It also
    /// removes the OS labels that were not observed for a week, and the findings of a source
    /// that was not observed at all for that long.
    void expire();

    /// Removes devices without annotation, ports and interfaces unseen for 30 days.
    ///
    /// Monitored interfaces are never removed: without them the monitored filter would drop
    /// everything. Call only when the wall time is usable.
    void age();

    /// Moves every stored time earlier than the process start back by @p correction.
    ///
    /// For times that were loaded with an estimated clock offset.
    void correctTimes(Duration correction);

    /// Adds a loaded device with unknown presence and no RAM-only state.
    ///
    /// Restore functions publish no events. Eviction order comes from the stored times, so the
    /// order of loading does not matter. The strings are cut like the ones that the mutators
    /// are given, so a file cannot hold more than the live state could.
    /// @return False, with no change, if the MAC address is known or the limit is reached.
    bool restoreDevice(Device dev);
    /// Adds a loaded port with unknown link state, no counters and no LLDP neighbor.
    /// @return False, with no change, if the port is known or the limit is reached.
    bool restorePort(Port port);
    /// Adds a loaded interface with unknown state and no current prefixes.
    /// @return False, with no change, if the interface is known or the limit is reached.
    bool restoreInterface(Interface interface);
    /// Adds or replaces a loaded annotation, cutting its strings.
    ///
    /// Limited by Limits::restore_annotations only, so that lowering the other limits keeps the
    /// user's data.
    /// @return False, with no change, if the annotation is new and that limit is reached.
    bool restoreAnnotation(const MacAddr& mac, UserAnnotation annotation);

    /// Returns the device, or nullptr.
    const Device* device(const MacAddr& mac) const { return devices_.find(mac); }
    /// Returns the devices by MAC address.
    const CappedMap<MacAddr, Device>& devices() const { return devices_; }
    /// Returns the ports by reference.
    const CappedMap<PortRef, Port>& ports() const { return ports_; }
    /// Returns the interfaces by network name.
    const CappedMap<std::string, Interface>& interfaces() const { return interfaces_; }
    /// Returns the switches by id.
    const std::map<std::string, Switch>& switches() const { return switches_; }
    /// Returns the process start, the limit that correctTimes() corrects times before.
    TimePoint started() const { return start_; }
    /// Returns the networks whose devices are tracked, as set by setMonitoredNetworks().
    const std::vector<NetworkName>& monitoredNetworks() const { return monitored_; }
    /// Returns the user's annotations by MAC address (a device need not exist).
    const std::map<MacAddr, UserAnnotation>& annotations() const { return annotations_; }

    /// Returns the device that currently owns @p ip, if any.
    std::optional<MacAddr> owner(const IpAddr& ip) const;

    /// Returns the name to show: the user's, else the newest of the best source, else the
    /// MAC.
    std::string displayName(const MacAddr& mac) const;

    /// Tells whether the user marked the device as watched.
    bool watched(const MacAddr& mac) const;

    /// Returns how many new devices were dropped because the limit was reached.
    uint64_t devicesDropped() const { return devices_dropped_; }

  private:
    /// Tells whether @p netdev belongs to a monitored interface.
    bool monitoredNetdev(std::string_view netdev) const;
    /// Tells whether @p ip is in a prefix of a monitored interface.
    bool monitoredIp(const IpAddr& ip) const;
    /// Tells whether an observation on @p port is kept.
    bool monitoredPort(const PortRef& port) const;
    /// Tells whether @p network is in the monitored list.
    bool monitoredNetwork(const std::string& network) const;

    /// Returns the device, creating it if new, and sets @p created if so, so that the caller ends
    /// with publishAdded().
    /// @return nullptr if the device is new and the limit leaves no room.
    Device* findOrCreate(const MacAddr& mac, bool& created);
    /// Publishes DeviceAdded if @p created, last, so that a subscriber sees the observation.
    void publishAdded(const MacAddr& mac, bool created);
    /// Records a presence observation.
    void markSeen(Device& dev);
    /// Removes the OS labels and sources of all devices that were not observed for a week.
    void expireOs(TimePoint now);
    /// Records an address of @p dev and gives it the address if it had another owner.
    void observeAddress(Device& dev, const IpAddr& ip);
    /// Observes @p reported, cut, as the attachment of @p mac, for fdbEntry() and wifiStation().
    /// @p station is the association that wifiStation() reports, stored before the attachment
    /// changes. Null for an FDB report, which leaves the attachment of a device with an
    /// association.
    void observeAttachment(const MacAddr& mac, const PortRef& reported, const WifiStation* station);
    /// Records the already cut @p port as the attachment of @p dev, for observeAttachment().
    void recordAttachment(Device& dev, const PortRef& port, const WifiStation* station);
    /// Observes a name of @p dev, which makes it the newest of its source.
    void addName(Device& dev, const Name& name);
    /// Removes a device and the ownership of its addresses, tells the removal hook and publishes
    /// DeviceRemoved. Does nothing if there is no such device.
    void removeDevice(const MacAddr& mac);
    /// Calls the removal hook, if there is one.
    void notifyRemoved(const Subject& subject);
    /// Records that an address left the history of @p mac.
    void dropOwnership(const IpAddr& ip, const MacAddr& mac);
    /// Makes the loaded @p dev the owner of the addresses in @p owned that are in its history,
    /// unless another device owns them already. Publishes nothing.
    void restoreOwnership(const Device& dev, const std::vector<IpAddr>& owned);

    const Clock& clock_;                             ///< Source of the observation times.
    EventBus& bus_;                                  ///< Receives the domain events.
    TimePoint start_;                                ///< Process start.
    CappedMap<MacAddr, Device> devices_;             ///< Evicts the oldest `last_seen` when full.
    std::map<MacAddr, UserAnnotation> annotations_;  ///< The user's annotations.
    size_t max_annotations_;                         ///< Limit for annotate().
    size_t restore_annotations_;                     ///< Limit for restoreAnnotation().
    Tuning tuning_;                                  ///< Offline and forget times.
    CappedMap<PortRef, Port> ports_;                 ///< Evicts the oldest report when full.
    CappedMap<std::string, Interface> interfaces_;   ///< Evicts the oldest unmonitored report.
    std::map<std::string, Switch> switches_;         ///< Switches from the configuration.
    std::map<IpAddr, MacAddr> owners_;               ///< Current owner of each address.
    std::vector<NetworkName> monitored_;             ///< From the configuration.
    std::array<bool, kInputCount> available_;        ///< By Input.
    uint64_t devices_dropped_ = 0;                   ///< For the health report.
    std::move_only_function<void(const Subject&)> on_removed_;  ///< Told about every removal.
};

}  // namespace marmot
