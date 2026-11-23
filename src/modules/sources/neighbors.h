#pragma once

#include <sys/socket.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/timer.h"
#include "openwrt/netlink.h"

namespace marmot {

/// What a kernel neighbour entry says about a device that is alive.
struct NeighborObservation {
    MacAddr mac;           ///< Link-layer address of the neighbour.
    IpAddr ip;             ///< Network-layer address.
    uint32_t ifindex = 0;  ///< Interface that the entry is on.
};

/// Why a neighbour message gives no observation.
enum class NeighborReject : uint8_t {
    kIgnored,    ///< A well-formed entry that says nothing about presence.
    kMalformed,  ///< The message or an attribute is truncated or has an impossible size.
};

/// Reads the payload of an RTM_NEWNEIGH message.
///
/// An entry counts only in the state reachable. A stale, delay or probe entry may be a device
/// that left long ago (the router's own traffic and the probe of a watched device move a
/// stale entry there), and an incomplete or failed one has no address. The link-layer address
/// must be a unicast, non-zero MAC.
std::expected<NeighborObservation, NeighborReject> parseNeighbor(
    std::span<const std::byte> payload);

/// What a bridge FDB entry says about a device that is alive.
struct FdbObservation {
    MacAddr mac;           ///< Link-layer address of the device.
    uint32_t ifindex = 0;  ///< The port that the address was learned on.
};

/// Reads the payload of an RTM_NEWNEIGH message of the bridge (the family AF_BRIDGE).
///
/// Only the state reachable counts. The router's own addresses are permanent, the configured
/// ones are static and an expired one is stale. An entry of the hardware table of a port (the flag
/// NTF_SELF), which the switch drivers add to the dump, is ignored. An entry on the bridge device
/// itself, which is the master that it names, is no port and ignored. A message of another family
/// is ignored. The link-layer address must be a unicast, non-zero MAC.
std::expected<FdbObservation, NeighborReject> parseFdb(std::span<const std::byte> payload);

/// An address to probe, and the network device that it is reached through.
struct ProbeTarget {
    IpAddr ip;           ///< The address of the device.
    std::string netdev;  ///< The layer 3 device of its interface, such as `br-lan`.
};

/// Returns what to probe at @p now, a target for every device that qualifies. Their number is
/// bounded by the limit of the annotations.
///
/// A device is probed if it exists, the user marked it as watched and it was last seen more
/// than half of the offline time less one dump interval ago (Tuning::offline_after, 4 minutes by
/// default, at least 0), counted from the later of the last observation and the process start, so
/// that the probe comes at least one dump before the device is gone.
/// Its address is the newest one that it owns and that is in a prefix of a monitored interface,
/// so a link-local IPv6 address is not probed. A device without such an address is not probed.
std::vector<ProbeTarget> probeTargets(const Inventory& inventory, TimePoint now);

/// Returns the body of the RTM_NEWNEIGH request that probes @p ip on the interface @p ifindex.
///
/// It is meant for NLM_F_REQUEST | NLM_F_CREATE. The flag NTF_USE makes the kernel resolve the
/// address again: a stale entry is probed after a short delay, a missing or failed one at once.
/// A device that is alive answers and the entry becomes reachable, which the kernel announces.
std::vector<std::byte> probeRequest(const IpAddr& ip, uint32_t ifindex);

/// The source `neighbors`: the neighbour table of the kernel, as presence of devices.
///
/// Reads the IPv4 and IPv6 neighbour tables and the forwarding database of the bridges. The first
/// two tell that a device with an address is alive, the last one on which port of the router a
/// device is, which also covers a device that has no address in the tables. It dumps them one
/// after the other at the start, every minute, when an interface comes up and after the kernel
/// dropped events, and listens for changes in between. The Inventory drops the entries of an
/// interface that it does not know, so the dump of the start may be lost until the interface
/// comes up. A request that comes while a dump runs is served by one more dump when it ends. A
/// removed entry is ignored: the Inventory ends a presence by timeout.
///
/// A learned FDB entry stays reachable until the ageing time of the bridge (300 s by default), and
/// keeps the device present that long, so that the device is gone up to about 5 minutes later
/// than the offline time. That is accepted, the FDB is a source of presence by design.
///
/// A device that the user marked as watched and that was not seen for a while is also asked
/// to answer, with every dump of the timer: the kernel then looks for its address in the network,
/// so a device that is there but silent becomes reachable and shows in the table.
class NeighborsSource final : public Module {
  public:
    /// How often the table is dumped again, for the entries that no event reported.
    static constexpr Duration kDumpInterval = std::chrono::seconds{60};

    std::string_view name() const override { return "neighbors"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    friend struct NeighborsSourceTest;  ///< Feeds crafted netlink messages.

    /// The address families of the dumps, in the order that they run.
    static constexpr std::array<uint8_t, 3> kDumpFamilies = {AF_INET, AF_INET6, AF_BRIDGE};

    /// Starts the dump of the IPv4 entries, the next families follow when it ends. A dump that is
    /// running is not disturbed, another one follows it.
    void dump();
    /// Probes the watched devices that were not seen for a while, see probeTargets().
    void probe();
    /// Asks for the dump of the family kDumpFamilies[next_family_] and moves on to the next one.
    void requestNext();
    /// Handles one message of the socket.
    void onMessage(const NetlinkMessage& message);
    /// Reports a neighbour entry of the family IP to the Inventory.
    void onNeighbor(std::span<const std::byte> payload);
    /// Reports a bridge entry to the Inventory.
    void onFdb(std::span<const std::byte> payload);

    Context* context_ = nullptr;             ///< Set while running.
    std::unique_ptr<Timer> timer_;           ///< Runs dump() every kDumpInterval.
    std::unique_ptr<NetlinkSocket> socket_;  ///< Dumps and events of the kernel.
    bool dumping_ = false;            ///< A dump is running, from the IPv4 request to the end.
    TimePoint dump_started_;          ///< When the running dump started.
    size_t next_family_ = 0;          ///< The index in kDumpFamilies of the dump that waits.
    uint32_t dump_seq_ = 0;           ///< Sequence number of the request of the running dump.
    bool dump_again_ = false;         ///< A dump was requested while one ran, it starts at its end.
    Subscription interface_changed_;  ///< The InterfaceChanged subscription, empty while stopped.
    ModuleStatus status_;             ///< What status() returns, with the counters events,
                           ///< dumps, dumps_done, resyncs, fdb_entries, probes, malformed and
                           ///< kernel_errors.
};

}  // namespace marmot
