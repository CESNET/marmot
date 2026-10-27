#pragma once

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
/// An entry counts only in the state reachable, delay or probe. A stale entry may be a device
/// that left long ago, and an incomplete or failed one has no address. The link-layer address
/// must be a unicast, non-zero MAC.
std::expected<NeighborObservation, NeighborReject> parseNeighbor(
    std::span<const std::byte> payload);

/// The source `neighbors`: the neighbour table of the kernel, as presence of devices.
///
/// Dumps the table at the start, every minute and after the kernel dropped events (once the dump
/// that is running has ended), and listens for changes in between. A removed entry is ignored: the
/// Inventory ends a presence by timeout.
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
    /// Starts the dump of the IPv4 entries, the IPv6 ones follow when it ends.
    void dump();
    /// Handles one message of the socket.
    void onMessage(const NetlinkMessage& message);

    Context* context_ = nullptr;             ///< Set while running.
    std::unique_ptr<Timer> timer_;           ///< Runs dump() every kDumpInterval.
    std::unique_ptr<NetlinkSocket> socket_;  ///< Dumps and events of the kernel.
    bool dumping_ = false;       ///< A dump is running, from the IPv4 request to the end.
    TimePoint dump_started_;     ///< When the running dump started.
    bool ipv6_pending_ = false;  ///< The IPv6 dump waits for the end of the IPv4 one.
    ModuleStatus status_;        ///< What status() returns, with the counters events,
                                 ///< dumps, dumps_done, resyncs, malformed and kernel_errors.
};

}  // namespace marmot
