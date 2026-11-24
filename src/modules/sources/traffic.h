#pragma once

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
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/series.h"
#include "core/timer.h"
#include "openwrt/netlink.h"

namespace marmot {

/// What a conntrack message says about one connection.
struct ConntrackEntry {
    uint32_t id = 0;           ///< The id of the connection in the kernel.
    IpAddr orig_src;           ///< The source of the first packet, before any NAT.
    IpAddr reply_src;          ///< The source of the first reply, which is after NAT the host
                               ///< that the first packet went to, else its destination.
    uint64_t orig_bytes = 0;   ///< Bytes counted in the direction of the first packet.
    uint64_t reply_bytes = 0;  ///< Bytes counted in the direction of the replies.
};

/// Why a conntrack message gives no entry.
enum class ConntrackReject : uint8_t {
    kNoCounters,  ///< A well-formed message without byte counters, as when accounting is off.
    kMalformed,   ///< The message or an attribute is truncated or has an impossible size.
};

/// Reads the payload of a conntrack message, a dump entry or the event of a destroyed connection.
///
/// The payload is the nfgenmsg and the attributes after it. The counters are those of both
/// directions, and a message with only one of them has none. The addresses are IPv4 or IPv6,
/// both tuples of the same family.
std::expected<ConntrackEntry, ConntrackReject> parseConntrack(std::span<const std::byte> payload);

/// The bytes that a device received and sent.
struct DeviceBytes {
    uint64_t rx = 0;  ///< Bytes the device received.
    uint64_t tx = 0;  ///< Bytes the device sent.
};

/// The counters of the connections as last seen, and the bytes of the devices that follow.
///
/// A connection counts for the device that owns its original source address, which sends what
/// the original direction carries and receives what the replies carry. It also counts for the
/// device that owns the source of the replies (the internal host of a forwarded port, or the
/// original destination without NAT), which receives what the original direction carries and
/// sends what the replies carry. A device that owns both addresses is counted once, as the
/// sender. An address that no device owns counts for nobody. Conntrack sees what passes the IP
/// stack of the router (routed, translated, and to or from the router itself), not what is bridged
/// inside one LAN.
///
/// A dump gives the counters of every connection, which minus those of the last time is what the
/// connection carried in between. A destroyed connection gives its final counters the same way
/// and is forgotten. A connection that a dump did not list stays for one more dump, because a
/// dump of a busy table may skip an entry, and is forgotten if the next one misses it too. The
/// connections are bounded: a new one over the capacity is dropped and counted, and
/// contributes its bytes only when it is destroyed.
///
/// Counters that went back are taken for a new connection that got the id of a gone one, and
/// count in full. That is also what a reader that zeroes the counters causes (`conntrack -z`), so
/// Marmot undercounts while such a reader runs. nlbwmon zeroes them every 30 s, so the package
/// marmotd conflicts with it.
class ConnectionTable {
  public:
    /// The most connections that are remembered.
    static constexpr size_t kMaxConnections = 32768;

    /// Creates an empty table that holds at most @p capacity connections.
    explicit ConnectionTable(size_t capacity = kMaxConnections) : capacity_(capacity) {}

    /// Starts a dump, whose entries are given to dumped() and which endDump() ends.
    void beginDump() { ++dump_; }

    /// Counts what the connection @p entry of the dump carried since the last time.
    /// @param entry One connection of the dump.
    /// @param owners Tells which device owns an address.
    void dumped(const ConntrackEntry& entry, const Inventory& owners);

    /// Ends the dump and forgets the connections that this and the dump before did not list.
    void endDump();

    /// Counts what the destroyed connection @p entry carried since the last time and forgets it.
    void destroyed(const ConntrackEntry& entry, const Inventory& owners);

    /// Returns the bytes counted since the last call, per device, and starts afresh.
    std::map<MacAddr, DeviceBytes> take();

    /// Returns how many connections are remembered.
    size_t size() const { return connections_.size(); }

    /// Returns how many new connections were dropped because the table was full.
    uint64_t dropped() const { return dropped_; }

    /// Returns how many times the counters of a connection went back.
    uint64_t resets() const { return resets_; }

  private:
    /// What is remembered of one connection.
    struct Counters {
        uint64_t orig_bytes = 0;   ///< The original direction at the last sight.
        uint64_t reply_bytes = 0;  ///< The replies at the last sight.
        uint64_t dump = 0;         ///< The number of the last dump that listed it.
    };

    /// Adds the bytes that @p entry carried since @p seen to the device that they belong to.
    void attribute(const ConntrackEntry& entry, const Counters& seen, const Inventory& owners);

    size_t capacity_;                           ///< The most connections.
    std::map<uint32_t, Counters> connections_;  ///< By the id in the kernel.
    std::map<MacAddr, DeviceBytes> bytes_;      ///< Counted since take().
    uint64_t dump_ = 0;                         ///< The number of the running or last dump.
    uint64_t dropped_ = 0;                      ///< See dropped().
    uint64_t resets_ = 0;                       ///< See resets().
};

/// The source `traffic`: the bytes that each device received and sent, from the accounting of
/// conntrack.
///
/// Every minute it dumps the connections of the kernel over the netlink of the netfilter, which
/// needs the module kmod-nf-conntrack-netlink, and it listens for the connections that end, whose
/// final counters would be lost otherwise. The counters are read, never reset, because other
/// programs may read them too. The kernel counts bytes only with the setting
/// `net.netfilter.nf_conntrack_acct`, which OpenWrt turns on, and the status says so if it is off.
/// See ConnectionTable for what is counted.
///
/// At the end of each dump the bytes since the last one become a rate in bytes per second, the
/// series `<mac>/rx` and `<mac>/tx` of the devices, for a day at 5 min. A device has its series
/// from the first dump in which it had traffic, then gets 0 when it has none so that it shows as
/// quiet and not as a gap. It loses them when it leaves the Inventory. The first dump only reads
/// the counters that the connections have by then, so it gives no rates. Every later dump also
/// publishes the rates of all the devices as a TrafficSample.
///
/// There is one dump at a time. A tick that finds the last one unanswered says so in the status
/// and asks again, for the same dump. The start cannot tell that the kernel refuses a dump (for
/// want of kmod-nf-conntrack-netlink), so that shows in the status later.
class TrafficSource final : public Module {
  public:
    /// How often the connections are dumped.
    static constexpr Duration kDumpInterval = std::chrono::seconds{60};

    std::string_view name() const override { return "traffic"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }
    std::vector<Input> inputs() const override { return {Input::kTrafficSamples}; }
    std::vector<std::string> seriesIds() const override;
    const Series* series(std::string_view id) const override;

  private:
    friend struct TrafficSourceTest;  ///< Feeds crafted netlink messages.

    /// The rates of one device.
    struct DeviceSeries {
        /// Creates the empty series.
        DeviceSeries();

        Series rx;  ///< Bytes per second that the device received.
        Series tx;  ///< Bytes per second that the device sent.
    };

    /// Starts as start() does, with the socket joined to the multicast @p groups.
    std::expected<void, std::string> startWith(Context& context, std::span<const unsigned> groups);
    /// Arms the timer for the next dump and asks for it.
    void dump();
    /// Handles one message of the socket.
    void onMessage(const NetlinkMessage& message);
    /// Reads a conntrack message and counts what is wrong with it.
    std::optional<ConntrackEntry> read(std::span<const std::byte> payload);
    /// Ends a dump and adds the rates of the time since the last one to the series.
    void endDump();

    Context* context_ = nullptr;               ///< Set while running.
    std::unique_ptr<Timer> timer_;             ///< Runs dump() every kDumpInterval.
    std::unique_ptr<NetlinkSocket> socket_;    ///< Dumps and events of the kernel.
    ConnectionTable table_;                    ///< The connections and the bytes they carried.
    std::map<MacAddr, DeviceSeries> devices_;  ///< The series by device.
    std::optional<TimePoint> last_end_;        ///< When the last dump ended, none before the first.
    bool dumping_ = false;                     ///< A dump was asked for and has not ended.
    uint32_t dump_seq_ = 0;                    ///< The sequence number of the running request.
    bool generation_open_ = false;   ///< The table began a dump that endDump() has not ended.
    uint64_t no_counters_seen_ = 0;  ///< The counter no_counters when the last dump ended.
    std::string message_;            ///< What status() says, see dump() and endDump().
    ModuleStatus status_;  ///< What status() returns, with the counters dumps, dumps_done,
                           ///< destroy_events, no_counters, malformed and overruns.
};

}  // namespace marmot
