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
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/series.h"
#include "core/timer.h"
#include "openwrt/blob.h"
#include "openwrt/netlink.h"
#include "openwrt/ubus.h"

namespace marmot {

/// Reads one logical network from @p entry, an entry of the dump or the data of a notification
/// of netifd, which have the same fields.
///
/// Returns nullopt if it is not a table, has no name or has no boolean `up`. An interface
/// without a device, such as a protocol that is down, has an empty device. The prefixes are the
/// IPv4 and IPv6 addresses and the assigned IPv6 prefixes, one that is not valid is skipped.
std::optional<InterfaceState> parseInterface(const BlobView& entry);

/// Reads the logical networks from the reply of `network.interface dump`.
///
/// Returns nullopt if the dump is malformed: `interface` is not a list, or an entry is not valid
/// for parseInterface(), which reads the entries. An empty list is a valid, empty snapshot.
std::optional<std::vector<InterfaceState>> parseInterfaceDump(const BlobView& reply);

/// What an RTM_NEWLINK message says about a network device.
struct LinkObservation {
    uint32_t ifindex = 0;  ///< Index of the device.
    std::string name;      ///< Name of the device, such as `lan1`.
    bool carrier = false;  ///< Whether the link is up (IFF_LOWER_UP).
    uint32_t master = 0;   ///< Index of the bridge it is a member of, 0 for none.
    Counters64 counters;   ///< The 64 bit statistics.
};

/// Why parseLink() gives no device.
enum class LinkError : uint8_t {
    kMalformed,  ///< The message or an attribute is truncated or has an impossible size.
    kForeign,    ///< The message is not of the family AF_UNSPEC, such as the bridge ones.
};

/// Reads the payload of an RTM_NEWLINK message.
///
/// The name and the statistics are required, the name at most as long as the kernel allows,
/// the master is optional. The bridge sends messages of the family AF_BRIDGE on every change
/// of its ports, which have no statistics and are not read.
std::expected<LinkObservation, LinkError> parseLink(std::span<const std::byte> payload);

/// The most router ports that are taken from board.json, far above what a router has.
inline constexpr size_t kMaxBoardPorts = 64;

/// Reads the router ports from the content of /etc/board.json, as LuCI does.
///
/// For every role under `network` (lan, wan and so on), each entry of `ports` is a port, or else
/// the `device`. A name that is not a string, is empty or is longer than a netdev name is skipped,
/// so are repeats, and the list stops at kMaxBoardPorts.
std::vector<std::string> parseBoardPorts(const BlobView& board);

/// Reads the state of the link of the netdev @p netdev from the sysfs at @p sys.
///
/// A link without carrier has no speed and no duplex. A speed or duplex that cannot be read or
/// that the driver does not know (-1, `unknown`) stays 0 or Duplex::kUnknown.
LinkState readLinkState(const std::string& sys, const std::string& netdev, bool carrier);

/// Where the source `links` reads from. The defaults are the real system, tests point them at a
/// directory of their own.
struct LinksPaths {
    std::string board = "/etc/board.json";  ///< Lists the router ports.
    std::string sys = "/sys";               ///< Holds `class/net`.
};

/// The source `links`: the logical networks, the router ports and which netdevs are bridge
/// members.
///
/// Asks netifd at the start and every minute for the logical networks, and follows its
/// notifications `interface.update` and `interface.down` in between, so that an outage shorter than
/// a minute is seen. A notification sets one network, only the dump removes networks that left the
/// configuration. Replies and notifications are applied in the order they arrive. Dumps the links
/// of the kernel at the start and every 10 seconds, and listens for changes in between. For the
/// netdevs that /etc/board.json lists, which is read again with every dump, it reports the state of
/// the link and the counters to the Inventory. The Inventory keeps the observations of a network
/// only when it knows its device or one of its members, so the source of the neighbours depends
/// on this one. The members of a network are the netdevs whose master is its device, as the links
/// say, and they are reported again when they change. A removed link is ignored: the Inventory
/// ages its port out.
///
/// It also publishes the WanSample for the L3 device of the interface that the option
/// `wan_interface` names (netifd tells the device, which may be no router port, such as
/// `pppoe-wan`): at the end of a complete dump, the rate since the reference dump, which is the
/// last complete one that is at least kWanWindow older, so about once a minute. A shorter window
/// would follow the bursts of the traffic, which a hold of a minute cannot tell from a quiet link.
/// There is none if the device is unknown, was not in the dump, is another netdev than the
/// reference (another name or index, as after a reconnect) or has counters that went back. The
/// next dump then starts afresh. Only that one interface counts, there is no sum over several WANs.
///
/// For each router port it keeps the series `<netdev>/rx` and `<netdev>/tx`, the bytes per second
/// between two dumps, for an hour at 10 s and for a day at 5 min. A port that leaves board.json
/// loses its series.
class LinksSource final : public Module {
  public:
    /// How often netifd is asked.
    static constexpr Duration kPollInterval = std::chrono::seconds{60};
    /// How long netifd has to answer, shorter than the poll interval.
    static constexpr Duration kCallTimeout = std::chrono::seconds{10};
    /// How often the links are dumped again, which also picks up a changed speed.
    static constexpr Duration kDumpInterval = std::chrono::seconds{10};
    /// How long the window of the WanSample is at least, so that it covers a few dumps.
    static constexpr Duration kWanWindow = std::chrono::seconds{50};
    /// The most netdevs that are remembered for the members, far above what a router has.
    static constexpr size_t kMaxNetdevs = 1024;

    /// Creates the source, which asks @p connection.
    /// @param connection Where netifd is asked, it must outlive the source.
    /// @param paths Where the board and the sysfs are.
    /// @param call_timeout How long netifd has to answer, a parameter for the tests.
    explicit LinksSource(UbusConnection& connection, LinksPaths paths = LinksPaths{},
                         Duration call_timeout = kCallTimeout)
        : connection_(connection), paths_(std::move(paths)), call_timeout_(call_timeout) {}

    std::string_view name() const override { return "links"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }
    std::vector<Input> inputs() const override { return {Input::kRouterLinks}; }
    std::vector<std::string> seriesIds() const override;
    const Series* series(std::string_view id) const override;

  private:
    friend struct LinksSourceTest;  ///< Feeds crafted netlink messages.

    /// What is remembered of a netdev.
    struct Netdev {
        std::string name;         ///< Name of the device.
        uint32_t master = 0;      ///< Index of its bridge, 0 for none.
        uint64_t generation = 0;  ///< The dump that last reported it.
    };

    /// The counters of the L3 device of the WAN as one dump reported them.
    struct WanCounters {
        uint32_t ifindex = 0;   ///< Index of the device.
        std::string name;       ///< Name of the device.
        TimePoint time;         ///< When the counters were read.
        uint64_t rx_bytes = 0;  ///< Received bytes.
        uint64_t tx_bytes = 0;  ///< Sent bytes.
    };

    /// The traffic of a router port, as it was when the last dump reported it.
    struct Traffic {
        TimePoint time;         ///< When the counters were read.
        uint64_t rx_bytes = 0;  ///< Received bytes.
        uint64_t tx_bytes = 0;  ///< Sent bytes.
    };

    /// The traffic series of a router port.
    struct PortSeries {
        Series rx;                    ///< Received bytes per second.
        Series tx;                    ///< Sent bytes per second.
        std::optional<Traffic> last;  ///< The counters of the last dump, none before the first.
    };

    /// Asks netifd, unless the last question is still open.
    void poll();
    /// Handles the end of the question.
    void onReply(UbusStatus status, const BlobView& reply);
    /// Handles a notification of netifd, which has the state of one network in @p data.
    void onNotify(std::string_view type, const BlobView& data);
    /// Gives @p state its members and reports it to the Inventory. Returns false if the
    /// Inventory refused the name.
    bool applyInterface(InterfaceState& state);
    /// Reads the router ports again and starts the dump of the links. A dump that is running
    /// is not disturbed, another one follows it.
    void dump();
    /// Handles the loss of events by the kernel.
    void onOverrun();
    /// Handles one message of the socket.
    void onMessage(const NetlinkMessage& message);
    /// Handles an RTM_NEWLINK message.
    void onLink(const NetlinkMessage& message);
    /// Reads /etc/board.json into ports_, and tells what is wrong with it.
    void readBoard();
    /// Reports the state of the link of a router port to the Inventory.
    void reportPort(const LinkObservation& link);
    /// Adds the bytes per second since the last dump to the series of the port @p netdev.
    void addRates(const std::string& netdev, const Counters64& counters);
    /// Remembers the counters of @p link if it is the L3 device of the WAN, in a dump reply.
    void noteWan(const LinkObservation& link);
    /// Publishes the WanSample at the end of a dump, if the dump was @p complete and the reference
    /// is at least kWanWindow older and has the same device. The counters of this dump become the
    /// reference then, or if the reference is missing or another device.
    void endWanDump(bool complete);
    /// Reports the interfaces again if the members of one changed.
    void refreshMembers();
    /// Returns the netdevs whose master is the netdev @p device, sorted.
    std::vector<std::string> membersOf(const std::string& device) const;

    UbusConnection& connection_;                  ///< Where netifd is asked.
    LinksPaths paths_;                            ///< Where the board and the sysfs are.
    Duration call_timeout_;                       ///< How long netifd has to answer.
    Context* context_ = nullptr;                  ///< Set while running.
    std::unique_ptr<Timer> timer_;                ///< Runs poll() every kPollInterval.
    std::unique_ptr<UbusCall> call_;              ///< The open question, if any.
    std::unique_ptr<UbusSubscriber> subscriber_;  ///< Follows the notifications of netifd.
    std::unique_ptr<Timer> dump_timer_;           ///< Runs dump() every kDumpInterval.
    std::unique_ptr<NetlinkSocket> socket_;       ///< Dumps and events of the kernel.
    bool dumping_ = false;          ///< A dump is running, from the request to the end.
    TimePoint dump_started_;        ///< When the running dump started.
    bool dump_again_ = false;       ///< A dump was requested while one ran, it starts at its end.
    bool dump_incomplete_ = false;  ///< The running dump lost or may have lost entries.
    uint32_t dump_seq_ = 0;         ///< Sequence number of the request of the running dump.
    uint64_t dump_damaged_ = 0;     ///< The damaged datagrams of the socket when the dump started.
    uint64_t generation_ = 0;       ///< Counts the dumps.
    std::map<uint32_t, Netdev> netdevs_;         ///< The netdevs by index, at most kMaxNetdevs.
    std::string wan_interface_ = "wan";          ///< The network of the WAN, from the ModuleConfig.
    std::optional<WanCounters> wan_now_;         ///< The WAN device in the running dump.
    std::optional<WanCounters> wan_before_;      ///< The WAN device in the reference dump.
    std::vector<std::string> ports_;             ///< The router ports of the last board.json.
    std::map<std::string, PortSeries> traffic_;  ///< The series of the router ports, by netdev.
    std::vector<InterfaceState> interfaces_;     ///< The networks of the last reply of netifd.
    std::string netifd_message_;                 ///< What is wrong with netifd, empty if nothing.
    std::string netlink_message_;  ///< What is wrong with the link dump, empty if nothing.
    std::string board_message_;    ///< What is wrong with board.json, empty if nothing.
    ModuleStatus status_;          ///< What status() returns, with the counters polls,
                           ///< failures (which counts a malformed notification too), interfaces,
                           ///< rejected (of the last dump), ports, notifications (of the types it
                           ///< follows), dumps, dumps_done, dumps_incomplete, events (which counts
                           ///< the replies of a dump too), malformed and kernel_errors.
};

}  // namespace marmot
