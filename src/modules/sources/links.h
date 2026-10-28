#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/timer.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

/// Reads the logical networks from the reply of `network.interface dump`.
///
/// An interface without a name or without a device is skipped, so is any member of another type
/// than expected. The prefixes are the IPv4 and IPv6 addresses and the assigned IPv6 prefixes.
std::vector<InterfaceState> parseInterfaceDump(const BlobView& reply);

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

/// The source `links`: tells the Inventory which logical networks exist, and their state.
///
/// Asks netifd at the start and every minute. The Inventory keeps the observations of a network
/// only when it knows its device, so the source of the neighbours depends on this one.
class LinksSource final : public Module {
  public:
    /// How often netifd is asked.
    static constexpr Duration kPollInterval = std::chrono::seconds{60};
    /// How long netifd has to answer, shorter than the poll interval.
    static constexpr Duration kCallTimeout = std::chrono::seconds{10};

    /// Creates the source, which asks @p connection.
    /// @param connection Where netifd is asked, it must outlive the source.
    /// @param call_timeout How long netifd has to answer, a parameter for the tests.
    explicit LinksSource(UbusConnection& connection, Duration call_timeout = kCallTimeout)
        : connection_(connection), call_timeout_(call_timeout) {}

    std::string_view name() const override { return "links"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    /// Asks netifd, unless the last question is still open.
    void poll();
    /// Handles the end of the question.
    void onReply(UbusStatus status, const BlobView& reply);

    UbusConnection& connection_;      ///< Where netifd is asked.
    Duration call_timeout_;           ///< How long netifd has to answer.
    Context* context_ = nullptr;      ///< Set while running.
    std::unique_ptr<Timer> timer_;    ///< Runs poll() every kPollInterval.
    std::unique_ptr<UbusCall> call_;  ///< The open question, if any.
    ModuleStatus status_;             ///< What status() returns, with the counters polls,
                           ///< failures, interfaces and rejected (the last two of the last dump).
};

}  // namespace marmot
