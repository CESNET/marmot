#pragma once

#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/core.h"
#include "daemon/persistence.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

/// The most items that a list call returns at once, which keeps a reply far below 1 MiB.
inline constexpr size_t kMaxListLimit = 100;

/// The number of items that a list call returns when the request names no limit.
inline constexpr size_t kDefaultListLimit = 50;

/// What the `marmot` ubus object needs from the daemon.
struct ApiServices {
    Core& core;                ///< The state that the calls read and change.
    Persistence& persistence;  ///< Told about changes, and asked whether writes are possible.
    const Clock& clock;        ///< Converts the times of the replies.
    /// Fills the reply of `status`.
    std::function<void(BlobBuilder&)> status;
    /// Reloads the configuration and returns what it ignored.
    std::function<std::vector<std::string>()> reload;
};

/// The `marmot` object on ubus: the read calls `status`, `devices`, `device`, `ports` and
/// `alerts`, and the calls that change something: `reload`, `device_set`, `alert_ack`,
/// `ignore_add`, `ignore_del` and `forget_device`.
///
/// The handlers check their arguments and answer a bad one with `invalid argument` and an `error`
/// member that says what is wrong. A failed call replies with that member and nothing else, so
/// that it cannot be taken for a result. The `error` text is informational: the status code is
/// what a client relies on, because some transports (the JSON-RPC of uhttpd) drop the data of a
/// failed call, and a LuCI client has to declare the call with `reject: true` or look for `error`.
/// A call that changes what is persisted fails with the error `storage unavailable` while the
/// persistence cannot write. If the change is made but the write fails, the call fails with
/// `changed in memory, not saved: <reason>` (the next write or the shutdown tries again). List
/// calls take `offset` and `limit` (at most kMaxListLimit) and answer with the `total`. `devices`
/// lists a summary of each device (at most about 0.5 KB, so a page stays far below 1 MiB) and
/// `device` has the whole record, where an entry of `addrs` has `"owner": true` if the device owns
/// the address. Filtering and sorting of the lists are not implemented yet. Every credential stays
/// out of the replies, nothing here reads one.
///
/// `alerts` lists the newest alerts first, by when they opened. Its reply has `run`, a number that
/// tells this run of the daemon from the others, and `seq`, the number of the latest change. An
/// alert has a `seq` too, the number of its latest change in this run (0 if it has not changed
/// since the daemon loaded it). A client that polls for changes passes the `run` and `seq` of the
/// previous reply as `run` and `since`, and gets the alerts that changed after `since`, oldest
/// change first. A request with `since` whose `run` is missing or is not the current one gets
/// `reset: true` and the full listing, as without `since`, and the client starts over with the
/// `run` and `seq` of the reply. Otherwise `reset` is false. Alerts loaded at the start have
/// `seq` 0, so they show up only in a full listing.
class MarmotApi {
  public:
    /// Registers the object on @p connection, or returns why ubusd refused it.
    static std::expected<std::unique_ptr<MarmotApi>, std::string> create(UbusConnection& connection,
                                                                         ApiServices services);

    MarmotApi(const MarmotApi&) = delete;
    MarmotApi& operator=(const MarmotApi&) = delete;
    ~MarmotApi();

  private:
    /// Creates the handlers' state. The object is registered by create().
    explicit MarmotApi(ApiServices services) : services_(std::move(services)) {}

    /// Returns the methods of the object, whose handlers call back into this.
    std::vector<UbusObject::Method> methods();

    /// Handles `status`.
    UbusStatus status(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `devices`.
    UbusStatus devices(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `device`.
    UbusStatus device(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `ports`.
    UbusStatus ports(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `alerts`.
    UbusStatus alerts(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `reload`.
    UbusStatus reload(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `device_set`.
    UbusStatus deviceSet(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `alert_ack`.
    UbusStatus alertAck(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `ignore_add`.
    UbusStatus ignoreAdd(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `ignore_del`.
    UbusStatus ignoreDel(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `forget_device`.
    UbusStatus forgetDevice(const BlobView& request, BlobBuilder& reply) const;

    ApiServices services_;                ///< What the handlers use.
    std::unique_ptr<UbusObject> object_;  ///< The registered object.
};

}  // namespace marmot
