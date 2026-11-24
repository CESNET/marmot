#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/core.h"
#include "core/module.h"
#include "daemon/persistence.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

/// The most items that a list call returns at once, which keeps a reply far below 1 MiB.
inline constexpr size_t kMaxListLimit = 100;

/// The longest mute that `notifications_mute` sets with a time, a day.
inline constexpr uint64_t kMaxMuteMinutes = 1440;

/// The number of items that a list call returns when the request names no limit.
inline constexpr size_t kDefaultListLimit = 50;

/// The outcome of a reload.
struct ReloadResult {
    bool accepted;                      ///< False if the configuration was rejected and kept.
    std::vector<std::string> warnings;  ///< What was ignored, or why it was rejected.
};

/// What the `marmot` ubus object needs from the daemon.
struct ApiServices {
    Core& core;                ///< The state that the calls read and change.
    Persistence& persistence;  ///< Told about changes, and asked whether writes are possible.
    const Clock& clock;        ///< Converts the times of the replies.
    /// Fills the reply of `status`.
    std::function<void(BlobBuilder&)> status;
    /// Reloads the configuration.
    std::function<ReloadResult()> reload;
    /// Starts a test message on the channel with the given name, and tells what happened.
    std::function<TestStart(const std::string&)> test_notification;
    /// Drops the notifications that wait to be sent, when they are muted.
    std::function<void()> discard_notifications;
    /// Returns the running module with the given name, or nullptr if there is none.
    std::function<const Module*(std::string_view)> module;
    /// Returns all running modules, which add to the reply of `device`.
    std::function<std::vector<const Module*>()> modules;
};

/// The `marmot` object on ubus: the read calls `status`, `devices`, `device`, `ports`, `alerts`,
/// `ignore_list`, `metrics` and `module_device`, and the calls that change something: `reload`,
/// `device_set`, `alert_disregard`, `ignore_add`, `ignore_del`, `forget_device`,
/// `test_notification` and `notifications_mute`.
///
/// The handlers check their arguments and answer a bad one with `invalid argument` and an `error`
/// member that says what is wrong. A failed call replies with that member and nothing else, so
/// that it cannot be taken for a result. The `error` text is informational: the status code is
/// what a client relies on, because some transports (the JSON-RPC of uhttpd) drop the data of a
/// failed call, and a LuCI client has to declare the call with `reject: true` or look for `error`.
/// A call that changes what is persisted fails with the error `storage unavailable` while the
/// persistence cannot write. If the change is made but the write fails, the call fails with
/// `changed in memory, not saved: <reason>` (the next write or the shutdown tries again). While
/// `user.jsonl` is kept because user data could not be completely restored, `device_set`,
/// `ignore_add`, `ignore_del`, `forget_device` and `notifications_mute` fail up front and change
/// nothing. List calls take
/// `offset` and `limit` (at most kMaxListLimit) and answer with the `total`. `devices` lists a
/// summary of each device (at most about 0.5 KB, so a page stays far below 1 MiB), with the `ssid`
/// while it is associated, and its `attached` is the last known port. `device` has the whole
/// record, where an entry of `addrs` has `"owner": true` if the device owns the address. The
/// member `os` is there only if a source observed something about the operating system: it has
/// `tcp`, `http` and `ssh` (each only if present) with `since`, `last_observed`, `unmatched` (the
/// observations that matched no label) and `labels`, a list of `label`, `count`, `first` and
/// `last`. There is no verdict, only what each source saw. The member `models` lists the models
/// that the device announced, each with `service`, `key`, `text`, `first` and `last`. Each running
/// module may add members to a table of its own, named like the module, inside the table
/// `modules` of the reply of a device that is known (see Module::deviceDetail()).
/// `ports` lists the ports with the current link (`link_now`, with `duplex`) and the counters, the
/// `neighbor` (the LLDP name) when one is known, and the `devices` (`mac` and `name`) whose current
/// attachment is the port and that are online now. It also lists the managed `switches` (not
/// paged): the `id`, the `address` and the `name` that the switch reports, empty while unknown.
/// The optional `port` (with `switch`, left out or empty for a port of the router) lists only that
/// port, so that a page can read one beyond the first page, and an unknown one gives an empty list.
/// `switch` without `port` is invalid. The `switches` and `interfaces` are not filtered.
/// `ports` also lists the logical `interfaces` (not paged): the `network`, `up_now` while the state
/// is known, whether it is `monitored`, the change log `up` (`up` and `since` of each entry) and
/// the prefixes in `addrs`. The only filters are `alerts` by state and subject and `ports` by one
/// port, and nothing sorts on request. Every credential stays out of the replies, nothing here
/// reads one.
///
/// `device_set` takes the `mac` and any of `name`, `description` and `watched` (an empty string
/// or false clears), and the settings of the rule `device_traffic` of this device: the thresholds
/// `download_mbps` and `upload_mbps` in Mbit/s, each a whole number from 1 to 100000 where 0 clears
/// it, and `traffic_severity` (`info`, `warning` or `critical`, an empty string clears it). A
/// setting that is cleared gives way to the global value of the module `load_rules` again. What is
/// not given stays as it is, and an annotation with nothing left in it is removed. The `annotation`
/// of `device` returns the settings that are set.
///
/// `alerts` lists the alerts with the latest activity first, which is when one resolved or else
/// when it opened. Its optional `state` is `open` (unresolved conditions), `resolved` (everything
/// else, also the one-off events) or `all`, the default. Its optional `subject` (a table as in
/// `ignore_add`) keeps only the alerts of that subject, and `total` counts the filtered list.
/// `ignore_list` lists the ignore rules as
/// `{"rules":[{"id","alert_type","subject"}]}`, where `alert_type` and `subject` are left out when
/// the rule does not match on them. There are at most 1000 rules, so the list is not paged.
///
/// `alert_disregard` takes the `id` of an open alert whose type can be disregarded (the entries
/// of `alerts` say so with `disregardable`). It closes the alert as `disregarded`, tells the
/// analyzer to accept the current state, and replies `{"ok":true}`. An unknown id answers
/// `not found`, an alert that is not open or whose type cannot be disregarded answers `invalid
/// argument`. Nothing is written right away, so it does not need the storage: the change is saved
/// with the next important snapshot, and a crash before that can bring the alert back.
///
/// `notifications_mute` takes `mute`: true mutes the notification channels, for `minutes` (1 to
/// 1440) or until it is called with false, and drops what waits to be sent. The system log, the
/// alert history and the test messages go on. `status` shows a mute that holds as `mute`, with its
/// end in epoch seconds as `until` if it has one.
///
/// `metrics` reads the measurement series of a running module. `{"module":"system"}` lists them
/// as `{"series":[{"id","last","time"}]}`, where `time` is when the last value was taken (a
/// series without a sample has neither `last` nor `time`). The list is bounded by what the module
/// keeps, about 60 B per series, so even the 2000 or so series of a traffic module stay far below
/// 1 MiB. `{"module":"system","series":"cpu","period":3600,"points":120}` returns
/// `{"id","step","points":[[time,value],...]}`, with the times in epoch seconds, the step in
/// seconds and the values rounded to two decimals. `period` is in seconds, from 60 to 86400
/// (default 3600), and `points` is from 1 to 360 (default 120). An unknown or stopped module and
/// an unknown series answer `not found`.
///
/// `module_device` takes the `module` and the `mac` of a device, and returns what the running
/// module answers about that device (see Module::deviceQuery()), which is more than the module
/// adds to `device`. A bad argument answers `invalid argument`, and a module that does not run or
/// a device that the Inventory does not know answers `not found`.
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
    /// Handles `metrics`.
    UbusStatus metrics(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `module_device`.
    UbusStatus moduleDevice(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `reload`.
    UbusStatus reload(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `test_notification`.
    UbusStatus testNotification(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `notifications_mute`.
    UbusStatus notificationsMute(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `device_set`.
    UbusStatus deviceSet(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `alert_disregard`.
    UbusStatus alertDisregard(const BlobView& request, BlobBuilder& reply) const;
    /// Handles `ignore_list`.
    UbusStatus ignoreList(const BlobView& request, BlobBuilder& reply) const;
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
