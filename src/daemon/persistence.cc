#include "daemon/persistence.h"

#include <sys/stat.h>
#include <sys/statvfs.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "core/timer.h"
#include "daemon/config.h"
#include "daemon/jsonl.h"
#include "daemon/log.h"
#include "daemon/serialize.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

/// The smallest room that a write asks for, and the size that a first write is assumed to have.
constexpr uint64_t kMinWriteBytes = uint64_t{64} * 1024;

/// Decodes the octal escapes (`\040` for a space) that /proc/mounts uses in paths.
std::string decodeMountPath(std::string_view text) {
    std::string result;
    for (size_t i = 0; i < text.size(); ++i) {
        const bool escape = text[i] == '\\' && i + 3 < text.size() && text[i + 1] >= '0' &&
                            text[i + 1] <= '3' && text[i + 2] >= '0' && text[i + 2] <= '7' &&
                            text[i + 3] >= '0' && text[i + 3] <= '7';
        if (escape) {
            result.push_back(static_cast<char>(((text[i + 1] - '0') << 6) |
                                               ((text[i + 2] - '0') << 3) | (text[i + 3] - '0')));
            i += 3;
        } else {
            result.push_back(text[i]);
        }
    }
    return result;
}

/// Returns the mount points in the text of /proc/mounts.
std::set<std::string> mountPoints(const std::string& mounts_text) {
    std::set<std::string> points;
    std::string_view remaining = mounts_text;
    while (!remaining.empty()) {
        const size_t end = remaining.find('\n');
        const std::string_view line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        const size_t first = line.find(' ');
        if (first == std::string_view::npos) {
            continue;
        }
        const size_t second = line.find(' ', first + 1);
        points.insert(decodeMountPath(line.substr(first + 1, second == std::string_view::npos
                                                                 ? std::string_view::npos
                                                                 : second - first - 1)));
    }
    return points;
}

/// Returns the size of the file @p path, 0 if there is none.
uint64_t fileSize(const std::string& path) {
    struct stat info{};
    return stat(path.c_str(), &info) == 0 ? static_cast<uint64_t>(info.st_size) : 0;
}

/// Returns the seconds of the wall clock for @p time, for the header of a file with times.
int64_t epochSeconds(const Clock& clock, TimePoint time) {
    return wallEpochSeconds(clock.toWall(time));
}

/// Returns the wall time that @p seconds after the epoch name.
Clock::WallTime wallTimeOf(int64_t seconds) {
    return Clock::WallTime{std::chrono::seconds{seconds}};
}

/// Returns the `type` of @p record, empty if it has none.
std::string typeOf(const BlobView& record) {
    const auto type = record.find("type");
    return std::string(type ? type->asString().value_or("") : "");
}

/// What the header of a file with times says of the run that saved it, in epoch seconds between
/// 0 and kMaxEpochSeconds.
struct SaveTimes {
    std::optional<int64_t> started;  ///< The start of the run.
    int64_t saved = 0;               ///< The save.
};

/// Reads the header of the file at @p path to get the times that it was saved with.
///
/// @param times Receives the times of the header. A header without a save time makes the file
/// corrupt, because its times could not be put in the past.
/// @return Loaded if the header is good, new if the file does not exist, else corrupt with the
/// reason. Only a file that is loaded is restored.
FileHealth readSaveTimes(const ReadJsonlFn& read, const std::string& path, SaveTimes& times) {
    FileHealth health;
    bool saved_missing = false;
    const JsonlResult result = read(path, [&](const BlobView& record) {
        const auto started = record.find("started");
        const auto saved = record.find("saved");
        const auto saved_seconds = saved ? saved->asInt64() : std::nullopt;
        saved_missing = !saved_seconds.has_value();
        times.saved = std::clamp<int64_t>(saved_seconds.value_or(0), 0, kMaxEpochSeconds);
        if (const auto started_seconds = started ? started->asInt64() : std::nullopt) {
            times.started = std::clamp<int64_t>(*started_seconds, 0, kMaxEpochSeconds);
        }
        return false;
    });
    if (result.status == JsonlStatus::kOk && saved_missing) {
        health.load = LoadState::kCorrupt;
        health.detail = "line 1: no save time";
    } else if (result.status == JsonlStatus::kOk) {
        health.load = LoadState::kLoaded;
    } else if (result.status == JsonlStatus::kCorrupt) {
        health.load = LoadState::kCorrupt;
        health.detail = result.detail;
    } else {
        health.load = LoadState::kNew;
    }
    return health;
}

/// Notes in @p health how reading the records of a file that is loaded ended: what was left out
/// is counted, and any problem makes the file corrupt, with what was read restored all the same.
/// A file that is missing now disappeared after its header was read.
void noteRead(const JsonlResult& result, FileHealth& health) {
    health.records_skipped += result.lines_skipped;
    if (result.status == JsonlStatus::kOk) {
        return;
    }
    health.load = LoadState::kCorrupt;
    health.detail =
        result.status == JsonlStatus::kMissing ? "cannot read, the file is gone" : result.detail;
}

/// Loads `user.jsonl` from @p dir. The annotations go into @p core, the ignore rules into
/// @p snapshot, at most AlertManager::kMaxIgnoreRules of them.
/// @p learning_written receives the learning start of the file, if it has one.
FileHealth loadUser(const ReadJsonlFn& read, const std::string& dir, Core& core,
                    AlertSnapshot& snapshot, std::optional<Clock::WallTime>& learning_written) {
    FileHealth health;
    health.load = LoadState::kLoaded;
    const JsonlResult result = read(dir + "/user.jsonl", [&](const BlobView& record) {
        const std::string type = typeOf(record);
        if (type == "annotation") {
            auto item = annotationFromBlob(record);
            if (!item || !core.inventory.restoreAnnotation(item->first, std::move(item->second))) {
                ++health.records_skipped;
            }
        } else if (type == "setup") {
            // A wall time, so it is not converted with the load offset.
            const auto started = record.find("learning_started");
            const auto seconds = started ? started->asInt64() : std::nullopt;
            if (seconds && *seconds >= 0 && *seconds <= kMaxEpochSeconds) {
                learning_written = wallTimeOf(*seconds);
                core.restoreLearningStart(*learning_written);
            } else {
                ++health.records_skipped;
            }
        } else if (type == "ignore") {
            auto rule = ignoreRuleFromBlob(record);
            if (!rule || snapshot.rules.size() >= AlertManager::kMaxIgnoreRules) {
                ++health.records_skipped;
            } else {
                snapshot.rules.push_back(std::move(*rule));
            }
        }
        return true;
    });
    if (result.status == JsonlStatus::kMissing) {
        health.load = LoadState::kNew;
        return health;
    }
    noteRead(result, health);
    return health;
}

/// Restores the records of `inventory.jsonl` in @p dir into @p core, and notes in @p report what
/// did not fit. Does nothing unless report.inventory says that the header was good.
void restoreInventory(const ReadJsonlFn& read, const std::string& dir, const LoadTimes& times,
                      Core& core, PersistenceHealth& report) {
    if (report.inventory.load != LoadState::kLoaded) {
        return;
    }
    Inventory& inventory = core.inventory;
    uint64_t& skipped = report.inventory.records_skipped;
    const JsonlResult result = read(dir + "/inventory.jsonl", [&](const BlobView& record) {
        const std::string type = typeOf(record);
        if (type == "device") {
            auto device = deviceFromBlob(record, times);
            if (!device) {
                ++skipped;
            } else if (!inventory.restoreDevice(std::move(*device)) && inventory.devices().full()) {
                report.devices_truncated = true;
                return false;
            }
        } else if (type == "port") {
            auto port = portFromBlob(record, times);
            if (!port) {
                ++skipped;
            } else if (!inventory.restorePort(std::move(*port)) && inventory.ports().full()) {
                report.ports_truncated = true;
            }
        } else if (type == "interface") {
            auto interface = interfaceFromBlob(record, times);
            if (!interface) {
                ++skipped;
            } else if (!inventory.restoreInterface(std::move(*interface)) &&
                       inventory.interfaces().full()) {
                report.interfaces_truncated = true;
            }
        }
        return true;
    });
    noteRead(result, report.inventory);
}

/// Restores the alerts of `alerts.jsonl` in @p dir into @p snapshot, at most @p max_alerts of
/// them, and notes what is skipped in @p health. Does nothing unless the header was good.
void restoreAlerts(const ReadJsonlFn& read, const std::string& dir, const LoadTimes& times,
                   size_t max_alerts, FileHealth& health, AlertSnapshot& snapshot) {
    if (health.load != LoadState::kLoaded) {
        return;
    }
    const JsonlResult result = read(dir + "/alerts.jsonl", [&](const BlobView& record) {
        if (typeOf(record) != "alert") {
            return true;
        }
        if (snapshot.alerts.size() >= max_alerts) {
            return false;
        }
        if (auto alert = alertFromBlob(record, times)) {
            snapshot.alerts.push_back(std::move(*alert));
        } else {
            ++health.records_skipped;
        }
        return true;
    });
    noteRead(result, health);
}

/// Appends records to a file until a byte budget is used up.
///
/// Once a record does not fit, all that follows is left out, so that what stays is the most
/// important part.
class BudgetedWriter {
  public:
    /// Writes to @p writer, which may grow by @p budget bytes from now on.
    BudgetedWriter(JsonlWriter& writer, uint64_t budget)
        : writer_(writer), limit_(writer.bytes() + budget) {}

    /// Appends @p record, or counts it in @p left_out if the budget is gone.
    ///
    /// A record that is too long for a line is skipped and counted by tooLong(), and the next
    /// one is tried.
    std::expected<void, std::string> add(const BlobBuilder& record, uint64_t& left_out) {
        if (!full_) {
            const auto written = writer_.appendWithin(record, limit_);
            if (!written) {
                return std::unexpected(written.error());
            }
            if (*written == AppendResult::kWritten) {
                return {};
            }
            if (*written == AppendResult::kTooLong) {
                ++too_long_;
                return {};
            }
            full_ = true;
        }
        ++left_out;
        return {};
    }

    /// Returns how many records were skipped for their length.
    uint64_t tooLong() const { return too_long_; }

  private:
    JsonlWriter& writer_;    ///< The file.
    uint64_t limit_;         ///< Total size of the file that must not be exceeded.
    bool full_ = false;      ///< Set when a record did not fit.
    uint64_t too_long_ = 0;  ///< Records skipped for their length.
};

/// Appends a record of kind @p type for each of @p items, within the budget.
///
/// @p fill is called as `fill(const Item&, BlobBuilder&)` and adds the members of the item.
template <typename Item, typename Fill>
std::expected<void, std::string> addRecords(BudgetedWriter& out,
                                            const std::vector<const Item*>& items,
                                            std::string_view type, const Fill& fill,
                                            uint64_t& left_out) {
    for (const Item* item : items) {
        BlobBuilder record;
        record.addString("type", type);
        fill(*item, record);
        if (auto done = out.add(record, left_out); !done) {
            return done;
        }
    }
    return {};
}

}  // namespace

std::expected<FsStats, std::string> statFilesystem(const std::string& path) {
    struct statvfs info{};
    if (statvfs(path.c_str(), &info) != 0) {
        return std::unexpected("cannot stat the filesystem of " + path + ": " +
                               std::strerror(errno));
    }
    return FsStats{.total_bytes = static_cast<uint64_t>(info.f_blocks) * info.f_frsize,
                   .free_bytes = static_cast<uint64_t>(info.f_bavail) * info.f_frsize};
}

bool storageMounted(const std::string& storage, const std::vector<std::string>& fstab_targets,
                    const std::string& mounts_text) {
    const std::set<std::string> mounted = mountPoints(mounts_text);
    return std::ranges::all_of(fstab_targets, [&](const std::string& target) {
        std::string_view point = target;
        while (point.size() > 1 && point.back() == '/') {
            point.remove_suffix(1);
        }
        if (point == "/") {
            return true;
        }
        const bool under =
            storage == point || (storage.starts_with(point) && storage.size() > point.size() &&
                                 storage[point.size()] == '/');
        return !under || mounted.contains(std::string(point));
    });
}

Persistence::Persistence(Core& core, const Clock& clock, TimerFactory& timers,
                         PersistenceConfig config, PersistenceSeams seams)
    : core_(core),
      clock_(clock),
      timers_(timers),
      config_(std::move(config)),
      seams_(std::move(seams)),
      started_(clock.monotonicNow()),
      wait_deadline_(started_),
      last_snapshot_(started_) {}

bool Persistence::mounted() const {
    const auto text = readFile(seams_.mounts_path);
    if (!text) {
        // Without the list there is no telling, and refusing to write would be worse.
        return true;
    }
    return storageMounted(config_.dir, config_.fstab_targets, *text);
}

void Persistence::start(std::move_only_function<void()> ready) {
    ready_ = std::move(ready);
    if (mounted()) {
        becomeReady();
        return;
    }
    state_ = StorageState::kWaiting;
    health_.storage = state_;
    wait_deadline_ = clock_.monotonicNow() + config_.mount_wait;
    poll_timer_ = timers_.create([this] { pollMount(); });
    if (config_.mount_wait <= Duration::zero()) {
        // No waiting: the deadline is here, so this gives up at once.
        pollMount();
        return;
    }
    poll_timer_->start(kMountPollInterval);
}

void Persistence::pollMount() {
    if (mounted()) {
        becomeReady();
        return;
    }
    if (clock_.monotonicNow() >= wait_deadline_) {
        state_ = StorageState::kUnavailable;
        health_.storage = state_;
        health_.last_error = "storage " + config_.dir + " is not mounted";
        ready_();
        return;
    }
    poll_timer_->start(kMountPollInterval);
}

void Persistence::becomeReady() {
    // One level only: the parents belong to the mount point or to the system.
    mkdir(config_.dir.c_str(), 0755);
    struct stat info{};
    if (stat(config_.dir.c_str(), &info) != 0 || !S_ISDIR(info.st_mode)) {
        state_ = StorageState::kUnavailable;
        health_.storage = state_;
        health_.last_error = "cannot use the storage directory " + config_.dir;
        ready_();
        return;
    }
    const auto stats = seams_.fs_stat(config_.dir);
    if (!stats) {
        // The budgets fall back to their minimum, which the status should explain.
        health_.last_error = stats.error();
    }
    fs_total_bytes_ = stats ? stats->total_bytes : 0;
    inventory_budget_ = inventoryBudgetBytes(config_.inventory_max_kib, fs_total_bytes_);
    alerts_budget_ = alertsBudgetBytes(config_.alerts_max_kib, fs_total_bytes_);
    state_ = StorageState::kReady;
    health_.storage = state_;
    loadAll();
    last_snapshot_ = clock_.monotonicNow();
    tick_timer_ = timers_.create([this] { tick(); });
    tick_timer_->start(kTickInterval);
    ready_();
}

BlobBuilder Persistence::timedHeader() const {
    BlobBuilder header = newJsonlHeader();
    header.addInt64("started", epochSeconds(clock_, started_));
    header.addInt64("saved", epochSeconds(clock_, clock_.monotonicNow()));
    return header;
}

Duration Persistence::loadOffset(std::optional<int64_t> saved) const {
    const Duration offset = clock_.wallOffset();
    if (core_.wallTimeUsable() || !saved) {
        // Either a correction already ran (the time sync came before the load) so the clock is
        // trusted as it is, or nothing with times is loaded and there is nothing to keep before
        // the start. The times are converted with the offset of the clock.
        return offset;
    }
    // A clock that is behind the save (not set yet) would put the loaded times after the start,
    // where no correction reaches them. The offset is raised until the newest time, which is the
    // save, lies before the start. The times are whole seconds and the start is compared with
    // "before", so one more second is added.
    const Duration newest = std::chrono::seconds(*saved + 1);
    return std::max(offset, newest - core_.started().time_since_epoch());
}

void Persistence::loadAll() {
    // The files with times say when they were saved, and the newest of those saves bounds the
    // times that are loaded. The headers are read first for that.
    SaveTimes inventory_times;
    SaveTimes alerts_times;
    health_.inventory =
        readSaveTimes(seams_.read_jsonl, config_.dir + "/inventory.jsonl", inventory_times);
    health_.alerts = readSaveTimes(seams_.read_jsonl, config_.dir + "/alerts.jsonl", alerts_times);
    std::optional<int64_t> newest;
    std::optional<int64_t> started;
    for (const auto& [file, times] : {std::pair{&health_.inventory, &inventory_times},
                                      std::pair{&health_.alerts, &alerts_times}}) {
        if (file->load == LoadState::kLoaded) {
            newest = std::max(newest.value_or(times->saved), times->saved);
            started = started ? started : times->started;
        }
    }
    // The times are converted with an offset of their own, which the Core corrects from when the
    // wall time is usable. The files are written with the real clock.
    const Duration load_offset = loadOffset(newest);
    core_.setLoadOffset(load_offset);
    const LoadTimes load_times{.offset = load_offset, .latest = newest.value_or(kMaxEpochSeconds)};
    AlertSnapshot saved;
    health_.user = loadUser(seams_.read_jsonl, config_.dir, core_, saved, learning_written_);
    restoreInventory(seams_.read_jsonl, config_.dir, load_times, core_, health_);
    restoreAlerts(seams_.read_jsonl, config_.dir, load_times, config_.max_alerts, health_.alerts,
                  saved);
    if (newest) {
        health_.previous_saved = wallTimeOf(*newest);
    }
    if (started) {
        health_.previous_started = wallTimeOf(*started);
    }
    if (health_.user.load == LoadState::kCorrupt) {
        logError("user.jsonl is damaged and kept for recovery: " + health_.user.detail);
    }
    if (health_.inventory.load == LoadState::kCorrupt) {
        logError("inventory.jsonl is damaged, restored what could be read: " +
                 health_.inventory.detail);
    }
    if (health_.alerts.load == LoadState::kCorrupt) {
        logError("alerts.jsonl is damaged, restored what could be read: " + health_.alerts.detail);
    }
    core_.alerts.restore(std::move(saved));
}

void Persistence::setBudgets(std::optional<uint64_t> inventory_max_kib,
                             std::optional<uint64_t> alerts_max_kib) {
    config_.inventory_max_kib = inventory_max_kib;
    config_.alerts_max_kib = alerts_max_kib;
    inventory_budget_ = inventoryBudgetBytes(inventory_max_kib, fs_total_bytes_);
    alerts_budget_ = alertsBudgetBytes(alerts_max_kib, fs_total_bytes_);
}

void Persistence::setIntervals(Duration snapshot_interval, Duration important_interval) {
    config_.snapshot_interval = snapshot_interval;
    config_.important_interval = important_interval;
}

void Persistence::resolveOrphans(const std::set<AlertType>& module_types) {
    const Inventory& inventory = core_.inventory;
    health_.orphan_alerts_resolved += core_.alerts.resolveSilently([&](const Alert& alert) {
        if (!module_types.contains(alert.type)) {
            return true;
        }
        if (const auto* mac = std::get_if<MacAddr>(&alert.subject)) {
            return inventory.device(*mac) == nullptr;
        }
        if (const auto* port = std::get_if<PortRef>(&alert.subject)) {
            return inventory.ports().find(*port) == nullptr;
        }
        return false;
    });
}

bool Persistence::writeFile(const std::string& name, const WriteFn& fill) {
    const std::string path = config_.dir + "/" + name;
    // The new file is assumed to be about as big as the old one. The free space does not count the
    // old one, so what is added is a reserve, because some filesystems (jffs2) report the free
    // space only approximately.
    const uint64_t existing = fileSize(path);
    const uint64_t required = std::max(existing, kMinWriteBytes) + existing;
    const auto stats = seams_.fs_stat(config_.dir);
    if (!stats) {
        ++health_.write_failures;
        health_.last_error = stats.error();
        return false;
    }
    if (stats->free_bytes < required) {
        ++health_.writes_skipped;
        health_.last_error = "not enough free space for " + name;
        return false;
    }
    auto writer = JsonlWriter::create(path);
    std::expected<void, std::string> result =
        writer ? fill(**writer) : std::unexpected(writer.error());
    if (result) {
        result = (*writer)->commit();
    }
    if (!result) {
        ++health_.write_failures;
        health_.last_error = result.error();
        return false;
    }
    ++health_.writes;
    return true;
}

bool Persistence::saveUser() {
    if (!userWritable()) {
        return false;
    }
    return writeFile("user.jsonl", [&](JsonlWriter& writer) -> std::expected<void, std::string> {
        if (auto done = writer.append(newJsonlHeader()); !done) {
            return done;
        }
        // The user's data has no budget, but a record over the line limit is left out, because
        // it could not be read back and would make the file corrupt.
        uint64_t too_long = 0;
        const auto add = [&](const BlobBuilder& record) -> std::expected<void, std::string> {
            const auto written = writer.appendWithin(record, std::numeric_limits<uint64_t>::max());
            if (!written) {
                return std::unexpected(written.error());
            }
            if (*written == AppendResult::kTooLong) {
                ++too_long;
            }
            return {};
        };
        for (const auto& [mac, annotation] : core_.inventory.annotations()) {
            BlobBuilder record;
            record.addString("type", "annotation");
            toBlob(mac, annotation, record);
            if (auto done = add(record); !done) {
                return done;
            }
        }
        if (const auto start = core_.learningStart()) {
            BlobBuilder record;
            record.addString("type", "setup");
            record.addInt64("learning_started", wallEpochSeconds(*start));
            if (auto done = add(record); !done) {
                return done;
            }
            learning_written_ = start;
        }
        for (const IgnoreRule& rule : core_.alerts.ignoreRules()) {
            BlobBuilder record;
            record.addString("type", "ignore");
            toBlob(rule, record);
            if (auto done = add(record); !done) {
                return done;
            }
        }
        too_long_user_ = too_long;
        health_.records_too_long = too_long_user_ + too_long_inventory_ + too_long_alerts_;
        return {};
    });
}

bool Persistence::saveInventory() {
    if (!canWriteTimed()) {
        return false;
    }
    return writeFile(
        "inventory.jsonl", [&](JsonlWriter& writer) -> std::expected<void, std::string> {
            health_.devices_left_out = 0;
            health_.ports_left_out = 0;
            health_.interfaces_left_out = 0;
            if (auto done = writer.append(timedHeader()); !done) {
                return done;
            }

            // The budget counts what comes after the header.
            BudgetedWriter out(writer, inventory_budget_);
            const Inventory& inventory = core_.inventory;
            std::vector<const Interface*> interfaces;
            inventory.interfaces().forEach(
                [&](const std::string&, const Interface& item) { interfaces.push_back(&item); });
            std::vector<const Port*> ports;
            inventory.ports().forEach(
                [&](const PortRef&, const Port& item) { ports.push_back(&item); });
            std::ranges::stable_sort(
                ports, [](const Port* a, const Port* b) { return a->last_seen > b->last_seen; });
            // Devices with an annotation first, then the others, each newest first.
            std::vector<const Device*> devices;
            inventory.devices().forEach(
                [&](const MacAddr&, const Device& item) { devices.push_back(&item); });
            std::ranges::stable_sort(devices, [&](const Device* a, const Device* b) {
                const bool a_annotated = inventory.annotations().contains(a->mac);
                const bool b_annotated = inventory.annotations().contains(b->mac);
                return a_annotated != b_annotated ? a_annotated : a->last_seen > b->last_seen;
            });

            const auto fill = [&](const auto& item, BlobBuilder& record) {
                toBlob(item, clock_, record);
            };
            const auto fill_device = [&](const Device& item, BlobBuilder& record) {
                toBlob(item, inventory, clock_, record);
            };
            if (auto done =
                    addRecords(out, interfaces, "interface", fill, health_.interfaces_left_out);
                !done) {
                return done;
            }
            if (auto done = addRecords(out, ports, "port", fill, health_.ports_left_out); !done) {
                return done;
            }
            auto done = addRecords(out, devices, "device", fill_device, health_.devices_left_out);
            too_long_inventory_ = out.tooLong();
            health_.records_too_long = too_long_user_ + too_long_inventory_ + too_long_alerts_;
            return done;
        });
}

bool Persistence::saveAlerts() {
    if (!canWriteTimed()) {
        return false;
    }
    return writeFile("alerts.jsonl", [&](JsonlWriter& writer) -> std::expected<void, std::string> {
        health_.alerts_left_out = 0;
        if (auto done = writer.append(timedHeader()); !done) {
            return done;
        }
        // Open alerts first, then the others, newest first.
        std::vector<const Alert*> alerts;
        core_.alerts.alerts().forEach(
            [&](uint64_t, const Alert& alert) { alerts.push_back(&alert); });
        std::ranges::stable_sort(alerts, [](const Alert* a, const Alert* b) {
            return isOpen(*a) != isOpen(*b) ? isOpen(*a) : openedLater(*a, *b);
        });
        BudgetedWriter out(writer, alerts_budget_);
        const auto fill = [&](const Alert& item, BlobBuilder& record) {
            toBlob(item, clock_, record);
        };
        auto done = addRecords(out, alerts, "alert", fill, health_.alerts_left_out);
        too_long_alerts_ = out.tooLong();
        health_.records_too_long = too_long_user_ + too_long_inventory_ + too_long_alerts_;
        return done;
    });
}

void Persistence::snapshot() {
    last_snapshot_ = clock_.monotonicNow();
    snapshot_pending_ = false;
    saveInventory();
    const bool alerts_ok = saveAlerts();
    // A failure waits for the next due snapshot instead of repeating every minute.
    if (alerts_ok) {
        alerts_dirty_ = false;
    }
}

std::expected<void, std::string> Persistence::userChanged() {
    user_dirty_ = true;
    if (state_ != StorageState::kReady) {
        return std::unexpected("storage unavailable");
    }
    if (!userWritable()) {
        return std::unexpected("user.jsonl is damaged and kept for recovery");
    }
    if (!saveUser()) {
        return std::unexpected(health_.last_error);
    }
    user_dirty_ = false;
    return {};
}

std::expected<void, std::string> Persistence::alertAcked() {
    alerts_dirty_ = true;
    if (state_ != StorageState::kReady) {
        return std::unexpected("storage unavailable");
    }
    if (!canWriteTimed()) {
        return {};
    }
    if (!saveAlerts()) {
        return std::unexpected(health_.last_error);
    }
    alerts_dirty_ = false;
    return {};
}

void Persistence::importantChange() { snapshot_pending_ = true; }

void Persistence::noteLearningStart() {
    // The Core sets the start the first time the wall time is usable, and may move it back.
    if (core_.learningStart() != learning_written_) {
        user_dirty_ = true;
    }
}

void Persistence::flush() {
    if (state_ != StorageState::kReady) {
        return;
    }
    noteLearningStart();
    if (user_dirty_ && saveUser()) {
        user_dirty_ = false;
    }
    snapshot();
}

void Persistence::tick() {
    noteLearningStart();
    if (user_dirty_ && saveUser()) {
        user_dirty_ = false;
    }
    if (canWriteTimed()) {
        const Duration since = clock_.monotonicNow() - last_snapshot_;
        if (since >= config_.snapshot_interval ||
            (snapshot_pending_ && since >= config_.important_interval)) {
            // The snapshot writes the alerts too.
            snapshot();
        } else if (alerts_dirty_ && saveAlerts()) {
            alerts_dirty_ = false;
        }
    }
    tick_timer_->start(kTickInterval);
}

}  // namespace marmot
