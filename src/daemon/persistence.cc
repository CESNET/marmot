#include "daemon/persistence.h"

#include <sys/stat.h>
#include <sys/statvfs.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

/// Returns the seconds of the wall clock for @p time, for the runtime record.
int64_t epochSeconds(const Clock& clock, TimePoint time) {
    return std::chrono::duration_cast<std::chrono::seconds>(clock.toWall(time).time_since_epoch())
        .count();
}

/// Returns the wall time that @p seconds after the epoch name.
Clock::WallTime wallTimeOf(int64_t seconds) {
    return Clock::WallTime{std::chrono::seconds{seconds}};
}

/// A clock with a fixed wall offset, to convert the times of the files that are loaded.
///
/// The monotonic time is the one of the clock it wraps. It is never synced.
class LoadClock final : public Clock {
  public:
    /// Wraps @p base, with the wall time that lies @p offset after its monotonic time.
    LoadClock(const Clock& base, Duration offset) : base_(base), offset_(offset) {}

    MonotonicTime monotonicNow() const noexcept override { return base_.monotonicNow(); }
    WallTime wallNow() const noexcept override {
        return WallTime{std::chrono::duration_cast<WallTime::duration>(
            base_.monotonicNow().time_since_epoch() + offset_)};
    }
    bool wallSynced() const noexcept override { return false; }

  private:
    const Clock& base_;  ///< Provides the monotonic time.
    Duration offset_;    ///< Wall time minus monotonic time.
};

/// The state files that count for the newest modification time, with their backups.
constexpr std::array<std::string_view, 4> kTimedFiles = {"inventory.jsonl", "inventory.jsonl.bak",
                                                         "alerts.jsonl", "alerts.jsonl.bak"};

/// What `user.jsonl` held.
struct UserStage {
    std::vector<std::pair<MacAddr, UserAnnotation>> annotations;  ///< The annotations.
    std::vector<IgnoreRule> rules;                                ///< The ignore rules.
    uint64_t skipped = 0;                                         ///< Invalid records.
};

/// What `inventory.jsonl` held.
struct InventoryStage {
    std::vector<Interface> interfaces;  ///< The interfaces.
    std::vector<Port> ports;            ///< The ports.
    std::vector<Device> devices;        ///< The devices, up to the limit.
    std::optional<int64_t> started;     ///< Epoch seconds of the start of the previous run.
    std::optional<int64_t> saved;       ///< Epoch seconds of its last save.
    bool device_limit_hit = false;      ///< Reading stopped at the device limit.
    bool port_limit_hit = false;        ///< Ports were left out beyond Inventory::kMaxPorts.
    bool interface_limit_hit = false;   ///< Interfaces were left out beyond the limit.
    uint64_t skipped = 0;               ///< Invalid records.
};

/// What `alerts.jsonl` held.
struct AlertStage {
    std::vector<Alert> alerts;  ///< The alerts, up to the limit.
    uint64_t next_id = 1;       ///< Counter from the header.
    uint64_t next_seq = 1;      ///< Counter from the header.
    uint64_t skipped = 0;       ///< Invalid records.
};

/// Returns the `type` of @p record, empty if it has none.
std::string typeOf(const BlobView& record) {
    const auto type = record.find("type");
    return std::string(type ? type->asString().value_or("") : "");
}

/// Moves the damaged file @p path to `<path>.corrupt` and says so in @p health.
///
/// The next write would turn the damaged file into the backup, and overwrite the only copy that
/// is good or that a repair could start from. An earlier `<path>.corrupt` is replaced, there is
/// only ever the latest one.
void putAside(const std::string& path, FileHealth& health) {
    const std::string moved = path + ".corrupt";
    if (rename(path.c_str(), moved.c_str()) == 0) {
        health.detail += ", the file was moved to " + moved.substr(moved.rfind('/') + 1);
    }
}

/// Reads a file with the fallback to its backup into a fresh stage per attempt.
///
/// A file that is damaged is put aside, so that the backup, which may be the only good copy,
/// survives the next write.
///
/// @param path The file. The backup is `<path>.bak`.
/// @param stage Receives the records, reset before each attempt.
/// @param handle Called with the stage and each record, returns false to stop reading.
/// @return How it went, with @p stage holding the records of the file that was used (empty if
/// none was).
template <typename Stage, typename Handle>
FileHealth loadWithBackup(const std::string& path, Stage& stage, const Handle& handle) {
    FileHealth health;
    bool any_damaged = false;
    bool file_damaged = false;
    for (const bool backup : {false, true}) {
        stage = Stage{};
        const JsonlResult result =
            readJsonl(backup ? path + ".bak" : path,
                      [&](const BlobView& record) { return handle(stage, record); });
        if (result.status == JsonlStatus::kOk) {
            health.load = backup ? LoadState::kLoadedFromBackup : LoadState::kLoaded;
            if (file_damaged) {
                putAside(path, health);
            }
            return health;
        }
        if (result.status == JsonlStatus::kCorrupt) {
            any_damaged = true;
            file_damaged = file_damaged || !backup;
            health.detail += (health.detail.empty() ? "" : ", ") +
                             std::string(backup ? "backup: " : "file: ") + result.detail;
        } else if (!backup) {
            health.detail = "";
        }
    }
    stage = Stage{};
    health.load = any_damaged ? LoadState::kCorrupt : LoadState::kNew;
    if (file_damaged) {
        putAside(path, health);
    }
    return health;
}

/// Collects a record into @p out if it is valid, else counts it as skipped.
template <typename Item, typename Read>
void collect(std::vector<Item>& out, uint64_t& skipped, const BlobView& record, const Read& read) {
    if (auto item = read(record)) {
        out.push_back(std::move(*item));
    } else {
        ++skipped;
    }
}

/// Loads `user.jsonl` from @p dir into @p user.
FileHealth loadUser(const std::string& dir, UserStage& user) {
    FileHealth health =
        loadWithBackup(dir + "/user.jsonl", user, [](UserStage& stage, const BlobView& record) {
            const std::string type = typeOf(record);
            if (type == "annotation") {
                collect(stage.annotations, stage.skipped, record, annotationFromBlob);
            } else if (type == "ignore") {
                collect(stage.rules, stage.skipped, record, ignoreRuleFromBlob);
            }
            return true;
        });
    health.records_skipped = user.skipped;
    return health;
}

/// Loads `inventory.jsonl` from @p dir into @p inventory, reading at most @p max_devices
/// devices.
FileHealth loadInventory(const std::string& dir, const Clock& clock, size_t max_devices,
                         InventoryStage& inventory) {
    FileHealth health = loadWithBackup(
        dir + "/inventory.jsonl", inventory, [&](InventoryStage& stage, const BlobView& record) {
            const std::string type = typeOf(record);
            if (type == "device") {
                if (stage.devices.size() >= max_devices) {
                    stage.device_limit_hit = true;
                    return false;
                }
                collect(stage.devices, stage.skipped, record,
                        [&](const BlobView& in) { return deviceFromBlob(in, clock); });
            } else if (type == "port") {
                if (stage.ports.size() >= Inventory::kMaxPorts) {
                    stage.port_limit_hit = true;
                    return true;
                }
                collect(stage.ports, stage.skipped, record,
                        [&](const BlobView& in) { return portFromBlob(in, clock); });
            } else if (type == "interface") {
                if (stage.interfaces.size() >= Inventory::kMaxInterfaces) {
                    stage.interface_limit_hit = true;
                    return true;
                }
                collect(stage.interfaces, stage.skipped, record,
                        [&](const BlobView& in) { return interfaceFromBlob(in, clock); });
            } else if (type == "runtime") {
                const auto started = record.find("started");
                const auto saved = record.find("saved");
                stage.started = started ? started->asInt64() : std::nullopt;
                stage.saved = saved ? saved->asInt64() : std::nullopt;
            }
            return true;
        });
    health.records_skipped = inventory.skipped;
    return health;
}

/// Reads a counter of the alerts header, at least 1.
uint64_t counterOf(const BlobView& header, std::string_view key) {
    const auto member = header.find(key);
    return static_cast<uint64_t>(std::max<int64_t>(1, member ? member->asInt64().value_or(1) : 1));
}

/// Loads `alerts.jsonl` from @p dir into @p alerts, reading at most @p max_alerts alerts.
FileHealth loadAlerts(const std::string& dir, const Clock& clock, size_t max_alerts,
                      AlertStage& alerts) {
    FileHealth health = loadWithBackup(
        dir + "/alerts.jsonl", alerts, [&](AlertStage& stage, const BlobView& record) {
            const std::string type = typeOf(record);
            if (type == "header") {
                stage.next_id = counterOf(record, "next_id");
                stage.next_seq = counterOf(record, "next_seq");
            } else if (type == "alert") {
                if (stage.alerts.size() >= max_alerts) {
                    return false;
                }
                collect(stage.alerts, stage.skipped, record,
                        [&](const BlobView& in) { return alertFromBlob(in, clock); });
            }
            return true;
        });
    health.records_skipped = alerts.skipped;
    return health;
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
    size_t limit_;           ///< Total size of the file that must not be exceeded.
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

std::optional<Clock::WallTime> newestStateFileTime(const std::string& dir) {
    std::optional<Clock::WallTime> newest;
    for (const std::string_view name : kTimedFiles) {
        const std::string path = dir + "/" + std::string(name);
        struct stat info{};
        if (stat(path.c_str(), &info) != 0) {
            continue;
        }
        const Clock::WallTime modified =
            Clock::WallTime{std::chrono::duration_cast<Clock::WallTime::duration>(
                std::chrono::seconds{info.st_mtime})};
        newest = newest ? std::max(*newest, modified) : modified;
    }
    return newest;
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

Duration Persistence::loadOffset() const {
    // The files were saved at or before their modification time. A clock that is behind them
    // (not set yet) would put their times after the start, where no correction reaches them.
    // The offset is raised until the newest time lies before the start, with a margin for the
    // whole seconds of the files.
    // The margin is measured from the start of the persistence, which is a little later than the
    // start of the Core whose correction limit counts, so it must stay well above that gap.
    constexpr Duration kMargin = std::chrono::seconds{1};
    Duration offset = clock_.wallOffset();
    if (core_.wallTimeUsable()) {
        // A correction already ran (the mount wait outlasted a housekeeping), so the clock is
        // trusted as it is and the times are converted with its offset.
        return offset;
    }
    if (const auto newest = newestStateFileTime(config_.dir)) {
        offset =
            std::max(offset, newest->time_since_epoch() - started_.time_since_epoch() + kMargin);
    }
    return offset;
}

void Persistence::loadAll() {
    // The times are converted with an offset of their own, which the Core corrects from when the
    // wall time is usable. The files are written with the real clock.
    const Duration load_offset = loadOffset();
    core_.setLoadOffset(load_offset);
    const LoadClock load_clock(clock_, load_offset);
    UserStage user;
    health_.user = loadUser(config_.dir, user);
    InventoryStage inventory;
    health_.inventory = loadInventory(config_.dir, load_clock, config_.max_devices, inventory);
    health_.devices_truncated = inventory.device_limit_hit;
    health_.ports_truncated = inventory.port_limit_hit;
    health_.interfaces_truncated = inventory.interface_limit_hit;
    AlertStage alerts;
    health_.alerts = loadAlerts(config_.dir, load_clock, config_.max_alerts, alerts);

    // Everything was read and checked, now it goes into the Core.
    for (auto& [mac, annotation] : user.annotations) {
        core_.inventory.restoreAnnotation(mac, std::move(annotation));
    }
    for (Interface& interface : inventory.interfaces) {
        core_.inventory.restoreInterface(std::move(interface));
    }
    for (Port& port : inventory.ports) {
        core_.inventory.restorePort(std::move(port));
    }
    for (Device& device : inventory.devices) {
        core_.inventory.restoreDevice(std::move(device));
    }
    // A first start has nothing saved, so the counters stay and the first alert has id 1. When
    // the file is damaged in every copy, starting from 1 is the safer guess.
    const bool saved = health_.alerts.load != LoadState::kNew;
    core_.alerts.restore(
        AlertSnapshot{.alerts = std::move(alerts.alerts),
                      .next_id = saved ? std::optional<uint64_t>(alerts.next_id) : std::nullopt,
                      .next_seq = saved ? std::optional<uint64_t>(alerts.next_seq) : std::nullopt,
                      .rules = std::move(user.rules)});
    if (inventory.started) {
        health_.previous_started = wallTimeOf(*inventory.started);
    }
    if (inventory.saved) {
        health_.previous_saved = wallTimeOf(*inventory.saved);
    }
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
    // The new file is assumed to be about as big as the old one, and the old one stays as the
    // backup meanwhile.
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
    if (state_ != StorageState::kReady) {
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
            const auto written = writer.appendWithin(record, std::numeric_limits<size_t>::max());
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
            if (auto done = writer.append(newJsonlHeader()); !done) {
                return done;
            }
            BlobBuilder runtime;
            runtime.addString("type", "runtime");
            runtime.addInt64("started", epochSeconds(clock_, started_));
            runtime.addInt64("saved", epochSeconds(clock_, clock_.monotonicNow()));
            if (auto done = writer.append(runtime); !done) {
                return done;
            }

            // The budget counts what comes after the two lines above.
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
        // The counters are in the header, which no budget applies to.
        BlobBuilder header = newJsonlHeader();
        header.addInt64("next_id", static_cast<int64_t>(core_.alerts.nextId()));
        header.addInt64("next_seq", static_cast<int64_t>(core_.alerts.nextSeq()));
        if (auto done = writer.append(header); !done) {
            return done;
        }
        // Open alerts first, then the others, newest first. Ids grow with time.
        std::vector<const Alert*> alerts;
        core_.alerts.alerts().forEach(
            [&](uint64_t, const Alert& alert) { alerts.push_back(&alert); });
        std::ranges::stable_sort(alerts, [](const Alert* a, const Alert* b) {
            return isOpen(*a) != isOpen(*b) ? isOpen(*a) : a->id > b->id;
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

void Persistence::flush() {
    if (state_ != StorageState::kReady) {
        return;
    }
    if (user_dirty_ && saveUser()) {
        user_dirty_ = false;
    }
    snapshot();
}

void Persistence::tick() {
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
