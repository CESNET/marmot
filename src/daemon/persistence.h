#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/timer.h"
#include "daemon/jsonl.h"
#include "openwrt/blob.h"

namespace marmot {

/// Where the storage directory stands.
enum class StorageState : uint8_t {
    kIdle,         ///< start() was not called.
    kWaiting,      ///< The mount point is missing, start() polls for it.
    kReady,        ///< Loaded, and files are written.
    kUnavailable,  ///< No persistence: the mount never came or the directory is unusable.
};

/// How a state file was loaded.
enum class LoadState : uint8_t {
    kNotLoaded,  ///< Nothing was loaded yet.
    kNew,        ///< The file does not exist.
    kLoaded,     ///< Loaded from the file.
    kCorrupt,    ///< The file is damaged, and only what could be read was loaded.
};

/// What loading one file did.
struct FileHealth {
    LoadState load = LoadState::kNotLoaded;  ///< How it was loaded.
    std::string detail;                      ///< Why the file was not used, if it was not.
    uint64_t records_skipped = 0;            ///< Lines and records that were bad or over a limit.
};

/// What the persistence reports for the `status` call.
struct PersistenceHealth {
    StorageState storage = StorageState::kIdle;  ///< Where the storage stands.
    FileHealth user;                             ///< Loading of `user.jsonl`.
    FileHealth inventory;                        ///< Loading of `inventory.jsonl`.
    FileHealth alerts;                           ///< Loading of `alerts.jsonl`.
    bool devices_truncated = false;              ///< The inventory file had more devices than fit.
    bool ports_truncated = false;                ///< The inventory file had more ports than fit.
    bool interfaces_truncated = false;           ///< The inventory file had more interfaces.
    uint64_t orphan_alerts_resolved = 0;         ///< Open alerts resolved after the load.
    uint64_t devices_left_out = 0;               ///< Devices the last write left out (budget).
    uint64_t ports_left_out = 0;                 ///< Ports the last write left out (budget).
    uint64_t interfaces_left_out = 0;            ///< Interfaces the last write left out (budget).
    uint64_t alerts_left_out = 0;                ///< Alerts the last write left out (budget).
    uint64_t writes = 0;                         ///< Files written.
    uint64_t write_failures = 0;                 ///< Writes that failed and left the files alone.
    uint64_t writes_skipped = 0;                 ///< Writes skipped for lack of free space.
    uint64_t records_too_long = 0;  ///< Records left out because a line may not be so long.
    std::string last_error;         ///< The latest failure or skip, empty if none.
    /// When the previous run started and last saved, from the headers of the files with times.
    /// previous_saved is the newest save of the files that loaded.
    std::optional<Clock::WallTime> previous_started;
    std::optional<Clock::WallTime> previous_saved;  ///< See previous_started.
};

/// The settings of the persistence.
struct PersistenceConfig {
    std::string dir;                              ///< Directory of the state files.
    std::vector<std::string> fstab_targets;       ///< Mount points that the system mounts at boot.
    std::optional<uint64_t> inventory_max_kib;    ///< Override of the inventory budget.
    std::optional<uint64_t> alerts_max_kib;       ///< Override of the alerts budget.
    size_t max_alerts = Core::kDefaultMaxAlerts;  ///< Size of the alert history.
    /// How often the inventory and the alerts are written regardless of changes.
    Duration snapshot_interval = std::chrono::hours{4};
    /// The shortest time between two writes after important changes, at most the snapshot
    /// interval.
    Duration important_interval = std::chrono::minutes{15};
    /// How long start() waits for the mount point, zero to give up at once.
    Duration mount_wait = std::chrono::minutes{2};
};

/// The size of a filesystem, from statvfs.
struct FsStats {
    uint64_t total_bytes = 0;  ///< Size of the filesystem.
    uint64_t free_bytes = 0;   ///< What a normal user can still write.
};

/// Looks up the filesystem that holds a path. Tests replace it.
using FsStatFn = std::function<std::expected<FsStats, std::string>(const std::string& path)>;

/// Returns the statistics of the filesystem of @p path with statvfs().
std::expected<FsStats, std::string> statFilesystem(const std::string& path);

/// Reads a JSON Lines file like readJsonl(). Tests replace it.
using ReadJsonlFn = std::function<JsonlResult(const std::string& path, const JsonlHandler&)>;

/// What tests replace to reach the system.
struct PersistenceSeams {
    ReadJsonlFn read_jsonl = readJsonl;        ///< Reads a state file.
    FsStatFn fs_stat = statFilesystem;         ///< Size and free space of the filesystem.
    std::string mounts_path = "/proc/mounts";  ///< The list of mounted filesystems.
};

/// Tells whether @p storage is not under a mount point of @p fstab_targets that is missing from
/// @p mounts_text, the content of /proc/mounts.
bool storageMounted(const std::string& storage, const std::vector<std::string>& fstab_targets,
                    const std::string& mounts_text);

/// Keeps the state of the Core in three files and loads it back.
///
/// - `user.jsonl`: annotations, ignore rules and the `setup` record with the wall time that the
///   learning period started at (not converted with a load offset). Written at once when the
///   annotations or rules change, as soon as the storage is ready, and by the next tick after
///   the learning start is set.
/// - `inventory.jsonl`: interfaces, ports and devices, most important first, within a byte
///   budget. Its header says when the process started and when the file was saved.
/// - `alerts.jsonl`: the open alerts, then the others newest first, within a budget. Its header
///   has the same times.
///
/// The last two carry times, so nothing is written before the Core says that the wall time is
/// usable. They are written every few hours (the snapshot interval), after important changes
/// sooner (the important interval), at once for an acknowledgement and by flush(). A write that
/// cannot happen (no free space, an error) leaves the old files as they are and is counted in
/// the health. A write needs free space for a new file as big as the current one (at least
/// 64 KiB), plus a reserve of the same size, because some filesystems report free space only
/// approximately.
///
/// The times of a file are those of the clock of the run that saved it, which may be behind the
/// clock of this run until the sync. The newest save time in the headers bounds them: a later
/// time in a file is read as that save time, and the times are converted so that all lie before
/// the start of the Core, where the correction at the sync reaches them. A file with times whose
/// header has no save time is damaged.
///
/// A file is read once, and its records are restored as they are read: the inventory and the
/// annotations go straight into the Core, the alerts and the ignore rules into one snapshot that
/// the history size and the rule limit bound. The headers of the two files with times are read
/// before that, for the times that bound the rest. A line that cannot be read is left out and
/// counted, and any problem with a file (a bad line, a failure to read) is reported as damage,
/// with what could be read restored all the same. A damaged `inventory.jsonl` or `alerts.jsonl`
/// is replaced by the next write, what it held is gathered again. A damaged `user.jsonl` holds
/// what cannot be gathered again, so it is kept for a repair by hand: it is reported and never
/// written, and
/// userWritable() is false, so the calls of the API that change user data refuse.
///
/// A record that is longer than a line may be is left out and counted, and does not stop the
/// others. The API that sets annotations must keep its fields far below that.
///
/// start() waits for the storage if its mount point is not there yet. The waiting is done with
/// timers, so the daemon runs it on the loop and starts the sources from the callback.
class Persistence {
  public:
    /// How often the housekeeping looks for what to write.
    static constexpr Duration kTickInterval = std::chrono::minutes{1};
    /// How often the mount point is checked while waiting.
    static constexpr Duration kMountPollInterval = std::chrono::seconds{5};

    /// Creates the persistence of @p core. Nothing happens before start().
    Persistence(Core& core, const Clock& clock, TimerFactory& timers, PersistenceConfig config,
                PersistenceSeams seams = {});

    Persistence(const Persistence&) = delete;
    Persistence& operator=(const Persistence&) = delete;
    ~Persistence() = default;

    /// Waits for the storage if needed, loads the state and calls @p ready.
    ///
    /// @p ready is called once, from here if the storage is there, else from a timer after the
    /// mount point showed up or the waiting ended (then without persistence).
    void start(std::move_only_function<void()> ready);

    /// Changes the byte budgets of the two files, for a reload of the configuration. They apply
    /// from the next write. The directory and the other settings need a restart.
    void setBudgets(std::optional<uint64_t> inventory_max_kib,
                    std::optional<uint64_t> alerts_max_kib);

    /// Changes the two snapshot intervals of PersistenceConfig, for a reload of the configuration.
    ///
    /// The housekeeping compares them with the time since the last snapshot, so they apply from
    /// its next run and a snapshot that is waiting for its time is kept.
    void setIntervals(Duration snapshot_interval, Duration important_interval);

    /// Resolves the open alerts that nothing can close any more, without a message.
    ///
    /// These are alerts of a type that is not in @p module_types and alerts about a device or
    /// port that was not loaded. Call it after the modules are known and before they start.
    void resolveOrphans(const std::set<AlertType>& module_types);

    /// Tells that an annotation or an ignore rule changed. Writes `user.jsonl` at once.
    ///
    /// The change stays in RAM if the write fails, and the next write or flush() tries again.
    /// @return Why the write failed, for the caller to tell the client.
    std::expected<void, std::string> userChanged();

    /// Tells that an alert was acknowledged. Writes `alerts.jsonl` at once.
    ///
    /// The change stays in RAM if the write fails, and the next write or flush() tries again.
    /// Before the wall time is usable nothing with times is written, which is not a failure, and
    /// the next snapshot saves the acknowledgement.
    /// @return Why the write failed, for the caller to tell the client.
    std::expected<void, std::string> alertAcked();

    /// Tells that something important changed, such as a new device or an alert. The next
    /// snapshot comes after the important interval since the last one.
    void importantChange();

    /// Writes everything now, for the shutdown.
    void flush();

    /// Tells whether files can be written. Write calls of the API fail while it is false.
    bool storageAvailable() const { return state_ == StorageState::kReady; }

    /// Tells whether `user.jsonl` can be written: the storage is ready and the file was not found
    /// damaged when it was loaded.
    bool userWritable() const {
        return storageAvailable() && health_.user.load != LoadState::kCorrupt;
    }

    /// Returns the state and what loading and writing did.
    const PersistenceHealth& health() const { return health_; }

  private:
    /// The result of a write: it happened, or it was refused with the reason in the health.
    using WriteFn = std::function<std::expected<void, std::string>(JsonlWriter&)>;

    /// Reads /proc/mounts and decides whether the storage is mounted.
    bool mounted() const;
    /// Polls the mount point while waiting.
    void pollMount();
    /// Creates the directory, loads the state and starts the housekeeping.
    void becomeReady();
    /// Loads the three files and gives the state to the Core.
    void loadAll();
    /// Returns the wall offset to convert the loaded times with, so that all lie before the start
    /// of the Core, given the newest save time @p saved in epoch seconds of the files, if any.
    Duration loadOffset(std::optional<int64_t> saved) const;
    /// Returns the header of a file with times: the version and when the process started and now.
    BlobBuilder timedHeader() const;
    /// Tells whether files with times may be written.
    bool canWriteTimed() const { return state_ == StorageState::kReady && core_.wallTimeUsable(); }
    /// Writes one file through @p fill, with the checks and the bookkeeping.
    bool writeFile(const std::string& name, const WriteFn& fill);
    /// Writes `user.jsonl`. Returns whether it was written.
    bool saveUser();
    /// Writes `inventory.jsonl`. Returns whether it was written.
    bool saveInventory();
    /// Writes `alerts.jsonl`. Returns whether it was written.
    bool saveAlerts();
    /// Writes the inventory and the alerts.
    void snapshot();
    /// Queues `user.jsonl` for writing if the learning start of the Core is not the one in it.
    void noteLearningStart();
    /// Housekeeping: writes what is due.
    void tick();

    Core& core_;                                ///< Source of the state, and where it is loaded to.
    const Clock& clock_;                        ///< Converts the times.
    TimerFactory& timers_;                      ///< Creates the timers.
    PersistenceConfig config_;                  ///< Directory, limits and overrides.
    PersistenceSeams seams_;                    ///< Access to the system.
    PersistenceHealth health_;                  ///< Reported to the status.
    StorageState state_ = StorageState::kIdle;  ///< Where the storage stands.
    TimePoint started_;                         ///< Process start, for the file headers.
    TimePoint wait_deadline_;                   ///< When the waiting for the mount point ends.
    TimePoint last_snapshot_;        ///< When the inventory and alerts were last written.
    uint64_t inventory_budget_ = 0;  ///< Bytes of `inventory.jsonl` without its fixed records.
    uint64_t alerts_budget_ = 0;     ///< Bytes of `alerts.jsonl` without its fixed records.
    uint64_t fs_total_bytes_ = 0;    ///< Size of the filesystem, which the default budgets follow.
    uint64_t too_long_user_ = 0;     ///< Records the last write of `user.jsonl` left out.
    uint64_t too_long_inventory_ = 0;  ///< Records the last write of `inventory.jsonl` left out.
    uint64_t too_long_alerts_ = 0;     ///< Records the last write of `alerts.jsonl` left out.
    bool user_dirty_ = false;          ///< `user.jsonl` has to be written.
    bool alerts_dirty_ = false;        ///< `alerts.jsonl` has to be written.
    /// The learning start that `user.jsonl` holds, as loaded or written.
    std::optional<Clock::WallTime> learning_written_;
    bool snapshot_pending_ = false;          ///< An important change waits for a snapshot.
    std::move_only_function<void()> ready_;  ///< Called when the storage is decided.
    std::unique_ptr<Timer> poll_timer_;      ///< Polls the mount point.
    std::unique_ptr<Timer> tick_timer_;      ///< Runs tick().
};

}  // namespace marmot
