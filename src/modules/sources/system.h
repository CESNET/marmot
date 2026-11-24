#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/events.h"
#include "core/input.h"
#include "core/module.h"
#include "core/series.h"
#include "core/timer.h"
#include "openwrt/file.h"

namespace marmot {

/// Where the source `system` reads from. The defaults are the real system, tests point them at
/// a directory of their own.
struct SystemPaths {
    std::string proc = "/proc";  ///< Holds `stat`, `meminfo` and `loadavg`.
    std::string sys = "/sys";    ///< Holds `class/thermal`.
    std::string flash = "/";     ///< On OpenWrt the root reports the free space of the overlay.
    std::string tmp = "/tmp";    ///< The RAM disk.
    FsStatFn fs_stat = statFilesystem;  ///< Reads the size of a filesystem.
};

/// The source `system`: how busy the router is and how full its storage is.
///
/// Every 10 seconds it reads the CPU load (the share of busy time since the last poll), the
/// memory in use, the load average and the highest temperature of the thermal zones, and keeps
/// each as a series for an hour at 10 s and for a day at 5 min. The series are `cpu` and `mem`
/// (percent), `load` (the load average of one minute) and `temp` (degrees Celsius, only on a
/// router that has thermal zones). Every poll it also publishes the readings as a SystemSample.
/// Every minute it reads the size and the free space of the flash and of `/tmp` into counters.
/// A value that cannot be read or parsed is left out and counted as `read_errors`.
class SystemSource final : public Module {
  public:
    /// How often the values are read.
    static constexpr Duration kPollInterval = std::chrono::seconds{10};
    /// Every how many polls the storage is read, which makes it once a minute.
    static constexpr uint64_t kStoragePolls = 6;

    /// Creates the source, which reads from @p paths.
    explicit SystemSource(SystemPaths paths = SystemPaths{});

    std::string_view name() const override { return "system"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }
    std::vector<Input> inputs() const override { return {Input::kSystemSamples}; }
    std::vector<std::string> seriesIds() const override;
    const Series* series(std::string_view id) const override;

  private:
    /// The counters of the `cpu` line of /proc/stat.
    struct CpuTimes {
        uint64_t busy = 0;   ///< Time that was not idle or waiting for input and output.
        uint64_t total = 0;  ///< All the time.
    };

    /// Reads everything, and arms the timer for the next poll.
    void poll();
    /// Adds the CPU load of the time since the last poll and returns it, if there is one.
    std::optional<double> pollCpu(TimePoint now);
    /// Adds the share of the memory in use and returns it, if it was read.
    std::optional<double> pollMemory(TimePoint now);
    /// Adds the load average. Returns whether it added one.
    bool pollLoad(TimePoint now);
    /// Adds the highest temperature and returns it, if there is one.
    std::optional<double> pollTemperature(TimePoint now);
    /// Reads the size and the free space of the flash and of /tmp, and returns the flash if it
    /// was read.
    std::optional<StorageSample> pollStorage();
    /// Counts a value that could not be read.
    void readError() { ++status_.counters["read_errors"]; }

    SystemPaths paths_;                 ///< Where the values are read from.
    Context* context_ = nullptr;        ///< Set while running.
    std::unique_ptr<Timer> timer_;      ///< Runs poll() every kPollInterval.
    std::optional<CpuTimes> previous_;  ///< The counters of the last poll, none before the first.
    uint64_t polls_ = 0;                ///< How many polls ran in this run.
    Series cpu_;                        ///< Percent of the time busy.
    Series mem_;                        ///< Percent of the memory in use.
    Series load_;                       ///< The load average of one minute.
    Series temp_;                       ///< Degrees Celsius, stays empty without thermal zones.
    ModuleStatus status_;               ///< What status() returns, with the counters polls,
                                        ///< read_errors and the sizes of the storage in KiB.
};

}  // namespace marmot
