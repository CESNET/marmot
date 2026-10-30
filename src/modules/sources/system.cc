#include "modules/sources/system.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/series.h"
#include "openwrt/file.h"

namespace marmot {

namespace {

/// The most entries of the thermal directory that are looked at, far above what a router has.
constexpr size_t kMaxEntries = 64;

/// The flash is almost full when less than 1 in this many bytes is free.
constexpr uint64_t kAlmostFullDivisor = 10;

/// Parses all of @p text as a number, or returns std::nullopt.
template <typename Number>
std::optional<Number> parseNumber(std::string_view text) {
    Number value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc() || end != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

/// Splits @p line at spaces and tabs, leaving out the empty parts.
std::vector<std::string_view> fields(std::string_view line) {
    std::vector<std::string_view> parts;
    while (true) {
        const size_t start = line.find_first_not_of(" \t\r\n");
        if (start == std::string_view::npos) {
            return parts;
        }
        line.remove_prefix(start);
        const size_t end = line.find_first_of(" \t\r\n");
        parts.push_back(line.substr(0, end));
        line.remove_prefix(end == std::string_view::npos ? line.size() : end);
    }
}

/// Returns the rest of the first line of @p text that begins with @p key, if there is one.
std::optional<std::string_view> lineWith(std::string_view text, std::string_view key) {
    while (!text.empty()) {
        const size_t end = text.find('\n');
        const std::string_view line = text.substr(0, end);
        text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
        if (line.starts_with(key)) {
            return line.substr(key.size());
        }
    }
    return std::nullopt;
}

/// Returns the kilobytes of the line @p key (like `MemTotal:`) of /proc/meminfo.
std::optional<uint64_t> memoryKiB(std::string_view meminfo, std::string_view key) {
    const auto line = lineWith(meminfo, key);
    if (!line) {
        return std::nullopt;
    }
    const std::vector<std::string_view> parts = fields(*line);
    if (parts.empty() || (parts.size() > 1 && parts[1] != "kB")) {
        return std::nullopt;
    }
    return parseNumber<uint64_t>(parts[0]);
}

}  // namespace

SystemSource::SystemSource(SystemPaths paths)
    : paths_(std::move(paths)),
      cpu_(defaultTiers()),
      mem_(defaultTiers()),
      load_(defaultTiers()),
      temp_(defaultTiers()) {}

std::expected<void, std::string> SystemSource::start(Context& context) {
    context_ = &context;
    previous_.reset();
    polls_ = 0;
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    poll();
    return {};
}

void SystemSource::reload(const ModuleConfig& /*config*/) {}

void SystemSource::stop() {
    timer_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus SystemSource::status() const { return status_; }

std::vector<std::string> SystemSource::seriesIds() const {
    std::vector<std::string> ids = {"cpu", "mem", "load"};
    if (temp_.last()) {
        ids.emplace_back("temp");
    }
    return ids;
}

const Series* SystemSource::series(std::string_view id) const {
    if (id == "cpu") {
        return &cpu_;
    }
    if (id == "mem") {
        return &mem_;
    }
    if (id == "load") {
        return &load_;
    }
    return id == "temp" && temp_.last() ? &temp_ : nullptr;
}

void SystemSource::poll() {
    timer_->start(kPollInterval);
    const TimePoint now = context_->clock.monotonicNow();
    // Every value is read, whatever the others did.
    SystemSample sample;
    sample.cpu_percent = pollCpu(now);
    sample.mem_percent = pollMemory(now);
    sample.temperature_c = pollTemperature(now);
    bool got = pollLoad(now);
    got = got || sample.cpu_percent || sample.mem_percent || sample.temperature_c;
    if (polls_ % kStoragePolls == 0) {
        sample.flash = pollStorage();
    }
    ++polls_;
    ++status_.counters["polls"];
    if (got) {
        status_.last_data = now;
    }
    context_->core.bus.publish(sample);
}

std::optional<double> SystemSource::pollCpu(TimePoint now) {
    const auto text = readFile(paths_.proc + "/stat", kMaxSmallFileBytes);
    const auto line = text ? lineWith(*text, "cpu ") : std::nullopt;
    // user nice system idle iowait irq softirq steal, the guest time is part of user and nice.
    std::vector<std::string_view> parts = line ? fields(*line) : std::vector<std::string_view>{};
    if (parts.size() < 4) {
        readError();
        return std::nullopt;
    }
    parts.resize(std::min<size_t>(parts.size(), 8));
    CpuTimes current;
    uint64_t idle = 0;
    for (size_t i = 0; i < parts.size(); ++i) {
        const auto value = parseNumber<uint64_t>(parts[i]);
        if (!value) {
            readError();
            return std::nullopt;
        }
        current.total += *value;
        if (i == 3 || i == 4) {
            idle += *value;
        }
    }
    current.busy = current.total - idle;
    const std::optional<CpuTimes> before = std::exchange(previous_, current);
    // Counters that stand still or go back give no load for this poll.
    if (!before || current.total <= before->total || current.busy < before->busy) {
        return std::nullopt;
    }
    // Idle time that goes back (iowait does) can make the busy time grow faster than the total.
    const double percent = std::clamp(100.0 * static_cast<double>(current.busy - before->busy) /
                                          static_cast<double>(current.total - before->total),
                                      0.0, 100.0);
    cpu_.add(now, percent);
    return percent;
}

std::optional<double> SystemSource::pollMemory(TimePoint now) {
    const auto text = readFile(paths_.proc + "/meminfo", kMaxSmallFileBytes);
    const auto total = text ? memoryKiB(*text, "MemTotal:") : std::nullopt;
    const auto available = text ? memoryKiB(*text, "MemAvailable:") : std::nullopt;
    if (!total || !available || *total == 0) {
        readError();
        return std::nullopt;
    }
    const double percent = 100.0 * static_cast<double>(*total - std::min(*available, *total)) /
                           static_cast<double>(*total);
    mem_.add(now, percent);
    return percent;
}

bool SystemSource::pollLoad(TimePoint now) {
    const std::string text = readFile(paths_.proc + "/loadavg", kMaxSmallFileBytes).value_or("");
    const std::vector<std::string_view> parts = fields(text);
    const auto value = parts.empty() ? std::nullopt : parseNumber<double>(parts[0]);
    if (!value) {
        readError();
        return false;
    }
    load_.add(now, *value);
    return true;
}

std::optional<double> SystemSource::pollTemperature(TimePoint now) {
    // No such directory means a router without thermal zones, which is no error.
    const auto entries = listDirectory(paths_.sys + "/class/thermal", kMaxEntries);
    std::optional<int64_t> highest;
    for (const std::string& entry : entries.value_or(std::vector<std::string>{})) {
        if (!entry.starts_with("thermal_zone")) {
            continue;
        }
        const std::string text =
            readFile(paths_.sys + "/class/thermal/" + entry + "/temp", kMaxSmallFileBytes)
                .value_or("");
        const std::vector<std::string_view> parts = fields(text);
        const auto milli = parts.size() == 1 ? parseNumber<int64_t>(parts[0]) : std::nullopt;
        if (!milli) {
            readError();
            continue;
        }
        highest = std::max(highest.value_or(*milli), *milli);
    }
    if (!highest) {
        return std::nullopt;
    }
    const double celsius = static_cast<double>(*highest) / 1000.0;
    temp_.add(now, celsius);
    return celsius;
}

std::optional<StorageSample> SystemSource::pollStorage() {
    std::optional<StorageSample> sample;
    if (const auto flash = paths_.fs_stat(paths_.flash)) {
        sample = StorageSample{.total_bytes = flash->total_bytes, .free_bytes = flash->free_bytes};
        status_.counters["flash_total_kib"] = flash->total_bytes / 1024;
        status_.counters["flash_free_kib"] = flash->free_bytes / 1024;
        status_.message.clear();
        if (flash->free_bytes < flash->total_bytes / kAlmostFullDivisor) {
            status_.message = "flash almost full";
        }
    } else {
        status_.message.clear();
        readError();
    }
    if (const auto tmp = paths_.fs_stat(paths_.tmp)) {
        status_.counters["tmp_total_kib"] = tmp->total_bytes / 1024;
        status_.counters["tmp_free_kib"] = tmp->free_bytes / 1024;
    } else {
        readError();
    }
    return sample;
}

}  // namespace marmot
