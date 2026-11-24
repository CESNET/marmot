#include "daemon/status.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "daemon/persistence.h"
#include "daemon/time_sync.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

/// Returns the name of a test state.
std::string_view testStateName(TestState state) {
    switch (state) {
        case TestState::kNone:
            return "none";
        case TestState::kSending:
            return "sending";
        case TestState::kSent:
            return "sent";
        case TestState::kFailed:
            return "failed";
    }
    return "unknown";
}

/// Returns the name of a time state.
std::string_view timeStateName(TimeState state) {
    switch (state) {
        case TimeState::kSynced:
            return "synced";
        case TimeState::kWaiting:
            return "waiting";
        case TimeState::kFallback:
            return "fallback";
        case TimeState::kUnusable:
            return "unusable";
    }
    return "unknown";
}

/// Returns the name of a storage state.
std::string_view storageStateName(StorageState state) {
    switch (state) {
        case StorageState::kIdle:
            return "idle";
        case StorageState::kWaiting:
            return "waiting";
        case StorageState::kReady:
            return "ready";
        case StorageState::kUnavailable:
            return "unavailable";
    }
    return "unknown";
}

/// Returns the name of a load state.
std::string_view loadStateName(LoadState state) {
    switch (state) {
        case LoadState::kNotLoaded:
            return "not_loaded";
        case LoadState::kNew:
            return "new";
        case LoadState::kLoaded:
            return "loaded";
        case LoadState::kCorrupt:
            return "corrupt";
    }
    return "unknown";
}

/// Returns the name of a module state.
std::string_view moduleStateName(ModuleState state) {
    switch (state) {
        case ModuleState::kStopped:
            return "stopped";
        case ModuleState::kRunning:
            return "running";
        case ModuleState::kError:
            return "error";
    }
    return "unknown";
}

/// Adds the table @p key that describes how a file was loaded.
void addFileHealth(BlobBuilder& out, std::string_view key, const FileHealth& health) {
    const auto table = out.openTable(key);
    out.addString("load", loadStateName(health.load));
    out.addString("detail", health.detail);
    out.addInt64("records_skipped", static_cast<int64_t>(health.records_skipped));
    out.addString("write_error", health.write_error);
}

/// Adds an array @p key of strings.
void addStrings(BlobBuilder& out, std::string_view key, const std::vector<std::string>& values) {
    const auto array = out.openArray(key);
    for (const std::string& value : values) {
        out.addString("", value);
    }
}

/// Adds the table `persistence`.
void addPersistence(BlobBuilder& out, const PersistenceHealth& health) {
    const auto table = out.openTable("persistence");
    addFileHealth(out, "user", health.user);
    addFileHealth(out, "inventory", health.inventory);
    addFileHealth(out, "alerts", health.alerts);
    out.addBool("devices_truncated", health.devices_truncated);
    out.addBool("ports_truncated", health.ports_truncated);
    out.addBool("interfaces_truncated", health.interfaces_truncated);
    out.addInt64("orphan_alerts_resolved", static_cast<int64_t>(health.orphan_alerts_resolved));
    out.addInt64("devices_left_out", static_cast<int64_t>(health.devices_left_out));
    out.addInt64("ports_left_out", static_cast<int64_t>(health.ports_left_out));
    out.addInt64("interfaces_left_out", static_cast<int64_t>(health.interfaces_left_out));
    out.addInt64("alerts_left_out", static_cast<int64_t>(health.alerts_left_out));
    out.addInt64("writes", static_cast<int64_t>(health.writes));
    out.addInt64("write_failures", static_cast<int64_t>(health.write_failures));
    out.addInt64("writes_skipped", static_cast<int64_t>(health.writes_skipped));
    out.addString("last_error", health.last_error);
    const auto seconds = [](Clock::WallTime time) {
        return std::chrono::duration_cast<std::chrono::seconds>(time.time_since_epoch()).count();
    };
    if (health.previous_started) {
        out.addInt64("previous_started", seconds(*health.previous_started));
    }
    if (health.previous_saved) {
        out.addInt64("previous_saved", seconds(*health.previous_saved));
    }
}

/// Adds the table `counters` of the Core.
void addCounters(BlobBuilder& out, const StatusInput& input) {
    const Core& core = input.core;
    int64_t open_alerts = 0;
    core.alerts.alerts().forEach(
        [&](uint64_t, const Alert& alert) { open_alerts += isOpen(alert) ? 1 : 0; });
    int64_t devices_online = 0;
    core.inventory.devices().forEach([&](const MacAddr&, const Device& device) {
        devices_online += device.online.current() == true ? 1 : 0;
    });
    const auto table = out.openTable("counters");
    out.addInt64("devices", static_cast<int64_t>(core.inventory.devices().size()));
    out.addInt64("devices_online", devices_online);
    out.addInt64("device_limit", static_cast<int64_t>(input.device_limit));
    out.addInt64("annotation_limit", static_cast<int64_t>(input.annotation_limit));
    out.addInt64("devices_dropped", static_cast<int64_t>(core.inventory.devicesDropped()));
    out.addInt64("ports", static_cast<int64_t>(core.inventory.ports().size()));
    out.addInt64("interfaces", static_cast<int64_t>(core.inventory.interfaces().size()));
    out.addInt64("switches", static_cast<int64_t>(core.inventory.switches().size()));
    out.addInt64("annotations", static_cast<int64_t>(core.inventory.annotations().size()));
    out.addInt64("alerts", static_cast<int64_t>(core.alerts.alerts().size()));
    out.addInt64("open_alerts", open_alerts);
    out.addInt64("alerts_opened", static_cast<int64_t>(core.alerts.alertsOpened()));
    out.addInt64("alerts_dropped", static_cast<int64_t>(core.alerts.alertsDropped()));
    out.addInt64("ignore_rules", static_cast<int64_t>(core.alerts.ignoreRules().size()));
}

/// Adds the array `modules`.
void addModules(BlobBuilder& out, const ManagerStatus& status, const Clock& clock) {
    const auto array = out.openArray("modules");
    for (const ModuleReport& report : status.modules) {
        const auto item = out.openTable("");
        out.addString("name", report.name);
        out.addBool("enabled", report.enabled);
        out.addString("state", moduleStateName(report.state));
        out.addString("message", report.status.message);
        if (report.status.last_data) {
            out.addInt64("last_data", std::chrono::duration_cast<std::chrono::seconds>(
                                          clock.toWall(*report.status.last_data).time_since_epoch())
                                          .count());
        }
        const auto counters = out.openTable("counters");
        for (const auto& [name, value] : report.status.counters) {
            out.addInt64(name, static_cast<int64_t>(value));
        }
    }
}

/// Adds the array `channels`, without the options, which may be credentials.
void addChannels(BlobBuilder& out, const StatusInput& input, const Clock& clock) {
    const auto seconds = [&](TimePoint time) { return wallEpochSeconds(clock.toWall(time)); };
    const auto array = out.openArray("channels");
    for (const ChannelStatus& channel : input.channels) {
        const auto item = out.openTable("");
        out.addString("name", channel.name);
        out.addString("type", channel.type);
        out.addBool("enabled", channel.enabled);
        out.addString("min_severity", severityName(channel.min_severity));
        out.addInt64("queued", static_cast<int64_t>(channel.queued));
        out.addInt64("sent", static_cast<int64_t>(channel.sent));
        out.addInt64("dropped", static_cast<int64_t>(channel.dropped));
        if (channel.last_success) {
            out.addInt64("last_success", seconds(*channel.last_success));
        }
        out.addString("last_error", channel.last_error);
        out.addString("test_state", testStateName(channel.test_state));
        out.addString("test_error", channel.test_error);
        if (channel.last_error_time) {
            out.addInt64("last_error_time", seconds(*channel.last_error_time));
        }
    }
}

/// Collects the warnings that the status shows at the top.
std::vector<std::string> collectWarnings(const StatusInput& input) {
    std::vector<std::string> warnings;
    if (!input.load_error.empty()) {
        warnings.push_back(input.load_error);
    }
    if (input.time_warning) {
        warnings.push_back(*input.time_warning);
    }
    if (input.persistence.storage != StorageState::kReady) {
        warnings.emplace_back("storage unavailable, nothing is persisted");
    }
    warnings.insert(warnings.end(), input.config.warnings.begin(), input.config.warnings.end());
    warnings.insert(warnings.end(), input.modules.errors.begin(), input.modules.errors.end());
    if (input.persistence.storage == StorageState::kReady) {
        const auto warn = [&](const std::string& name, const FileHealth& health) {
            if (health.load == LoadState::kCorrupt && name == "user") {
                warnings.emplace_back(
                    "user.jsonl is damaged and kept for recovery, names, notes, ignore rules "
                    "and the mute cannot be changed until it is fixed or removed and marmotd "
                    "restarted");
            } else if (health.load == LoadState::kCorrupt) {
                warnings.push_back(name +
                                   ".jsonl was damaged, what could be read is kept and the next "
                                   "save replaces it");
            }
            if (!health.write_error.empty()) {
                warnings.push_back("cannot save " + name + ".jsonl: " + health.write_error);
            }
        };
        warn("user", input.persistence.user);
        warn("inventory", input.persistence.inventory);
        warn("alerts", input.persistence.alerts);
    }
    return warnings;
}

}  // namespace

void toBlob(const StatusInput& input, const Clock& clock, BlobBuilder& out) {
    out.addString("version", input.version);
    out.addInt64("api_version", kApiVersion);
    if (input.rss_bytes) {
        out.addInt64("rss_bytes", static_cast<int64_t>(*input.rss_bytes));
    }
    {
        const auto table = out.openTable("time");
        out.addString("state", timeStateName(input.time));
        out.addInt64("wall", std::chrono::duration_cast<std::chrono::seconds>(
                                 clock.wallNow().time_since_epoch())
                                 .count());
    }
    {
        const auto table = out.openTable("storage");
        out.addString("state", storageStateName(input.persistence.storage));
        out.addString("dir", input.storage_dir);
        out.addString("last_error", input.persistence.last_error);
    }
    addPersistence(out, input.persistence);
    addCounters(out, input);
    addModules(out, input.modules, clock);
    addChannels(out, input, clock);
    addStrings(out, "channel_types", input.channel_types);
    if (const auto& mute = input.core.mute; mute && mute->holds(clock.wallNow())) {
        const auto table = out.openTable("mute");
        if (mute->until) {
            out.addInt64(
                "until",
                std::chrono::floor<std::chrono::seconds>(*mute->until).time_since_epoch().count());
        }
    }
    {
        const auto table = out.openTable("config");
        addStrings(out, "networks", input.config.networks);
        out.addString("wan_interface", input.config.wan_interface);
    }
    addStrings(out, "warnings", collectWarnings(input));
}

}  // namespace marmot
