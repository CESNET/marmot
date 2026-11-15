#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/clock.h"
#include "core/core.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "daemon/persistence.h"
#include "daemon/time_sync.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"

namespace marmot {

/// The version of the `marmot` ubus API. It changes when a method or a member is removed or
/// means something else, and it stays when something is added.
inline constexpr int64_t kApiVersion = 1;

/// What the `status` call reports, as references to the parts of the daemon that know it.
struct StatusInput {
    const char* version;                         ///< The version of marmotd.
    const Core& core;                            ///< For the counters.
    const Config& config;                        ///< For the warnings.
    const std::string& load_error;               ///< Why the last reload was rejected, if it was.
    const PersistenceHealth& persistence;        ///< How loading and writing went.
    const ManagerStatus& modules;                ///< The modules and the plugins that were refused.
    const std::vector<ChannelStatus>& channels;  ///< The notification channels.
    const std::vector<std::string>& channel_types;  ///< The channel types that are registered.
    TimeState time;                                 ///< Where the wall time stands.
    std::optional<std::string> time_warning;        ///< Why the time is not usable, if it is not.
    size_t device_limit;                            ///< The effective limit of devices.
    size_t annotation_limit;                        ///< The effective limit of new annotations.
    std::optional<uint64_t> rss_bytes;              ///< The resident size of the process.
    const std::string& storage_dir;                 ///< Where the state files are.
};

/// Adds the members of the status: version, time, storage, persistence, counters, modules,
/// channels, channel types, the mute while it holds, configuration and the warnings.
///
/// A channel reports its type and its health, never its options, which may be credentials.
void toBlob(const StatusInput& input, const Clock& clock, BlobBuilder& out);

}  // namespace marmot
