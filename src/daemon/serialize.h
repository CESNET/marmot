#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "openwrt/blob.h"

// The domain types as blobmsg, for the ubus API and for the files of the persistence.
//
// The toBlob() functions add the members of the value to the table that the builder has open,
// so a caller can fill the root of a record or a table that it opened. The fromBlob functions
// read such a table. Unknown members are ignored and missing ones get their defaults, except
// for the members that identify a value (a MAC address, a port name), without which the result
// is std::nullopt. Times are int64 epoch seconds of the wall clock, converted through the Clock.
// RAM-only fields (current lease, Wi-Fi association, counters, current prefixes) are left out.

namespace marmot {

/// The latest time that is read back (the year 2100), which keeps conversions from overflowing.
inline constexpr int64_t kMaxEpochSeconds = 4102444800;

/// How the times of a file that is read are converted.
struct LoadTimes {
    Duration offset;                    ///< Wall time minus monotonic time of the times read.
    int64_t latest = kMaxEpochSeconds;  ///< The latest epoch second that is read, a later one
                                        ///< is read as this one, because a file is not newer
                                        ///< than its save.
};

/// Converts a time to epoch seconds of the wall clock, as the files and the API show it.
int64_t toEpochSeconds(const Clock& clock, TimePoint time);

/// Adds the members of @p subject: `kind` and what identifies it.
void toBlob(const Subject& subject, BlobBuilder& out);

/// Reads a subject, or returns std::nullopt if the kind is unknown, an identity is missing or one
/// is longer than subjectWithinBounds() allows.
std::optional<Subject> subjectFromBlob(const BlobView& in);

/// Adds the members of @p device with its timelines and open services.
///
/// An address that @p inventory names @p device as the owner of is marked `"owner": true`, so
/// that a restore gives it back to the same device.
void toBlob(const Device& device, const Inventory& inventory, const Clock& clock, BlobBuilder& out);

/// Reads a device, or returns std::nullopt without a valid `mac`.
std::optional<Device> deviceFromBlob(const BlobView& in, const LoadTimes& times);

/// Returns the name of @p duplex as the replies and the files write it.
std::string_view duplexName(Duplex duplex);

/// Adds the members of @p port with its link timeline.
void toBlob(const Port& port, const Clock& clock, BlobBuilder& out);

/// Reads a port, or returns std::nullopt without a `name`.
std::optional<Port> portFromBlob(const BlobView& in, const LoadTimes& times);

/// Adds the members of @p interface with its up timeline and the prefixes it had.
void toBlob(const Interface& interface, const Clock& clock, BlobBuilder& out);

/// Reads an interface, or returns std::nullopt without a `network` or with one longer than
/// kMaxTextBytes.
std::optional<Interface> interfaceFromBlob(const BlobView& in, const LoadTimes& times);

/// Adds the annotation of the device @p mac.
void toBlob(const MacAddr& mac, const UserAnnotation& annotation, BlobBuilder& out);

/// Reads the MAC address and the annotation, or returns std::nullopt without a valid `mac`.
std::optional<std::pair<MacAddr, UserAnnotation>> annotationFromBlob(const BlobView& in);

/// Adds the members of @p rule.
void toBlob(const IgnoreRule& rule, BlobBuilder& out);

/// Reads an ignore rule, or returns std::nullopt if its type or subject is not valid.
std::optional<IgnoreRule> ignoreRuleFromBlob(const BlobView& in);

/// Adds the members of @p mute: `until` in epoch seconds, if it has an end.
void toBlob(const Mute& mute, BlobBuilder& out);

/// Reads a mute, or returns std::nullopt if its `until` is not a number from 0 to
/// kMaxEpochSeconds.
std::optional<Mute> muteFromBlob(const BlobView& in);

/// Adds the members of @p alert, without its RAM-only hold.
void toBlob(const Alert& alert, const Clock& clock, BlobBuilder& out);

/// Reads an alert, or returns std::nullopt if its id, type, subject or key is not valid. The id
/// must be in [1, kIdEnd), and the key at most AlertManager::kMaxKeyBytes.
std::optional<Alert> alertFromBlob(const BlobView& in, const LoadTimes& times);

}  // namespace marmot
