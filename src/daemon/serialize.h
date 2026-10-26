#pragma once

#include <cstdint>
#include <optional>
#include <utility>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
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

/// Converts a time to epoch seconds of the wall clock, as the files and the API show it.
int64_t toEpochSeconds(const Clock& clock, TimePoint time);

/// Adds the members of @p subject: `kind` and what identifies it.
void toBlob(const Subject& subject, BlobBuilder& out);

/// Reads a subject, or returns std::nullopt if the kind is unknown or an identity is missing.
std::optional<Subject> subjectFromBlob(const BlobView& in);

/// Adds the members of @p device with its timelines and open services.
///
/// An address that @p inventory names @p device as the owner of is marked `"owner": true`, so
/// that a restore gives it back to the same device even if times tie.
void toBlob(const Device& device, const Inventory& inventory, const Clock& clock, BlobBuilder& out);

/// Reads a device, or returns std::nullopt without a valid `mac`.
std::optional<Device> deviceFromBlob(const BlobView& in, const Clock& clock);

/// Adds the members of @p port with its link timeline.
void toBlob(const Port& port, const Clock& clock, BlobBuilder& out);

/// Reads a port, or returns std::nullopt without a `name`.
std::optional<Port> portFromBlob(const BlobView& in, const Clock& clock);

/// Adds the members of @p interface with its up timeline and the prefixes it had.
void toBlob(const Interface& interface, const Clock& clock, BlobBuilder& out);

/// Reads an interface, or returns std::nullopt without a `network`.
std::optional<Interface> interfaceFromBlob(const BlobView& in, const Clock& clock);

/// Adds the annotation of the device @p mac.
void toBlob(const MacAddr& mac, const UserAnnotation& annotation, BlobBuilder& out);

/// Reads the MAC address and the annotation, or returns std::nullopt without a valid `mac`.
std::optional<std::pair<MacAddr, UserAnnotation>> annotationFromBlob(const BlobView& in);

/// Adds the members of @p rule.
void toBlob(const IgnoreRule& rule, BlobBuilder& out);

/// Reads an ignore rule, or returns std::nullopt if its type or subject is not valid.
std::optional<IgnoreRule> ignoreRuleFromBlob(const BlobView& in);

/// Adds the members of @p alert, without its RAM-only hold and its sequence number.
void toBlob(const Alert& alert, const Clock& clock, BlobBuilder& out);

/// Reads an alert, or returns std::nullopt if its id, type or subject is not valid. The id must be
/// in [1, kIdEnd). The sequence number is not stored, so it is 0.
std::optional<Alert> alertFromBlob(const BlobView& in, const Clock& clock);

}  // namespace marmot
