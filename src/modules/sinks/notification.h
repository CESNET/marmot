#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/subject.h"

namespace marmot {

/// Why a notification is sent.
enum class NotificationKind : uint8_t {
    kFiring,    ///< An alert opened or a one-off alert happened.
    kResolved,  ///< The condition of an alert ended.
    kChanged,   ///< The severity of an open alert changed.
    kTest,      ///< The user asked for a test message.
};

/// What a channel tells the user, independent of the channel.
struct Notification {
    NotificationKind kind = NotificationKind::kFiring;  ///< Why it is sent.
    std::string title;                                  ///< Short name of what happened.
    std::string summary;                                ///< One line for people.
    Severity severity = Severity::kInfo;                ///< How serious it is.
    Severity peak = Severity::kInfo;  ///< How serious the alert got, what the channels filter by.
    std::string type;                 ///< The name of the alert type.
    /// The key of the alert, what tells two incidents of one subject apart (such as "download"
    /// or the radio), empty if the type has none.
    std::string key;
    std::string subject;  ///< What it is about, for people.
    /// What it is about as named by the user, or empty: the name that the user gave a device, or
    /// the name of a port, a switch or a network. An address or a device without a name has none.
    std::string subject_name;
    Details details;                      ///< More lines for people, in order.
    std::optional<Clock::WallTime> time;  ///< When, if the wall time is usable.
    std::string router;                   ///< The name of this router.
};

/// Returns the subject for people: a device with its name and MAC address, the address of an
/// IP, the name of a port, a switch or a network.
std::string describeSubject(const Subject& subject, const Inventory& inventory);

/// Returns @p notification without what the network told about the subject: the subject only as
/// subject_name, no details, and the title as the summary of a firing or a change, because that
/// summary holds addresses and host names. The summary of a resolution only tells how long the
/// alert lasted and stays.
Notification minimalOf(const Notification& notification);

/// Builds the notification for @p alert and the @p event that is sent.
///
/// A change carries the new summary and details. A resolution has no details, and a summary that
/// tells how the alert closed and how long it lasted, because the old summary describes the problem
/// and no longer the state. The time is that of the alert, as wall time if @p core says that the
/// wall time is usable.
Notification makeNotification(const Alert& alert, AlertEvent event, const Core& core,
                              const Clock& clock, const std::string& router);

/// Builds the message of a test, which the user asked for.
Notification makeTestNotification(const Core& core, const Clock& clock, const std::string& router);

}  // namespace marmot
