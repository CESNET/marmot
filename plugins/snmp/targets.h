#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include "core/address.h"

namespace marmot::snmp {

/// The default port of an SNMP agent.
inline constexpr uint16_t kDefaultPort = 161;

/// The default and the limits of the time between two polls of a switch, in seconds.
inline constexpr int kDefaultIntervalSeconds = 60;
inline constexpr int kMinIntervalSeconds = 10;   ///< The shortest time between two polls.
inline constexpr int kMaxIntervalSeconds = 120;  ///< The longest time between two polls.

/// A managed switch from the configuration, the section `snmp_target`.
struct Target {
    std::string id;                ///< The name of the section, at most kMaxTextBytes.
    IpAddr address;                ///< An IPv4 or IPv6 literal.
    uint16_t port = kDefaultPort;  ///< The UDP port of the agent.
    std::string community;         ///< The SNMPv2c community, a credential.
    /// The time from the end of a poll to the start of the next one.
    std::chrono::seconds interval{kDefaultIntervalSeconds};

    /// Compares all members.
    bool operator==(const Target&) const = default;
};

/// The switches of the configuration and what was wrong with it.
struct Targets {
    std::vector<Target> targets;        ///< The valid sections in file order.
    std::vector<std::string> warnings;  ///< One line for each section or option that was refused.
};

/// Reads the sections `snmp_target` of the package `marmot` in @p confdir.
///
/// A section needs a name (at most kMaxTextBytes), a literal `address` and a `community`, else it
/// is skipped with a warning. So is one with a `port` (1 to 65535) or `interval_s`
/// (kMinIntervalSeconds to kMaxIntervalSeconds) that is there and not valid, because the switch
/// would not be polled as meant. The warnings name the section and the option and never hold the
/// community.
/// @return The reason why the package cannot be read.
std::expected<Targets, std::string> readTargets(const std::string& confdir);

}  // namespace marmot::snmp
