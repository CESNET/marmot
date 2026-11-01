#pragma once

#include <optional>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// Tells whether @p flow is an observation of the TCP SYN of its source: a TCP flow that starts
/// with a SYN of the client (TCP_SYN_SIZE above 0) and has the TTL (IP_TTL above 0).
bool isTcpSynObservation(const FlowRecord& flow);

/// Returns the label that the SYN of the source of @p flow matches, or std::nullopt if it
/// matches none. @p flow has to be an observation (see isTcpSynObservation()).
///
/// EXPERIMENTAL. The label is a guess from the TTL and the size of the SYN, so it says what the
/// SYN looks like and not what the device is. The TTL is the largest one that the flow had, which
/// is rounded up to the initial TTL 64, 128 or 255. The size is TCP_SYN_SIZE, the IP length of
/// the SYN packet, which for IPv6 is the payload length plus 40. The rules come from the
/// signatures of p0f (Windows: `mss,nop,ws,nop,nop,sok` with TTL 128, Linux: `mss,sok,ts,nop,ws`
/// with TTL 64, Apple: `mss,nop,ws,nop,nop,ts,sok,eol,eol` with TTL 64):
///
/// | Label | IPv4 | IPv6 | TTL |
/// |---|---|---|---|
/// | `windows_like` | 52 | 72 | 128 |
/// | `linux_android_like` | 60 | 80 | 64 |
/// | `macos_ios_like` | 64 | 84 | 64 |
///
/// The size is not the TCP header and must not be read as one. IPv4 options, IPv6 extension
/// headers and data in the SYN (TCP Fast Open) change it too, and can move it onto another rule:
/// the 60 bytes of a Linux SYN with 4 bytes of IP options are 64, which is the Apple rule.
/// Known collisions are that FreeBSD looks like Linux, OpenBSD looks like Apple, and Linux
/// without TCP timestamps matches nothing. A router that rewrites the TTL changes the bucket. A
/// SYN with ECN flags is an observation too, with the ipfixprobe of the feed (an unpatched one
/// gives it no TCP_SYN_SIZE, see serverIsDestination()).
std::optional<std::string_view> tcpSynLabel(const FlowRecord& flow);

/// Returns the label that the HTTP user agent @p agent matches, or std::nullopt if it matches
/// none. A request with an agent is an observation of its source, the client.
///
/// The rules are case-sensitive substrings, the first one that matches counts:
/// 1. `Chrome/60.0.3112.32` is `android`. It is the fixed agent of the captive portal probe of
///    AOSP (`config_captive_portal_user_agent`), which claims desktop Linux, so it comes before
///    the generic tokens.
/// 2. `Android` is `android`.
/// 3. `iPhone`, `iPad` or `iPod` is `ios`, before macOS because iOS agents contain `like Mac OS X`.
/// 4. `Macintosh` or `Mac OS X` is `macos`.
/// 5. `Windows`, `Microsoft NCSI` or `Microsoft-` (system agents such as `Microsoft-CryptoAPI`)
///    is `windows`.
/// 6. `NetworkManager`, `Debian APT` or `Linux` is `linux`. Ubuntu's APT says `Debian APT` too,
///    so the label is only the family.
///
/// Other agents, such as curl, app agents and `CrOS`, match nothing, and neither does the probe of
/// the captive portal of Apple (`CaptiveNetworkSupport-... wispr`). iPadOS Safari sends a desktop
/// Macintosh agent by default, so an iPad reads as `macos`. An agent is what the client says
/// about itself, so it is a hint and not proof.
std::optional<std::string_view> httpAgentLabel(std::string_view agent);

/// Returns the label that the SSH banner @p banner of a server matches, or std::nullopt if it
/// matches none. A banner is an observation of the server, the destination of the flow.
///
/// The rules are case-sensitive substrings, the first one that matches counts: `Raspbian` is
/// `raspbian`, `Debian` is `debian`, `Ubuntu` is `ubuntu`, `FreeBSD` is `freebsd`,
/// `OpenSSH_for_Windows` is `windows` and `dropbear` is `dropbear`. The banner of Raspbian is
/// `SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3`, and Raspberry Pi OS from bookworm on sends a
/// plain Debian banner, which reads as `debian`. Dropbear is SSH software and not an operating
/// system, because it runs on several Unix systems, so a user interface shows it as software. A
/// plain `SSH-2.0-OpenSSH_9.6` matches nothing. A distribution adds its name to the banner of its
/// own OpenSSH package only.
std::optional<std::string_view> sshBannerLabel(std::string_view banner);

/// One observation about the operating system of a device that a flow record gives.
struct FlowObservation {
    MacAddr mac;                            ///< The device that is observed.
    IpAddr address;                         ///< Its address in the flow, which @p mac has to own.
    OsSource source;                        ///< What made the observation.
    std::optional<std::string_view> label;  ///< What it matched, std::nullopt if nothing.
};

/// Returns the observations that @p flow gives, in the order of the sources: the SYN and the user
/// agent of the client (the source of the flow) and the banner of the server (the destination).
/// The user agent counts only for a record that starts with the SYN of the client (see
/// sourceIsClient()), because a record that starts at the server would credit it to the server.
/// So the later requests of a keep-alive connection, whose records ipfixprobe reinserts without
/// the SYN, give no agent, like a connection that is seen from the middle.
///
/// This is the one place that tells which flows are observations, of which device and with
/// which rule, for enrichInventory() and the tools. The ownership of the address is not checked
/// here, because that needs an Inventory.
std::vector<FlowObservation> observationsOf(const FlowRecord& flow);

}  // namespace marmot::flows
