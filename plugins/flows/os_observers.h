#pragma once

#include <optional>
#include <string_view>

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

}  // namespace marmot::flows
