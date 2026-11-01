#include "flows/os_observers.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "core/inventory_types.h"
#include "flows/flow_record.h"

namespace marmot::flows {

namespace {

/// Returns the number of different labels in @p rules, which need a `label` member.
template <typename Rules>
constexpr size_t distinctLabels(const Rules& rules) {
    size_t count = 0;
    for (size_t i = 0; i < rules.size(); ++i) {
        bool seen = false;
        for (size_t before = 0; before < i; ++before) {
            seen = seen || rules[before].label == rules[i].label;
        }
        count += seen ? 0 : 1;
    }
    return count;
}

/// A rule that matches a text that contains a token.
struct TextRule {
    std::string_view token;  ///< The substring to look for, case-sensitive.
    std::string_view label;  ///< The label of a text that has it.
};

/// Returns the label of the first of @p rules whose token is in @p text, in the table order.
template <typename Rules>
std::optional<std::string_view> firstLabel(const Rules& rules, std::string_view text) {
    const auto* rule = std::ranges::find_if(
        rules, [&](const TextRule& candidate) { return text.contains(candidate.token); });
    if (rule == rules.end()) {
        return std::nullopt;
    }
    return rule->label;
}

/// A rule for the SYN of a TCP client.
struct SynRule {
    bool v6;                 ///< Whether the rule is for IPv6.
    uint8_t ttl;             ///< The initial TTL, 64, 128 or 255.
    uint16_t size;           ///< The IP length of the SYN.
    std::string_view label;  ///< What a SYN that matches looks like.
};

/// The rules for the SYN, see tcpSynLabel().
constexpr std::array<SynRule, 6> kSynRules = {{
    {.v6 = false, .ttl = 128, .size = 52, .label = "windows_like"},
    {.v6 = false, .ttl = 64, .size = 60, .label = "linux_android_like"},
    {.v6 = false, .ttl = 64, .size = 64, .label = "macos_ios_like"},
    {.v6 = true, .ttl = 128, .size = 72, .label = "windows_like"},
    {.v6 = true, .ttl = 64, .size = 80, .label = "linux_android_like"},
    {.v6 = true, .ttl = 64, .size = 84, .label = "macos_ios_like"},
}};
static_assert(distinctLabels(kSynRules) <= kMaxOsLabels);

/// The rules for the user agent in the order that they apply, see httpAgentLabel().
constexpr std::array<TextRule, 13> kAgentRules = {{
    {.token = "Chrome/60.0.3112.32", .label = "android"},
    {.token = "Android", .label = "android"},
    {.token = "iPhone", .label = "ios"},
    {.token = "iPad", .label = "ios"},
    {.token = "iPod", .label = "ios"},
    {.token = "Macintosh", .label = "macos"},
    {.token = "Mac OS X", .label = "macos"},
    {.token = "Windows", .label = "windows"},
    {.token = "Microsoft NCSI", .label = "windows"},
    {.token = "Microsoft-", .label = "windows"},
    {.token = "NetworkManager", .label = "linux"},
    {.token = "Debian APT", .label = "linux"},
    {.token = "Linux", .label = "linux"},
}};
static_assert(distinctLabels(kAgentRules) <= kMaxOsLabels);

/// The rules for the SSH banner in the order that they apply, see sshBannerLabel().
constexpr std::array<TextRule, 6> kBannerRules = {{
    {.token = "Raspbian", .label = "raspbian"},
    {.token = "Debian", .label = "debian"},
    {.token = "Ubuntu", .label = "ubuntu"},
    {.token = "FreeBSD", .label = "freebsd"},
    {.token = "OpenSSH_for_Windows", .label = "windows"},
    {.token = "dropbear", .label = "dropbear"},
}};
static_assert(distinctLabels(kBannerRules) <= kMaxOsLabels);

/// Returns the initial TTL that @p ttl is rounded up to.
uint8_t ttlBucket(uint8_t ttl) {
    if (ttl <= 64) {
        return 64;
    }
    return ttl <= 128 ? 128 : 255;
}

}  // namespace

bool isTcpSynObservation(const FlowRecord& flow) {
    return flow.protocol == kTcp && flow.tcp_syn_size > 0 && flow.ip_ttl > 0;
}

std::optional<std::string_view> tcpSynLabel(const FlowRecord& flow) {
    const uint8_t ttl = ttlBucket(flow.ip_ttl);
    const auto* rule = std::ranges::find_if(kSynRules, [&](const SynRule& candidate) {
        return candidate.v6 == flow.src_ip.v6 && candidate.ttl == ttl &&
               candidate.size == flow.tcp_syn_size;
    });
    if (rule == kSynRules.end()) {
        return std::nullopt;
    }
    return rule->label;
}

std::optional<std::string_view> httpAgentLabel(std::string_view agent) {
    return firstLabel(kAgentRules, agent);
}

std::optional<std::string_view> sshBannerLabel(std::string_view banner) {
    return firstLabel(kBannerRules, banner);
}

std::vector<FlowObservation> observationsOf(const FlowRecord& flow) {
    std::vector<FlowObservation> found;
    if (isTcpSynObservation(flow)) {
        found.push_back(FlowObservation{.mac = flow.src_mac,
                                        .address = flow.src_ip,
                                        .source = OsSource::kTcp,
                                        .label = tcpSynLabel(flow)});
    }
    if (!flow.http_agent.empty()) {
        found.push_back(FlowObservation{.mac = flow.src_mac,
                                        .address = flow.src_ip,
                                        .source = OsSource::kHttp,
                                        .label = httpAgentLabel(flow.http_agent)});
    }
    if (!flow.server_banner.empty()) {
        found.push_back(FlowObservation{.mac = flow.dst_mac,
                                        .address = flow.dst_ip,
                                        .source = OsSource::kSsh,
                                        .label = sshBannerLabel(flow.server_banner)});
    }
    return found;
}

}  // namespace marmot::flows
