#include "flows/blocklists.h"

#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <expected>
#include <format>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/utf8.h"
#include "flows/blocklist.h"
#include "flows/blocklist_config.h"
#include "flows/flow_record.h"
#include "flows/ownership.h"
#include "openwrt/file.h"
#include "openwrt/http_client.h"

namespace marmot::flows {
namespace {

/// The most entries of the directory that are looked at when unknown files are deleted.
constexpr size_t kMaxDirectoryEntries = 4096;

/// Why a download that is too large for the byte limit is refused.
constexpr std::string_view kTooLarge = "larger than the rest of blocklist_max_kib";

/// Returns the IPv4 prefix @p first.@p second.0.0 of the length @p length.
constexpr IpPrefix v4Prefix(uint8_t first, uint8_t second, uint8_t length) {
    return IpPrefix{.addr = IpAddr{.bytes = {first, second}, .v6 = false}, .len = length};
}

/// Returns the IPv6 prefix that starts with the bytes @p first and @p second, of the length
/// @p length.
constexpr IpPrefix v6Prefix(uint8_t first, uint8_t second, uint8_t length) {
    return IpPrefix{.addr = IpAddr{.bytes = {first, second}, .v6 = true}, .len = length};
}

/// The ranges that no list is checked for: a device talks to them all the time, and a list such
/// as FireHOL level 1 holds them. The documentation ranges and 198.18.0.0/15 are not here, so
/// that tests and benchmarks can use them.
constexpr std::array kSpecialRanges{
    v4Prefix(0, 0, 8),         // "this" network, unspecified
    v4Prefix(10, 0, 8),        // private
    v4Prefix(100, 64, 10),     // shared address space (CGNAT)
    v4Prefix(127, 0, 8),       // loopback
    v4Prefix(169, 254, 16),    // link-local
    v4Prefix(172, 16, 12),     // private
    v4Prefix(192, 168, 16),    // private
    v4Prefix(224, 0, 3),       // multicast and reserved
    v6Prefix(0, 0, 127),       // unspecified and loopback
    v6Prefix(0xfc, 0, 7),      // unique local
    v6Prefix(0xfe, 0x80, 10),  // link-local
    v6Prefix(0xff, 0, 8),      // multicast
};

/// Tells whether @p ip is in a range that is never looked up.
bool isSpecial(const IpAddr& ip) {
    return std::ranges::any_of(kSpecialRanges,
                               [&ip](const IpPrefix& range) { return range.contains(ip); });
}

/// The size and the modification time of a file.
struct FileInfo {
    uint64_t size = 0;  ///< In bytes.
    time_t mtime = 0;   ///< Seconds since the epoch.
};

/// Returns the size and mtime of the file @p path, or nothing if it is not there.
std::optional<FileInfo> statFile(const std::string& path) {
    struct stat info{};
    if (::stat(path.c_str(), &info) != 0) {
        return std::nullopt;
    }
    return FileInfo{.size = static_cast<uint64_t>(info.st_size), .mtime = info.st_mtime};
}

/// Returns the FNV-1a hash of @p text in 16 hex digits, which names a file after the URL.
std::string hashOf(std::string_view text) {
    constexpr uint64_t kOffset = 14695981039346656037ULL;
    constexpr uint64_t kPrime = 1099511628211ULL;
    uint64_t hash = kOffset;
    for (const char c : text) {
        hash ^= static_cast<uint8_t>(c);
        hash *= kPrime;
    }
    return std::format("{:016x}", hash);
}

/// Returns @p limit less @p used, or 0 if it is used up.
uint64_t remaining(uint64_t limit, uint64_t used) { return used >= limit ? 0 : limit - used; }

/// Returns the text for an HTTP status. A redirect is named as such, without its target, which
/// may hold a secret.
std::string statusText(int status) {
    std::string text = "HTTP " + std::to_string(status);
    if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
        text += " (a redirect, enter the final URL)";
    }
    return text;
}

/// Makes the directory @p path with the mode @p mode. Returns whether it exists now.
bool makeDirectory(const std::string& path, mode_t mode) {
    return ::mkdir(path.c_str(), mode) == 0 || errno == EEXIST;
}

}  // namespace

Blocklists::Blocklists(const Clock& clock, HttpTransport& transport, std::string directory)
    : clock_(clock), transport_(transport), directory_(std::move(directory)) {}

Blocklists::~Blocklists() { cancel(); }

void Blocklists::configure(const std::vector<BlocklistSetting>& settings, const Limits& limits) {
    const bool first = !configured_;
    const bool limits_changed = !first && !(limits == limits_);
    configured_ = true;
    limits_ = limits;

    std::vector<Entry> next;
    bool running_kept = false;
    for (const BlocklistSetting& setting : settings) {
        const auto old = std::ranges::find_if(lists_, [&setting](const Entry& entry) {
            return entry.setting.id == setting.id && entry.setting.url == setting.url;
        });
        if (old == lists_.end()) {
            next.emplace_back(setting,
                              directory_ + "/" + setting.id + "-" + hashOf(setting.url) + ".txt");
            continue;
        }
        running_kept = running_kept || (running_ && running_->id == setting.id);
        next.push_back(std::move(*old));
        next.back().setting = setting;
    }
    if (running_ && !running_kept) {
        cancel();
    }
    lists_ = std::move(next);
    removeUnknownFiles();
    if (first || limits_changed) {
        loadFiles(first);
    }
    for (size_t index = 0; index < lists_.size(); ++index) {
        retryRefused(index);
    }
}

void Blocklists::retryRefused(size_t index) {
    Entry& entry = lists_[index];
    if (entry.refused_bytes && byteAllowance(index) > *entry.refused_bytes) {
        entry.refused_bytes.reset();
        entry.last_answer.reset();
    }
}

void Blocklists::loadFiles(bool first) {
    const Clock::MonotonicTime now = clock_.monotonicNow();
    uint64_t bytes = 0;
    size_t entries = 0;
    for (Entry& entry : lists_) {
        entry.loaded.reset();
        entry.file_bytes = 0;
    }
    for (Entry& entry : lists_) {
        const std::optional<FileInfo> info = statFile(entry.path);
        if (!info) {
            continue;
        }
        // The age of the file, which is negative if the wall clock is behind its mtime. Then the
        // list is due at once.
        Duration age{};
        if (first) {
            age = clock_.wallNow() - std::chrono::system_clock::from_time_t(info->mtime);
            if (age > kStaleIntervals * entry.setting.interval) {
                ::unlink(entry.path.c_str());
                entry.stale = true;
                entry.last_answer = now - age;
                continue;
            }
        }
        if (bytes + info->size > limits_.max_bytes) {
            if (first && age >= Duration::zero()) {
                entry.last_answer = now - age;
            }
            ::unlink(entry.path.c_str());
            entry.failed = true;
            entry.problem = kTooLarge;
            entry.refused_bytes = remaining(limits_.max_bytes, bytes);
            continue;
        }
        auto list = Blocklist::read(entry.path,
                                    static_cast<size_t>(remaining(limits_.max_entries, entries)));
        if (!list) {
            ::unlink(entry.path.c_str());
            continue;
        }
        entries += list->size();
        bytes += info->size;
        entry.loaded = std::move(*list);
        entry.file_bytes = info->size;
        if (first) {
            entry.last_success = now - std::max(age, Duration::zero());
            if (age >= Duration::zero()) {
                entry.last_answer = entry.last_success;
            }
        }
    }
}

void Blocklists::removeUnknownFiles() const {
    const auto names = listDirectory(directory_, kMaxDirectoryEntries);
    if (!names) {
        return;
    }
    for (const std::string& name : *names) {
        const std::string path = directory_ + "/" + name;
        const bool listed =
            std::ranges::any_of(lists_, [&path](const Entry& entry) { return entry.path == path; });
        if (!listed && !(running_ && running_->staging == path)) {
            ::unlink(path.c_str());
        }
    }
}

void Blocklists::cancel() {
    if (!running_) {
        return;
    }
    running_->request.reset();
    ::unlink(running_->staging.c_str());
    running_.reset();
}

void Blocklists::poll() {
    const Clock::MonotonicTime now = clock_.monotonicNow();
    for (Entry& entry : lists_) {
        if (entry.loaded && entry.last_success &&
            now - *entry.last_success > kStaleIntervals * entry.setting.interval) {
            entry.loaded.reset();
            entry.file_bytes = 0;
            entry.stale = true;
            ::unlink(entry.path.c_str());
        }
    }
    if (running_) {
        return;
    }
    for (size_t index = 0; index < lists_.size(); ++index) {
        if (due(index, now) && startDownload(index)) {
            return;
        }
    }
}

void Blocklists::wanUp() {
    const Clock::MonotonicTime now = clock_.monotonicNow();
    for (Entry& entry : lists_) {
        if (entry.loaded) {
            continue;
        }
        // A try that still runs may wait for an answer that cannot come.
        const bool running = running_ && running_->id == entry.setting.id;
        if (running) {
            cancel();
        }
        if (running || entry.no_answer) {
            entry.retry_at = now;
            entry.backoff.reset();
        }
    }
}

bool Blocklists::due(size_t index, Clock::MonotonicTime now) const {
    const Entry& entry = lists_[index];
    if (entry.retry_at) {
        return now >= *entry.retry_at;
    }
    if (entry.last_answer) {
        return now >= *entry.last_answer + entry.setting.interval;
    }
    return true;
}

size_t Blocklists::entryAllowance(size_t index) const {
    size_t others = 0;
    for (size_t i = 0; i < lists_.size(); ++i) {
        const std::optional<Blocklist>& loaded = lists_[i].loaded;
        if (i != index && loaded) {
            others += loaded->size();
        }
    }
    return static_cast<size_t>(remaining(limits_.max_entries, others));
}

uint64_t Blocklists::byteAllowance(size_t index) const {
    uint64_t others = 0;
    for (size_t i = 0; i < lists_.size(); ++i) {
        if (i != index) {
            others += lists_[i].file_bytes;
        }
    }
    return remaining(limits_.max_bytes, others);
}

bool Blocklists::startDownload(size_t index) {
    Entry& entry = lists_[index];
    // The parent may be missing too, as /var/run/marmot is made only by the NTP hotplug script.
    const std::string parent = directory_.substr(0, directory_.find_last_of('/'));
    if ((!parent.empty() && !makeDirectory(parent, 0755)) || !makeDirectory(directory_, 0700)) {
        entry.retry_at = clock_.monotonicNow() + entry.backoff.afterFailure();
        entry.failed = true;
        entry.problem = "the directory of the files cannot be made";
        return false;
    }
    const uint64_t number = ++downloads_;
    std::string staging = directory_ + "/download." + std::to_string(number) + ".tmp";
    const uint64_t max_bytes = byteAllowance(index);
    auto request = transport_.download(
        entry.setting.url, staging, max_bytes,
        [this, number](HttpResult result) { onDownloaded(number, std::move(result)); });
    running_ = Running{.number = number,
                       .id = entry.setting.id,
                       .staging = std::move(staging),
                       .max_bytes = max_bytes,
                       .request = std::move(request)};
    return true;
}

void Blocklists::onDownloaded(uint64_t number, HttpResult result) {
    if (!running_ || running_->number != number) {
        return;
    }
    Running running = std::move(*running_);
    running_.reset();
    // The request may be the one that called this, which it allows.
    running.request.reset();
    const auto found = std::ranges::find_if(
        lists_, [&running](const Entry& entry) { return entry.setting.id == running.id; });
    if (found != lists_.end()) {
        finish(static_cast<size_t>(found - lists_.begin()), running.staging, running.max_bytes,
               std::move(result));
    }
    ::unlink(running.staging.c_str());
    poll();
}

void Blocklists::finish(size_t index, const std::string& staging, uint64_t max_bytes,
                        HttpResult result) {
    Entry& entry = lists_[index];
    const Clock::MonotonicTime now = clock_.monotonicNow();
    // A failure that may pass waits longer each time.
    const auto retry_later = [&](std::string reason) {
        entry.retry_at = now + entry.backoff.afterFailure();
        entry.failed = true;
        entry.problem = std::move(reason);
    };
    // A refusal is for the last try only, or a list that is refused would be due again at once.
    entry.refused_bytes.reset();
    entry.no_answer = !result;
    if (!result) {
        retry_later(result.error());
        return;
    }
    const HttpResponse& response = *result;
    entry.last_answer = now;
    if (response.status == 429) {
        const Duration asked = retryAfter(response).value_or(Duration::zero());
        entry.retry_at = now + entry.backoff.afterRateLimit(asked);
        entry.failed = true;
        entry.problem = "rate limited, HTTP 429";
        return;
    }
    if (response.status >= 500) {
        retry_later(statusText(response.status));
        return;
    }
    // An answer, good or bad, is due again after the interval.
    entry.retry_at.reset();
    entry.backoff.reset();
    if (response.status != 200) {
        entry.failed = true;
        entry.problem = statusText(response.status);
        return;
    }
    // The helper held the body to the limit it was given, so a refusal is at most for that limit,
    // and a limit raised since then is a reason to try again.
    const uint64_t allowance = std::min(byteAllowance(index), max_bytes);
    const std::optional<FileInfo> info = statFile(staging);
    if (response.too_large || (info && info->size > allowance)) {
        entry.failed = true;
        entry.problem = kTooLarge;
        entry.refused_bytes = allowance;
        retryRefused(index);
        return;
    }
    if (!info) {
        retry_later("the download left no file");
        return;
    }
    auto list = Blocklist::read(staging, entryAllowance(index));
    if (!list) {
        if (list.error() == BlocklistError::kNotAList) {
            entry.failed = true;
            entry.problem = "not a list";
        } else {
            retry_later("the download cannot be read");
        }
        return;
    }
    if (::rename(staging.c_str(), entry.path.c_str()) != 0) {
        retry_later("the file cannot be kept");
        return;
    }
    entry.loaded = std::move(*list);
    entry.file_bytes = info->size;
    entry.last_success = now;
    entry.failed = false;
    entry.stale = false;
    entry.problem.clear();
}

void Blocklists::matchSide(size_t index, bool outbound, const FlowRecord& flow,
                           std::vector<Hit>& hits) {
    const std::optional<Blocklist>& loaded = lists_[index].loaded;
    const IpAddr& peer = outbound ? flow.dst_ip : flow.src_ip;
    const std::optional<IpPrefix> range = loaded ? loaded->find(peer) : std::nullopt;
    if (!range) {
        return;
    }
    ++lists_[index].hits;
    const MacAddr& device = outbound ? flow.src_mac : flow.dst_mac;
    const bool seen = std::ranges::any_of(hits, [&](const Hit& hit) {
        return hit.device == device && hit.list == index && hit.outbound == outbound;
    });
    if (!seen) {
        hits.push_back(Hit{.device = device,
                           .list = index,
                           .outbound = outbound,
                           .peer = peer,
                           .range = *range,
                           .protocol = flow.protocol,
                           .port = flow.dst_port});
    }
}

std::vector<Blocklists::Hit> Blocklists::match(const Inventory& inventory,
                                               std::span<const FlowRecord> flows) {
    std::vector<Hit> hits;
    const bool any =
        std::ranges::any_of(lists_, [](const Entry& entry) { return entry.loaded.has_value(); });
    if (!any) {
        return hits;
    }
    for (const FlowRecord& flow : flows) {
        const bool can_be_outbound = (flow.protocol != kTcp || sourceIsClient(flow)) &&
                                     owns(inventory, flow.src_mac, flow.src_ip) &&
                                     !isSpecial(flow.dst_ip);
        const bool can_be_inbound =
            flow.protocol == kTcp && serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev) &&
            owns(inventory, flow.dst_mac, flow.dst_ip) && !isSpecial(flow.src_ip);
        for (size_t index = 0; index < lists_.size(); ++index) {
            if (can_be_outbound) {
                matchSide(index, true, flow, hits);
            }
            if (can_be_inbound) {
                matchSide(index, false, flow, hits);
            }
        }
    }
    return hits;
}

std::map<std::string, uint64_t> Blocklists::counters() const {
    const Clock::MonotonicTime now = clock_.monotonicNow();
    std::map<std::string, uint64_t> out;
    for (const Entry& entry : lists_) {
        const std::string prefix = "blocklist_" + entry.setting.id + "_";
        out[prefix + "hits"] = entry.hits;
        out[prefix + "failed"] = entry.failed ? 1 : 0;
        if (entry.loaded) {
            out[prefix + "entries"] = entry.loaded->size();
            out[prefix + "left_out"] = entry.loaded->leftOut();
            const Duration age = entry.last_success ? now - *entry.last_success : Duration::zero();
            out[prefix + "age_min"] = static_cast<uint64_t>(std::max<int64_t>(
                0, std::chrono::duration_cast<std::chrono::minutes>(age).count()));
        }
    }
    return out;
}

std::string Blocklists::message() const {
    std::string message;
    for (const Entry& entry : lists_) {
        std::string notes;
        const auto add = [&notes](const std::string& text) {
            notes += notes.empty() ? text : ", " + text;
        };
        if (entry.stale && !entry.loaded) {
            add("unloaded, no download for " + std::to_string(kStaleIntervals) + " intervals");
        }
        if (entry.loaded && entry.loaded->leftOut() > 0) {
            add(std::to_string(entry.loaded->leftOut()) +
                " entries left out, see blocklist_max_entries");
        }
        if (entry.failed) {
            add("the last download failed (" + entry.problem + ")");
        }
        if (!notes.empty()) {
            message += (message.empty() ? "" : ". ") + entry.setting.id + ": " + notes;
        }
    }
    return cutUtf8(message, kMaxMessageBytes);
}

}  // namespace marmot::flows
