#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/retry.h"
#include "flows/blocklist.h"
#include "flows/blocklist_config.h"
#include "flows/flow_record.h"
#include "openwrt/http_client.h"

namespace marmot::flows {

/// The blocklists that are configured: their files, downloads, loaded entries and the matching of
/// flows against them, which counts the hits of each list.
///
/// The files are kept in a directory of tmpfs, so that a restart does not download again. A
/// file is called `<id>-<hash of the URL>.txt`, so a list with another URL has none, and every
/// file that no enabled list expects is deleted. A download goes to a staging file of its own and
/// replaces the file of the list only when it is a list and fits the limits. So a failed or
/// refused download leaves the file and the entries as they are.
///
/// One download runs at a time, and poll() starts the first list that is due, in the order of
/// the sections. The schedule uses monotonic times. The wall time is used once, when the
/// lists are configured for the first time, to turn the mtime of a file into its age. All calls
/// come from the main loop.
class Blocklists {
  public:
    /// The wait after a failure and after a rate limit.
    static constexpr RetryPolicy kRetryPolicy{.initial = std::chrono::minutes{15},
                                              .max_backoff = std::chrono::hours{6},
                                              .min_wait = std::chrono::hours{1},
                                              .max_wait = std::chrono::hours{24}};
    /// A list without a success for so many intervals is unloaded.
    static constexpr int kStaleIntervals = 4;
    /// The longest message of the status, in bytes.
    static constexpr size_t kMaxMessageBytes = 1024;

    /// The limits of all lists together.
    struct Limits {
        size_t max_entries = kDefaultMaxEntries;        ///< The most entries that are loaded.
        uint64_t max_bytes = kDefaultMaxKiB * 1024ULL;  ///< The most bytes of the kept files.

        /// Compares the limits.
        bool operator==(const Limits&) const = default;
    };

    /// A list and what is known about it.
    struct Entry {
        /// Creates a list that has not been downloaded, with the file @p file_path.
        Entry(BlocklistSetting list_setting, std::string file_path)
            : setting(std::move(list_setting)), path(std::move(file_path)), backoff(kRetryPolicy) {}

        BlocklistSetting setting;                          ///< What the configuration says.
        std::string path;                                  ///< The file of the list.
        std::optional<Blocklist> loaded;                   ///< The entries, if the list is loaded.
        uint64_t file_bytes = 0;                           ///< The size of the file, which is kept.
        std::optional<Clock::MonotonicTime> last_success;  ///< When the loaded file was made.
        std::optional<Clock::MonotonicTime> last_answer;   ///< When the server last answered.
        std::optional<Clock::MonotonicTime> retry_at;      ///< When to try again after a failure.
        RetryBackoff backoff;                              ///< The wait after the next failure.
        bool failed = false;                               ///< The last try did not give a list.
        bool no_answer = false;  ///< The last try got no answer from a server.
        bool stale = false;      ///< The list was unloaded for want of a download.
        std::string problem;     ///< Why the last try failed, never the URL.
        /// The bytes that the list could have when its download was refused for its size.
        std::optional<uint64_t> refused_bytes;
        uint64_t hits = 0;  ///< The records that matched the list.
    };

    /// Keeps the files in @p directory, which is created when a download needs it, and sends the
    /// requests with @p transport. Both @p clock and @p transport must outlive the object.
    Blocklists(const Clock& clock, HttpTransport& transport, std::string directory);

    Blocklists(const Blocklists&) = delete;
    Blocklists& operator=(const Blocklists&) = delete;
    ~Blocklists();

    /// Takes the lists and the limits of the configuration, at the start and on every reload.
    ///
    /// A list with the same id and URL keeps its entries, times and retry state, and takes the
    /// new name, severity and interval. A new list starts without data, and a removed one or one
    /// with another URL is dropped, and so is its running download. Files that no list expects
    /// are deleted. The first call loads the files that are there, with their age from the
    /// mtime. Later, a change of the limits loads them again at once, in the order of the
    /// lists and without a download.
    void configure(const std::vector<BlocklistSetting>& settings, const Limits& limits);

    /// Unloads the lists that are stale, and starts the first download that is due if none runs.
    void poll();

    /// Notes that the WAN came up: a list without data whose last try got no answer is due at
    /// once, with the first wait again, and one whose try still runs starts again. Call poll()
    /// after it.
    void wanUp();

    /// A device that contacted an address of a list, or answered one.
    struct Hit {
        MacAddr device;         ///< The device.
        size_t list = 0;        ///< The index of the list in lists().
        bool outbound = false;  ///< The device contacted the address, else it answered a peer.
        IpAddr peer;            ///< The listed address.
        IpPrefix range;         ///< The prefix of the list that contains the peer.
        uint8_t protocol = 0;   ///< The IP protocol of the record.
        uint16_t port = 0;      ///< The port of the peer (outbound) or of the device (inbound).
    };

    /// Looks the peers of @p flows up in the loaded lists and counts every matching record in the
    /// hits of its list. It returns the first match of each device, list and direction, so that
    /// a device that sends many records to one address makes one call of AlertManager::fire().
    ///
    /// A device is outbound when its MAC owns the source address, the destination is listed and
    /// the record is not TCP or starts with the SYN of the client. It is inbound when the record
    /// is a TCP connection that it accepted (see serverIsDestination()), it owns the destination
    /// address and the source is listed. A record proves no more than that, as ipfixprobe splits
    /// a long connection and the next record may begin at either side. A peer that is private,
    /// shared, loopback, link-local, multicast or reserved is never looked up. Without a loaded
    /// list nothing is done.
    std::vector<Hit> match(const Inventory& inventory, std::span<const FlowRecord> flows);

    /// Returns the lists in the order of the configuration.
    const std::vector<Entry>& lists() const { return lists_; }

    /// Returns the counters of the status, `blocklist_<id>_hits`, `_failed`, and for a loaded
    /// list `_entries`, `_left_out` and `_age_min`.
    std::map<std::string, uint64_t> counters() const;

    /// Returns the lists that are cut, stale or whose last try failed, with the reason and never
    /// the URL, in at most kMaxMessageBytes. It is empty if all is well.
    std::string message() const;

  private:
    /// The download that is running.
    struct Running {
        uint64_t number = 0;                   ///< Names the staging file and the callback.
        std::string id;                        ///< The list it is for.
        std::string staging;                   ///< The file that the body goes to.
        uint64_t max_bytes = 0;                ///< The limit that the request was given.
        std::unique_ptr<HttpRequest> request;  ///< Destroying it cancels the request.
    };

    /// Loads the files of the lists in order, within the limits. At the first configuration the
    /// age of a file comes from its mtime, and an old file is deleted.
    void loadFiles(bool first);

    /// Deletes the files in the directory that no list expects and no download writes.
    void removeUnknownFiles() const;

    /// Looks the peer of @p flow up in the list at @p index, on the side of the device that is
    /// the source if @p outbound and the destination if not. A match is counted, and added to
    /// @p hits unless it has one for the device, list and direction already.
    void matchSide(size_t index, bool outbound, const FlowRecord& flow, std::vector<Hit>& hits);

    /// Cancels the running download and deletes its staging file.
    void cancel();

    /// Starts the download of the list at @p index, which fails when the directory cannot be
    /// made. Returns whether a request runs now.
    bool startDownload(size_t index);

    /// Handles the end of the download @p number.
    void onDownloaded(uint64_t number, HttpResult result);

    /// Records the end of the download of the list at @p index, which wrote the staging file
    /// @p staging if it succeeded, within the limit @p max_bytes that the request was given. A
    /// list is kept by renaming the file.
    void finish(size_t index, const std::string& staging, uint64_t max_bytes, HttpResult result);

    /// Makes the list at @p index due at once if it was refused for its size and may have more
    /// bytes now. A backoff and the wait of a rate limit stay.
    void retryRefused(size_t index);

    /// Tells whether the list at @p index is due at @p now.
    bool due(size_t index, Clock::MonotonicTime now) const;

    /// Returns the entries that the list at @p index may have: the limit less the others.
    size_t entryAllowance(size_t index) const;

    /// Returns the bytes that the file of the list at @p index may have: the limit less the files
    /// of the others.
    uint64_t byteAllowance(size_t index) const;

    const Clock& clock_;              ///< The time.
    HttpTransport& transport_;        ///< Sends the requests.
    std::string directory_;           ///< Where the files are.
    Limits limits_;                   ///< The limits that apply.
    bool configured_ = false;         ///< Whether configure() ran.
    std::vector<Entry> lists_;        ///< The lists in order.
    std::optional<Running> running_;  ///< The download that is running.
    uint64_t downloads_ = 0;          ///< The downloads started, for the staging files.
};

}  // namespace marmot::flows
