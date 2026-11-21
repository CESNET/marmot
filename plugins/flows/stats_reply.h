#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/clock.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "openwrt/blob.h"

namespace marmot::flows {

/// Adds the table @p key with the totals @p total: `{"records", "sent", "received",
/// "packets_sent", "packets_received"}`.
void addTotal(BlobBuilder& out, std::string_view key, const FlowStats::Total& total);

/// Adds the counters of @p row, which are the same for a peer and a service: `estimate`, `error`,
/// `sent`, `received` and `records`.
/// @tparam Row A Counted with any key and record counter.
template <typename Row>
void addCounters(BlobBuilder& out, const Row& row) {
    out.addInt64("estimate", static_cast<int64_t>(row.estimate()));
    out.addInt64("error", static_cast<int64_t>(row.error));
    out.addInt64("sent", static_cast<int64_t>(row.sent));
    out.addInt64("received", static_cast<int64_t>(row.received));
    out.addInt64("records", static_cast<int64_t>(row.records));
}

/// Adds a table with the peer @p row to the array that is being built: `{"ip", "names"}` and the
/// counters (see addCounters()). @p names are the server names, latest first.
/// @tparam Row A Counted with an IpAddr as key.
template <typename Row>
void addPeerRow(BlobBuilder& out, const Row& row, std::span<const std::string> names) {
    const auto item = out.openTable("");
    out.addString("ip", row.key.toString());
    {
        const auto array = out.openArray("names");
        for (const std::string& name : names) {
            out.addString("", name);
        }
    }
    addCounters(out, row);
}

/// Adds a table with the service @p row to the array that is being built: `{"protocol", "port"}`
/// and the counters (see addCounters()).
/// @tparam Row A Counted with a ServiceKey as key.
template <typename Row>
void addServiceRow(BlobBuilder& out, const Row& row) {
    const auto item = out.openTable("");
    out.addString("protocol", row.key.protocol == kTcp ? "tcp" : "udp");
    out.addInt64("port", row.key.port);
    addCounters(out, row);
}

/// Adds `current`, the start of the hour that @p current is in, and the array `hours` with
/// @p hours, the newest first, which need not include it. An hour is `{"start", "inside",
/// "outside", "peers", "services", "open_ports"}`, where a peer is `{"ip", "location"}` (`inside`
/// or `outside`) and the counters (see addCounters()), a service is as in addServiceRow() and
/// `open_ports` are the TCP port numbers. The members
/// `peers_min_estimate` and `services_min_estimate` are there only when the table of the hour is
/// full: a key that is missing from the hour had at most that.
///
/// The times `current` and `start` are epoch seconds, converted with @p clock.
void addHours(BlobBuilder& out, const std::vector<FlowStats::HourSummary>& hours, TimePoint current,
              const Clock& clock);

/// Adds the table `stats` with @p summary: `{"since", "inside", "outside", "peers", "services"}`.
///
/// The time `since` is epoch seconds, converted with @p clock.
void addStatsSummary(BlobBuilder& out, const FlowStats::Summary& summary, const Clock& clock);

}  // namespace marmot::flows
