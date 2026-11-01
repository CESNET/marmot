#include "flows/stats_reply.h"

#include <cstdint>
#include <string_view>

#include "core/clock.h"
#include "flows/flow_stats.h"
#include "openwrt/blob.h"

namespace marmot::flows {

void addTotal(BlobBuilder& out, std::string_view key, const FlowStats::Total& total) {
    const auto table = out.openTable(key);
    out.addInt64("records", static_cast<int64_t>(total.records));
    out.addInt64("sent", static_cast<int64_t>(total.sent));
    out.addInt64("received", static_cast<int64_t>(total.received));
}

void addStatsSummary(BlobBuilder& out, const FlowStats::Summary& summary, const Clock& clock) {
    const auto stats = out.openTable("stats");
    out.addInt64("since", wallEpochSeconds(clock.toWall(summary.since)));
    addTotal(out, "inside", summary.inside);
    addTotal(out, "outside", summary.outside);
    {
        const auto peers = out.openArray("peers");
        for (const FlowStats::PeerSummary& peer : summary.peers) {
            addPeerRow(out, peer.row, peer.names);
        }
    }
    const auto services = out.openArray("services");
    for (const FlowStats::ServiceRow& service : summary.services) {
        addServiceRow(out, service);
    }
}

}  // namespace marmot::flows
