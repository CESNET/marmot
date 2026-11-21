#include "flows/stats_reply.h"

#include <cstdint>
#include <string_view>
#include <vector>

#include "core/clock.h"
#include "flows/flow_stats.h"
#include "openwrt/blob.h"

namespace marmot::flows {

void addTotal(BlobBuilder& out, std::string_view key, const FlowStats::Total& total) {
    const auto table = out.openTable(key);
    out.addInt64("records", static_cast<int64_t>(total.records));
    out.addInt64("sent", static_cast<int64_t>(total.sent));
    out.addInt64("received", static_cast<int64_t>(total.received));
    out.addInt64("packets_sent", static_cast<int64_t>(total.packets_sent));
    out.addInt64("packets_received", static_cast<int64_t>(total.packets_received));
}

void addHours(BlobBuilder& out, const std::vector<FlowStats::HourSummary>& hours, TimePoint current,
              const Clock& clock) {
    out.addInt64("current", wallEpochSeconds(clock.toWall(FlowStats::hourStart(current))));
    const auto list = out.openArray("hours");
    for (const FlowStats::HourSummary& hour : hours) {
        const auto item = out.openTable("");
        out.addInt64("start", wallEpochSeconds(clock.toWall(hour.start)));
        addTotal(out, "inside", hour.inside);
        addTotal(out, "outside", hour.outside);
        if (hour.peers_min_estimate) {
            out.addInt64("peers_min_estimate", static_cast<int64_t>(*hour.peers_min_estimate));
        }
        if (hour.services_min_estimate) {
            out.addInt64("services_min_estimate",
                         static_cast<int64_t>(*hour.services_min_estimate));
        }
        {
            const auto peers = out.openArray("peers");
            for (const FlowStats::HourPeer& peer : hour.peers) {
                const auto row = out.openTable("");
                out.addString("ip", peer.row.key.toString());
                out.addString("location", peer.inside ? "inside" : "outside");
                addCounters(out, peer.row);
            }
        }
        {
            const auto services = out.openArray("services");
            for (const FlowStats::ServiceRow& service : hour.services) {
                addServiceRow(out, service);
            }
        }
        const auto open_ports = out.openArray("open_ports");
        for (const uint16_t port : hour.open_ports) {
            out.addInt64("", port);
        }
    }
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
