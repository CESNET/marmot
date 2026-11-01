#include "flows/flow_capture.h"

#include <chrono>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "flows/flow_record.h"
#include "flows/unirec.h"

namespace marmot::flows {

std::expected<std::vector<FlowRecord>, std::string> readFlows(std::string_view ifc_spec,
                                                              std::chrono::microseconds timeout) {
    auto reader = TrapReader::create(ifc_spec, timeout);
    if (!reader) {
        return std::unexpected(std::move(reader.error()));
    }
    std::vector<FlowRecord> flows;
    std::optional<FlowLayout> layout;
    for (;;) {
        const Received got = (*reader)->recv();
        if (got.status == Received::Status::kEnd) {
            return flows;
        }
        if (got.status != Received::Status::kRecord) {
            return std::unexpected("the interface stopped: " + got.error);
        }
        if (got.format) {
            auto created = FlowLayout::create(*got.format);
            if (!created) {
                return std::unexpected(std::move(created.error()));
            }
            layout = std::move(*created);
        }
        if (!layout) {
            return std::unexpected("a record came before its format");
        }
        const auto flow = decodeFlow(*layout, got.record);
        if (!flow) {
            return std::unexpected(std::string(flow.error()));
        }
        flows.push_back(*flow);
    }
}

}  // namespace marmot::flows
