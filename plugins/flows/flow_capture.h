#pragma once

#include <chrono>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "flows/flow_record.h"

namespace marmot::flows {

/// Reads all the flows of the libtrap interface @p ifc_spec, such as `f:<file>`, until the sender
/// ends the stream, and returns them in order. @p timeout is how long it waits for a record.
///
/// It is for tools and tests that read a file that ipfixprobe wrote. It returns why it stopped
/// when a record cannot be decoded or the interface fails, and the flows that came before are
/// lost then.
std::expected<std::vector<FlowRecord>, std::string> readFlows(std::string_view ifc_spec,
                                                              std::chrono::microseconds timeout);

}  // namespace marmot::flows
