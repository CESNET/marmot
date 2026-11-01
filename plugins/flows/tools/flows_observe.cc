// Prints what the observers of the flows module make of a capture, to evaluate the rules on
// labelled captures. It is built with the host tests only and is not installed.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "flows/flow_capture.h"
#include "flows/flow_record.h"
#include "flows/os_observers.h"
#include "flows/unirec.h"

namespace marmot::flows {
namespace {

constexpr std::string_view kUsage =
    "usage: flows_observe <libtrap interface or file of flows>\n"
    "\n"
    "Prints one JSON object per line: the labels of each source (tcp, http, ssh) that the\n"
    "observers of the flows module give to a device, with their counts and the number of\n"
    "observations that matched no label, and the models that a device announced over DNS-SD.\n"
    "The rules and the device that is observed are those of enrichInventory(). There is no\n"
    "Inventory here, so the check that a device owns its address is not made.\n";

/// What one source observed about one device.
struct Counts {
    std::map<std::string, size_t> labels;  ///< The matches by label.
    size_t unmatched = 0;                  ///< The observations that matched no label.
};

/// Returns @p text as a JSON string.
std::string jsonString(std::string_view text) {
    std::string out = "\"";
    for (const char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
        }
        // The texts of a flow are printable ASCII, so no other character needs an escape.
        out += c;
    }
    return out + "\"";
}

/// The observations of the devices, by MAC address and source.
using Observations = std::map<std::pair<std::string, std::string>, Counts>;

/// Counts one observation for @p mac and @p source, with @p label or without.
void observe(Observations& found, const MacAddr& mac, std::string_view source,
             std::optional<std::string_view> label) {
    Counts& counts = found[{mac.toString(), std::string(source)}];
    if (label) {
        ++counts.labels[std::string(*label)];
    } else {
        ++counts.unmatched;
    }
}

/// The models of the devices, by MAC address.
using Models = std::map<std::string, std::vector<MdnsText>>;

/// Collects what the observers of enrichInventory() make of @p flows.
void collect(const std::vector<FlowRecord>& flows, Observations& found, Models& models) {
    for (const FlowRecord& flow : flows) {
        if (isTcpSynObservation(flow)) {
            observe(found, flow.src_mac, "tcp", tcpSynLabel(flow));
        }
        if (!flow.http_agent.empty()) {
            observe(found, flow.src_mac, "http", httpAgentLabel(flow.http_agent));
        }
        if (!flow.server_banner.empty()) {
            observe(found, flow.dst_mac, "ssh", sshBannerLabel(flow.server_banner));
        }
        for (const MdnsText& text : flow.mdns_texts) {
            std::vector<MdnsText>& list = models[flow.src_mac.toString()];
            if (std::ranges::find(list, text) == list.end()) {
                list.push_back(text);
            }
        }
    }
}

/// Prints the line of the observations of one source of one device.
void printObservation(const std::pair<std::string, std::string>& key, const Counts& counts) {
    std::string labels;
    for (const auto& [label, count] : counts.labels) {
        labels += std::format("{}{}: {}", labels.empty() ? "" : ", ", jsonString(label), count);
    }
    std::fputs(std::format("{{\"mac\": {}, \"source\": {}, \"labels\": {{{}}}, "
                           "\"unmatched\": {}}}\n",
                           jsonString(key.first), jsonString(key.second), labels, counts.unmatched)
                   .c_str(),
               stdout);
}

/// Prints the line of the models of one device.
void printModels(const std::string& mac, const std::vector<MdnsText>& list) {
    std::string items;
    for (const MdnsText& text : list) {
        items +=
            std::format(R"({}{{"service": {}, "key": {}, "text": {}}})", items.empty() ? "" : ", ",
                        jsonString(text.service), jsonString(text.key), jsonString(text.value));
    }
    std::fputs(std::format("{{\"mac\": {}, \"models\": [{}]}}\n", jsonString(mac), items).c_str(),
               stdout);
}

/// Reads the flows of @p input, a libtrap interface or a file, and prints what the observers make
/// of them. Returns the exit code of the tool.
int run(std::string_view input) {
    const std::string spec = input.contains(':') ? std::string(input) : "f:" + std::string(input);
    const auto flows = readFlows(spec, std::chrono::milliseconds{200});
    if (!flows) {
        std::fputs(std::format("flows_observe: {}\n", flows.error()).c_str(), stderr);
        return 1;
    }
    Observations found;
    Models models;
    collect(*flows, found, models);
    for (const auto& [key, counts] : found) {
        printObservation(key, counts);
    }
    for (const auto& [mac, list] : models) {
        printModels(mac, list);
    }
    return 0;
}

}  // namespace
}  // namespace marmot::flows

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fputs(std::string(marmot::flows::kUsage).c_str(), stderr);
        return 2;
    }
    const int status = marmot::flows::run(argv[1]);
    marmot::flows::releaseUnirecTable();
    return status;
}
