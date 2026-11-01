// Writes records with libtrap the way ipfixprobe does and reads them back through TrapReader.

#include <chrono>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "flows/flow_record.h"
#include "flows/test_producer.h"
#include "flows/unirec.h"

namespace marmot::flows {
namespace {

using test::produce;
using test::Sample;
using test::ScopedDir;
using test::ScopedSocketDir;

/// Returns three samples with odd lengths, which put the headers and the data of the variable
/// length fields at odd offsets.
std::vector<Sample> threeSamples() {
    std::vector<Sample> samples(3);
    samples[0] = {.src = {10, 0, 0, 1},
                  .dst = {10, 0, 0, 99},
                  .src_port = 40001,
                  .dst_port = 22,
                  .protocol = 6,
                  .flags_rev = 0x12,
                  .syn_size = 60,
                  .tls_sni = "",
                  .http_agent = "",
                  .queries = "",
                  .responses = "",
                  .idp = "x",
                  .idp_rev = "SSH-2.0-OpenSSH_9.6\r\n"};
    samples[1] = {.src = {10, 0, 0, 2},
                  .dst = {224, 0, 0, 251},
                  .src_port = 5353,
                  .dst_port = 5353,
                  .protocol = 17,
                  .flags_rev = 0,
                  .syn_size = 0,
                  .tls_sni = "",
                  .http_agent = "",
                  .queries = "q",
                  .responses = "a._x._tcp.local;80;host-one.local;;;b;-1;;;;",
                  .idp = "",
                  .idp_rev = ""};
    samples[2] = {.src = {10, 0, 0, 3},
                  .dst = {10, 0, 0, 99},
                  .src_port = 50000,
                  .dst_port = 22,
                  .protocol = 6,
                  .flags_rev = 0x12,
                  .syn_size = 60,
                  .tls_sni = "",
                  .http_agent = "",
                  .queries = "abc",
                  .responses = "z",
                  .idp = "12345",
                  .idp_rev = "SSH-1.99-x\n"};
    return samples;
}

/// Reads and decodes every record of the file @p file, and counts the formats in @p formats.
std::vector<FlowRecord> readAll(const std::string& file, size_t& formats) {
    auto reader = TrapReader::create("f:" + file, std::chrono::milliseconds{200});
    REQUIRE(reader.has_value());
    std::vector<FlowRecord> flows;
    std::vector<FlowLayout> layouts;
    formats = 0;
    for (;;) {
        const Received got = (*reader)->recv();
        if (got.status == Received::Status::kEnd) {
            break;
        }
        REQUIRE(got.status == Received::Status::kRecord);
        if (got.format) {
            auto layout = FlowLayout::create(*got.format);
            REQUIRE(layout.has_value());
            layouts.clear();
            layouts.push_back(std::move(*layout));
            ++formats;
        }
        REQUIRE(layouts.size() == 1);
        const auto flow = decodeFlow(layouts[0], got.record);
        REQUIRE(flow.has_value());
        flows.push_back(*flow);
    }
    return flows;
}

TEST_CASE("records written by libtrap are read and decoded", "[trap]") {
    const ScopedDir dir;
    const std::string file = dir.file("flows.trap");
    REQUIRE(produce("f:" + file + ":w", threeSamples()));

    size_t formats = 0;
    const std::vector<FlowRecord> flows = readAll(file, formats);
    // The format came once, with the first record.
    CHECK(formats == 1);
    REQUIRE(flows.size() == 3);

    CHECK(flows[0].src_ip.toString() == "10.0.0.1");
    CHECK(flows[0].dst_ip.toString() == "10.0.0.99");
    CHECK(flows[0].src_mac.toString() == "02:00:00:00:00:01");
    CHECK(flows[0].src_port == 40001);
    CHECK(flows[0].dst_port == 22);
    CHECK(flows[0].protocol == 6);
    CHECK(flows[0].tcp_syn_size == 60);
    CHECK(flows[0].tcp_flags_rev == 0x12);
    CHECK(flows[0].server_banner == "SSH-2.0-OpenSSH_9.6");
    CHECK(flows[0].mdns_names.empty());

    CHECK(flows[1].src_ip.toString() == "10.0.0.2");
    CHECK(flows[1].dst_ip.toString() == "224.0.0.251");
    CHECK(flows[1].protocol == 17);
    CHECK(flows[1].mdns_names == std::vector<std::string>{"host-one"});
    CHECK(flows[1].server_banner.empty());

    CHECK(flows[2].src_ip.toString() == "10.0.0.3");
    CHECK(flows[2].server_banner == "SSH-1.99-x");
    CHECK(flows[2].mdns_names.empty());
}

TEST_CASE("a record of one byte ends the stream", "[trap]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("end.trap") + ":w", std::vector<Sample>(2), true));
    auto reader = TrapReader::create("f:" + dir.file("end.trap"), std::chrono::milliseconds{50});
    REQUIRE(reader.has_value());
    CHECK((*reader)->recv().status == Received::Status::kRecord);
    CHECK((*reader)->recv().status == Received::Status::kRecord);
    CHECK((*reader)->recv().status == Received::Status::kEnd);
}

TEST_CASE("a file without a format is an error", "[trap]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("empty.trap") + ":w", {}));
    auto reader = TrapReader::create("f:" + dir.file("empty.trap"), std::chrono::milliseconds{50});
    REQUIRE(reader.has_value());
    const Received got = (*reader)->recv();
    CHECK(got.status == Received::Status::kError);
    CHECK_FALSE(got.error.empty());
}

TEST_CASE("a socket without a sender times out", "[trap]") {
    const ScopedDir dir;
    const ScopedSocketDir socket_dir(dir.file(""));
    auto reader = TrapReader::create("u:marmot-flows-test", std::chrono::milliseconds{20});
    REQUIRE(reader.has_value());
    CHECK((*reader)->recv().status == Received::Status::kTimeout);
    reader->reset();
}

}  // namespace
}  // namespace marmot::flows
