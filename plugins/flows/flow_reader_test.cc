// Reads flows with FlowReader from files and sockets that libtrap writes.

#include "flows/flow_reader.h"

#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "flows/test_producer.h"

namespace marmot::flows {
namespace {

using test::produce;
using test::Sample;
using test::ScopedDir;
using test::ScopedSocketDir;
using test::SocketProducer;

using std::chrono::milliseconds;
using std::chrono::seconds;
using std::chrono::steady_clock;

/// Waits until @p done holds or five seconds passed, and returns whether it holds.
bool waitFor(const std::function<bool()>& done) {
    const auto end = steady_clock::now() + seconds{5};
    while (!done()) {
        if (steady_clock::now() >= end) {
            return false;
        }
        std::this_thread::sleep_for(milliseconds{2});
    }
    return true;
}

/// Returns @p count samples of a server that answers with SYN and ACK.
std::vector<Sample> serverSamples(size_t count) {
    std::vector<Sample> samples(count);
    for (Sample& sample : samples) {
        sample.src_port = 40000;
        sample.dst_port = 22;
        sample.syn_size = 60;
        sample.flags_rev = 0x12;
        sample.idp_rev = "SSH-2.0-test\r\n";
    }
    return samples;
}

using test::kPlainBytes;
using test::kPlainFormat;
using test::produceRaw;

TEST_CASE("records are queued in batches of at most 256", "[reader]") {
    const ScopedDir dir;
    const std::string file = dir.file("flows.trap");
    REQUIRE(produce("f:" + file + ":w", serverSamples(600)));

    auto reader = FlowReader::create("f:" + file);
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return (*reader)->records() == 600; }));
    // The last batch is closed by the time, it does not have to be full.
    size_t total = 0;
    size_t batches = 0;
    REQUIRE(waitFor([&] {
        while (auto batch = (*reader)->take()) {
            CHECK_FALSE(batch->empty());
            CHECK(batch->size() <= FlowReader::kBatchRecords);
            CHECK((*batch)[0].server_banner == "SSH-2.0-test");
            total += batch->size();
            ++batches;
        }
        return total == 600;
    }));
    CHECK(batches >= 3);
    CHECK((*reader)->dropped() == 0);
    CHECK((*reader)->malformed() == 0);
    CHECK((*reader)->error().empty());
    CHECK((*reader)->note().empty());
}

TEST_CASE("every queued batch signals the event descriptor", "[reader]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(300)));
    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());
    const int fd = (*reader)->eventFd();
    REQUIRE(waitFor([&] { return (*reader)->records() == 300; }));
    // The batch of 256 went out as soon as it was full.
    uint64_t count = 0;
    REQUIRE(waitFor([&] { return read(fd, &count, sizeof count) == sizeof count; }));
    CHECK(count >= 1);
    (*reader)->clearEvent();
    CHECK(read(fd, &count, sizeof count) < 0);
}

TEST_CASE("a batch that does not fit the full queue is dropped and counted", "[reader]") {
    const ScopedDir dir;
    constexpr size_t kTotal = (FlowReader::kMaxBatches + 4) * FlowReader::kBatchRecords;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(kTotal)));

    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return (*reader)->records() == kTotal; }));
    // The reader may close a batch early if it is slow, so only the sums are exact.
    REQUIRE(waitFor([&] { return (*reader)->dropped() > 0; }));
    size_t queued = 0;
    size_t batches = 0;
    while (auto batch = (*reader)->take()) {
        queued += batch->size();
        ++batches;
    }
    CHECK(batches <= FlowReader::kMaxBatches);
    CHECK(queued + (*reader)->dropped() <= kTotal);
    // The partial batch at the end may still be waiting for its time.
    CHECK(queued + (*reader)->dropped() + FlowReader::kBatchRecords >= kTotal);
}

TEST_CASE("destroying the reader frees the queued batches", "[reader]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(1000)));
    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return (*reader)->records() == 1000; }));
    reader->reset();
}

TEST_CASE("a reader that waits on an empty socket stops at once", "[reader]") {
    const ScopedDir dir;
    const ScopedSocketDir socket_dir(dir.file(""));
    auto reader = FlowReader::create("u:marmot-flows-test");
    REQUIRE(reader.has_value());
    std::this_thread::sleep_for(milliseconds{50});
    const auto begin = steady_clock::now();
    reader->reset();
    CHECK(steady_clock::now() - begin < milliseconds{500});
}

TEST_CASE("a reader that started before the producer receives its records", "[reader]") {
    const ScopedDir dir;
    const ScopedSocketDir socket_dir(dir.file(""));
    const auto bytes = test::recordBytes(serverSamples(1)[0]);
    auto reader = FlowReader::create("u:marmot-flows-test");
    REQUIRE(reader.has_value());
    std::this_thread::sleep_for(milliseconds{150});
    const SocketProducer producer("u:marmot-flows-test", bytes, milliseconds{0});
    REQUIRE(waitFor([&] { return (*reader)->records() >= 10; }));
    CHECK((*reader)->error().empty());
}

TEST_CASE("a reader goes on when the producer restarts", "[reader]") {
    const ScopedDir dir;
    const ScopedSocketDir socket_dir(dir.file(""));
    const auto bytes = test::recordBytes(serverSamples(1)[0]);
    auto reader = FlowReader::create("u:marmot-flows-test");
    REQUIRE(reader.has_value());
    auto producer = std::make_unique<SocketProducer>("u:marmot-flows-test", bytes, milliseconds{0});
    REQUIRE(waitFor([&] { return (*reader)->records() >= 10; }));
    // The process dies, which closes the connection of the reader.
    producer.reset();
    const uint64_t before = (*reader)->records();
    producer = std::make_unique<SocketProducer>("u:marmot-flows-test", bytes, milliseconds{0});
    REQUIRE(waitFor([&] { return (*reader)->records() >= before + 10; }));
    CHECK((*reader)->error().empty());
}

TEST_CASE("a format without a required field is an error until the next format", "[reader]") {
    const ScopedDir dir;
    REQUIRE(produceRaw("f:" + dir.file("bad.trap") + ":w", "uint16 SRC_PORT", 3, 2, false));
    auto reader = FlowReader::create("f:" + dir.file("bad.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return !(*reader)->error().empty(); }));
    CHECK((*reader)->error().find("missing") != std::string::npos);
    // The records are skipped, they are neither decoded nor malformed.
    CHECK((*reader)->records() == 0);
    CHECK((*reader)->malformed() == 0);
}

TEST_CASE("missing optional fields are a note and the records still count", "[reader]") {
    const ScopedDir dir;
    REQUIRE(produceRaw("f:" + dir.file("plain.trap") + ":w", kPlainFormat, 2, kPlainBytes, false));
    auto reader = FlowReader::create("f:" + dir.file("plain.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return (*reader)->records() == 2; }));
    CHECK((*reader)->error().empty());
    CHECK((*reader)->note().find("TCP_SYN_SIZE") != std::string::npos);
    CHECK((*reader)->note().find("DNSSD_RESPONSES") != std::string::npos);
    CHECK((*reader)->note().find("IDP_CONTENT") != std::string::npos);
}

TEST_CASE("a format that comes with the end marker is kept", "[reader]") {
    const ScopedDir dir;
    REQUIRE(produceRaw("f:" + dir.file("end.trap") + ":w", kPlainFormat, 0, 0, true));
    auto reader = FlowReader::create("f:" + dir.file("end.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return !(*reader)->note().empty(); }));
    CHECK((*reader)->error().empty());
}

TEST_CASE("a record that is too short is malformed", "[reader]") {
    const ScopedDir dir;
    REQUIRE(
        produceRaw("f:" + dir.file("short.trap") + ":w", kPlainFormat, 4, kPlainBytes - 1, false));
    auto reader = FlowReader::create("f:" + dir.file("short.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitFor([&] { return (*reader)->malformed() == 4; }));
    CHECK((*reader)->records() == 0);
}

TEST_CASE("an input that cannot be opened is an error", "[reader]") {
    const ScopedDir dir;
    CHECK_FALSE(FlowReader::create("f:" + dir.file("none.trap")).has_value());
}

}  // namespace
}  // namespace marmot::flows
