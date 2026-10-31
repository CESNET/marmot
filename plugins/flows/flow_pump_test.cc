#include "flows/flow_pump.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "core/timer.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "flows/test_producer.h"
#include "openwrt/uloop.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/run_loop.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ManualClock;
using ::marmot::test::ManualTimerFactory;
using ::marmot::test::runFor;
using test::produce;
using test::Sample;
using test::ScopedDir;

using std::chrono::milliseconds;
using std::chrono::seconds;
using std::chrono::steady_clock;

/// How long the consumer of the flood test takes per record.
constexpr std::chrono::microseconds kCostPerRecord{50};

/// What a consumer saw.
struct Seen {
    size_t records = 0;  ///< Records in all slices.
    size_t largest = 0;  ///< The largest slice.
};

/// Returns @p count samples of a server that answers with SYN and ACK.
std::vector<Sample> serverSamples(size_t count) {
    std::vector<Sample> samples(count);
    for (Sample& sample : samples) {
        sample.src_port = 40000;
        sample.dst_port = 22;
        sample.syn_size = 60;
        sample.flags_rev = 0x12;
    }
    return samples;
}

/// Waits without running the loop until the reader decoded @p count records and queued them.
bool waitDecoded(const FlowReader& reader, uint64_t count) {
    const auto end = steady_clock::now() + seconds{5};
    while (reader.records() < count) {
        if (steady_clock::now() >= end) {
            return false;
        }
        std::this_thread::sleep_for(milliseconds{2});
    }
    // A full batch is queued right after its last record.
    std::this_thread::sleep_for(milliseconds{50});
    return true;
}

TEST_CASE("a turn of the loop passes at most 1024 records on and a timer does the rest", "[pump]") {
    const auto loop = Uloop::create().value();
    const ScopedDir dir;
    // Ten full batches, so that all of them are queued at once.
    constexpr size_t kTotal = 10 * FlowReader::kBatchRecords;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(kTotal)));
    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());
    // The batches wait in the queue, the loop does not run yet.
    REQUIRE(waitDecoded(**reader, kTotal));

    ManualClock clock;
    ManualTimerFactory timers(clock);
    Seen seen;
    auto pump = FlowPump::create(**reader, timers, [&seen](std::span<const FlowRecord> flows) {
        seen.records += flows.size();
        seen.largest = std::max(seen.largest, flows.size());
    });
    REQUIRE(pump.has_value());

    runFor(milliseconds{30});
    CHECK(seen.records == FlowPump::kBudget);
    CHECK(seen.largest <= FlowPump::kBudget);
    // The rest waits for the timer, which the loop of the test runs by hand.
    timers.advance(milliseconds{0});
    CHECK(seen.records == kTotal);
    CHECK(seen.largest <= FlowPump::kBudget);
}

TEST_CASE("a batch that was cut by the budget goes on where it stopped", "[pump]") {
    const auto loop = Uloop::create().value();
    const ScopedDir dir;
    constexpr size_t kTotal = 2 * FlowReader::kBatchRecords;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(kTotal)));
    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());
    REQUIRE(waitDecoded(**reader, kTotal));

    ManualClock clock;
    ManualTimerFactory timers(clock);
    Seen seen;
    constexpr size_t kBudget = 100;
    auto pump = FlowPump::create(
        **reader, timers,
        [&seen](std::span<const FlowRecord> flows) {
            seen.records += flows.size();
            seen.largest = std::max(seen.largest, flows.size());
        },
        kBudget);
    REQUIRE(pump.has_value());
    runFor(milliseconds{30});
    // The first batch holds 256 records, so the turn ended inside it.
    CHECK(seen.records == kBudget);
    timers.advance(milliseconds{0});
    CHECK(seen.records == kTotal);
    CHECK(seen.largest <= kBudget);
}

TEST_CASE("a flood of flows does not stop the timers of the loop", "[pump]") {
    const auto loop = Uloop::create().value();
    const ScopedDir dir;
    // A file that holds far more records than the loop can use in the time of the test.
    constexpr size_t kTotal = 100000;
    REQUIRE(produce("f:" + dir.file("flows.trap") + ":w", serverSamples(kTotal)));
    auto reader = FlowReader::create("f:" + dir.file("flows.trap"));
    REQUIRE(reader.has_value());

    // The consumer costs time per record. Without the budget one turn would go on for as long
    // as the reader brings records, and the timer below would not run in the meantime.
    UloopTimerFactory timers;
    Seen seen;
    auto pump = FlowPump::create(**reader, timers, [&seen](std::span<const FlowRecord> flows) {
        const auto end = steady_clock::now() + kCostPerRecord * flows.size();
        while (steady_clock::now() < end) {
        }
        seen.records += flows.size();
        seen.largest = std::max(seen.largest, flows.size());
    });
    REQUIRE(pump.has_value());

    // A timer that ticks every 10 ms, as the timers of the other modules do.
    steady_clock::time_point last = steady_clock::now();
    milliseconds longest{0};
    size_t ticks = 0;
    std::unique_ptr<Timer> tick;
    tick = timers.create([&] {
        const auto now = steady_clock::now();
        longest = std::max(longest, std::chrono::duration_cast<milliseconds>(now - last));
        last = now;
        ++ticks;
        tick->start(milliseconds{10});
    });
    tick->start(milliseconds{10});

    runFor(seconds{1});
    tick->stop();
    // A turn costs about 50 ms, so the timer ticks about once per turn. A turn without the
    // budget would go on for the whole second, the limits leave room for slow builds.
    CHECK(seen.records > 0);
    CHECK(seen.largest <= FlowPump::kBudget);
    CHECK(ticks >= 4);
    CHECK(longest < milliseconds{300});
    CHECK((*reader)->error().empty());
}

}  // namespace
}  // namespace marmot::flows
