#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "flows/flow_record.h"
#include "flows/unirec.h"

namespace marmot::flows {

/// A group of flows that the reader thread hands to the main thread at once.
using FlowBatch = std::vector<FlowRecord>;

/// Reads flows from a libtrap interface on a thread of its own and queues them in batches.
///
/// The thread receives with a short timeout, decodes every record, and closes a batch after
/// kBatchRecords records or kBatchTime. The batches wait in a bounded queue, a batch that does
/// not fit is dropped and its records are counted. Every queued batch signals the event
/// descriptor, which the main loop watches. Nothing blocks the main thread but a short mutex.
///
/// The field table of libunirec is global and not thread safe. The thread is the only one that
/// defines fields, so the caller must not use libunirec while the reader exists, apart from the
/// check that it did before the reader started.
class FlowReader {
  public:
    /// How many records close a batch.
    static constexpr size_t kBatchRecords = 256;

    /// How long a batch may wait for more records after its first one.
    static constexpr std::chrono::milliseconds kBatchTime{100};

    /// How many batches wait in the queue.
    static constexpr size_t kMaxBatches = 16;

    /// How long one receive waits, which is also how long stopping may take.
    static constexpr std::chrono::milliseconds kReceiveTimeout{100};

    /// Opens the interface @p ifc_spec, such as `u:marmot-flows`, and starts the thread.
    ///
    /// A socket does not need a sender yet, the thread waits for one.
    static std::expected<std::unique_ptr<FlowReader>, std::string> create(
        std::string_view ifc_spec);

    FlowReader(const FlowReader&) = delete;
    FlowReader& operator=(const FlowReader&) = delete;

    /// Stops the thread, which takes at most kReceiveTimeout, and frees the queued batches.
    ~FlowReader();

    /// Returns the descriptor that becomes readable when a batch was queued.
    int eventFd() const { return event_fd_; }

    /// Resets the event descriptor.
    void clearEvent() const;

    /// Takes the oldest queued batch, or returns nullptr if there is none.
    std::unique_ptr<FlowBatch> take();

    /// Returns how many records were decoded.
    uint64_t records() const { return records_.load(std::memory_order_relaxed); }

    /// Returns how many decoded records were dropped because the queue was full.
    uint64_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

    /// Returns how many records could not be decoded.
    uint64_t malformed() const { return malformed_.load(std::memory_order_relaxed); }

    /// Returns why the reader cannot go on, or an empty string if it can.
    ///
    /// A format without a required field is reported until the next format change, any other
    /// error ends the thread.
    std::string error() const;

    /// Returns what the current format lacks, or an empty string if it lacks nothing.
    std::string note() const;

  private:
    /// Takes over the open @p reader and the event descriptor @p event_fd, and starts the thread.
    FlowReader(std::unique_ptr<TrapReader> reader, int event_fd);

    /// The loop of the thread.
    void run();

    /// Receives one record or waits for one, and adds it to the batch. Returns false at the end.
    bool receiveOne();

    /// Queues the batch if it is full or has waited long enough.
    void closeBatchIfDue();

    /// Sets up the layout for @p format, and records the error and the note.
    void setFormat(const std::string& format);

    /// Queues @p batch, or drops it if the queue is full, and empties it.
    void push(FlowBatch& batch);

    /// Sets the error text.
    void setError(std::string error);

    std::unique_ptr<TrapReader> reader_;  ///< The input, used by the thread only.
    int event_fd_;                        ///< Signals a queued batch, owned.
    std::atomic<bool> stop_{false};       ///< Asks the thread to end.
    std::atomic<uint64_t> records_{0};    ///< Decoded records.
    std::atomic<uint64_t> dropped_{0};    ///< Records of dropped batches.
    std::atomic<uint64_t> malformed_{0};  ///< Records that did not decode.
    std::optional<FlowLayout> layout_;    ///< The current format, used by the thread only.
    FlowBatch batch_;                     ///< The batch that is filled, used by the thread only.
    std::chrono::steady_clock::time_point batch_start_;  ///< When its first record came.

    mutable std::mutex mutex_;                      ///< Guards the queue and the texts.
    std::deque<std::unique_ptr<FlowBatch>> queue_;  ///< Batches for the main thread.
    std::string error_;                             ///< See error().
    std::string note_;                              ///< See note().

    std::thread thread_;  ///< Runs run(), started last and joined first.
};

}  // namespace marmot::flows
