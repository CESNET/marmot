#include "flows/flow_reader.h"

#include <signal.h>  // NOLINT(modernize-deprecated-headers): pthread_sigmask is not in <csignal>.
#include <sys/eventfd.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include "flows/flow_record.h"
#include "flows/unirec.h"

namespace marmot::flows {

std::expected<std::unique_ptr<FlowReader>, std::string> FlowReader::create(
    std::string_view ifc_spec) {
    auto reader = TrapReader::create(ifc_spec, kReceiveTimeout);
    if (!reader) {
        return std::unexpected(std::move(reader.error()));
    }
    const int event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (event_fd < 0) {
        return std::unexpected("cannot create an event descriptor");
    }
    return std::unique_ptr<FlowReader>(new FlowReader(std::move(*reader), event_fd));
}

FlowReader::FlowReader(std::unique_ptr<TrapReader> reader, int event_fd)
    : reader_(std::move(reader)), event_fd_(event_fd), thread_([this] { run(); }) {}

FlowReader::~FlowReader() {
    stop_ = true;
    thread_.join();
    close(event_fd_);
}

void FlowReader::clearEvent() const {
    uint64_t count = 0;
    // The descriptor is non-blocking, a failed read only means that it was clear already.
    const ssize_t got = read(event_fd_, &count, sizeof count);
    static_cast<void>(got);
}

std::unique_ptr<FlowBatch> FlowReader::take() {
    const std::scoped_lock lock(mutex_);
    if (queue_.empty()) {
        return nullptr;
    }
    auto batch = std::move(queue_.front());
    queue_.pop_front();
    return batch;
}

std::string FlowReader::error() const {
    const std::scoped_lock lock(mutex_);
    return error_;
}

std::string FlowReader::note() const {
    const std::scoped_lock lock(mutex_);
    return note_;
}

void FlowReader::setError(std::string error) {
    const std::scoped_lock lock(mutex_);
    error_ = std::move(error);
}

void FlowReader::setFormat(const std::string& format) {
    auto layout = FlowLayout::create(format);
    std::string error;
    std::string note;
    if (layout) {
        layout_ = std::move(*layout);
        for (const std::string_view field : layout_->missingOptional()) {
            note += note.empty() ? "format lacks " : ", ";
            note += field;
        }
    } else {
        // The records are skipped until a format comes that has what is required.
        layout_.reset();
        error = std::move(layout.error());
    }
    const std::scoped_lock lock(mutex_);
    error_ = std::move(error);
    note_ = std::move(note);
}

void FlowReader::push(FlowBatch& batch) {
    {
        const std::scoped_lock lock(mutex_);
        if (queue_.size() >= kMaxBatches) {
            dropped_.fetch_add(batch.size(), std::memory_order_relaxed);
            batch.clear();
            return;
        }
        queue_.push_back(std::make_unique<FlowBatch>(std::move(batch)));
    }
    batch.clear();
    batch.reserve(kBatchRecords);
    const uint64_t one = 1;
    const ssize_t put = write(event_fd_, &one, sizeof one);
    static_cast<void>(put);
}

void FlowReader::run() {
    // A signal that interrupts libtrap in the middle of a message makes it lose what it read, so
    // the signals of the process are left to the other threads. The faults stay.
    sigset_t all;  // NOLINT(misc-include-cleaner): <signal.h> declares it.
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    pthread_sigmask(SIG_BLOCK, &all, nullptr);
    batch_.reserve(kBatchRecords);
    while (!stop_ && receiveOne()) {
        closeBatchIfDue();
    }
    // What the main thread cannot be told about any more is not worth queueing at a stop.
    if (!batch_.empty() && !stop_) {
        push(batch_);
    }
}

bool FlowReader::receiveOne() {
    const Received got = reader_->recv();
    // The format comes with the first record, which may be the end marker.
    if (got.format) {
        setFormat(*got.format);
    }
    switch (got.status) {
        case Received::Status::kError:
            setError(got.error);
            return false;
        case Received::Status::kTerminated:
            setError("libtrap terminated");
            return false;
        case Received::Status::kEnd:
            // The sender may come back, but do not spin if the input answers at once.
            std::this_thread::sleep_for(kReceiveTimeout);
            return true;
        case Received::Status::kTimeout:
            return true;
        case Received::Status::kRecord:
            break;
    }
    if (!layout_) {
        return true;
    }
    auto flow = decodeFlow(*layout_, got.record);
    if (!flow) {
        malformed_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    if (batch_.empty()) {
        batch_start_ = std::chrono::steady_clock::now();
    }
    batch_.push_back(std::move(*flow));
    records_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void FlowReader::closeBatchIfDue() {
    if (!batch_.empty() && (batch_.size() >= kBatchRecords ||
                            std::chrono::steady_clock::now() - batch_start_ >= kBatchTime)) {
        push(batch_);
    }
}

}  // namespace marmot::flows
