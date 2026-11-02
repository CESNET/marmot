#include "snmp/poller.h"

#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "core/clock.h"
#include "core/inventory_types.h"
#include "core/timer.h"
#include "core/utf8.h"
#include "snmp/client.h"
#include "snmp/message.h"
#include "snmp/snapshot.h"
#include "snmp/targets.h"

namespace marmot::snmp {

std::unique_ptr<Poller> Poller::create(TimerFactory& timers, const Clock& clock,
                                       const Target& target, Done done, const PollTimes& times) {
    auto poller =
        std::unique_ptr<Poller>(new Poller(timers, clock, target, std::move(done), times));
    // A client that cannot be created is retried by the first poll.
    poller->resetClient();
    poller->timer_->start(Duration::zero());
    return poller;
}

Poller::Poller(TimerFactory& timers, const Clock& clock, Target target, Done done,
               const PollTimes& times)
    : timers_(timers),
      clock_(clock),
      target_(std::move(target)),
      done_(std::move(done)),
      times_(times) {
    timer_ = timers.create([this] { onTimer(); });
}

Poller::~Poller() = default;

void Poller::retarget(const Target& target) {
    target_ = target;
    polling_ = false;
    snapshot_ = Snapshot{};
    resetClient();
    timer_->start(Duration::zero());
}

ClientCounters Poller::counters() const {
    ClientCounters sum = dropped_;
    if (client_) {
        sum += client_->counters();
    }
    return sum;
}

void Poller::resetClient() {
    if (client_) {
        dropped_ = counters();
        client_.reset();
    }
    auto client = Client::create(timers_, target_.address, target_.port, target_.community,
                                 times_.request_timeout);
    if (client) {
        client_ = std::move(*client);
        client_error_.clear();
    } else {
        client_error_ = client.error();
    }
}

void Poller::onTimer() {
    if (!polling_) {
        startPoll();
        return;
    }
    // The poll is over its deadline. A fresh client forgets the request in flight.
    resetClient();
    finish(PollOutcome{
        .kind = PollKind::kDeadline, .result = {}, .message = "the poll took too long"});
}

void Poller::startPoll() {
    if (!client_) {
        resetClient();
    }
    if (!client_) {
        finish(PollOutcome{.kind = PollKind::kFailed, .result = {}, .message = client_error_});
        return;
    }
    polling_ = true;
    snapshot_ = Snapshot{};
    column_ = 0;
    timer_->start(times_.deadline);
    const auto started = client_->get(
        scalarOids(),
        [this](std::expected<std::vector<VarBind>, Error> reply) { onScalars(std::move(reply)); });
    if (!started) {
        finish(PollOutcome{.kind = PollKind::kFailed, .result = {}, .message = started.error()});
    }
}

void Poller::onScalars(std::expected<std::vector<VarBind>, Error> reply) {
    if (!reply) {
        fail(reply.error());
        return;
    }
    snapshot_.scalars = std::move(*reply);
    snapshot_.uptime_at = clock_.monotonicNow();
    nextColumn();
}

bool Poller::skipped(Column column) const {
    const auto has = [this](Column other) {
        return !snapshot_.rows[static_cast<size_t>(other)].empty();
    };
    switch (column) {
        // A status is read for the FDB that has ports, if the ports could be read.
        case Column::kFdbQBridgeStatus:
            return !has(Column::kFdbQBridge) || snapshot_.fdb_failed || snapshot_.fdb_capped;
        case Column::kFdbBridgeStatus:
            return !has(Column::kFdbBridge) || snapshot_.fdb_failed || snapshot_.fdb_capped;
        // The BRIDGE-MIB table is the fallback of the Q-BRIDGE one.
        case Column::kFdbBridge:
            return has(Column::kFdbQBridge) || snapshot_.fdb_failed || snapshot_.fdb_capped;
        default:
            return false;
    }
}

void Poller::nextColumn() {
    while (column_ < kColumnCount && skipped(columnInfos()[column_].column)) {
        ++column_;
    }
    if (column_ == kColumnCount) {
        PollOutcome outcome{.kind = PollKind::kOk, .result = buildResult(snapshot_), .message = {}};
        finish(std::move(outcome));
        return;
    }
    const Column column = columnInfos()[column_].column;
    const auto started = client_->walk(columnOid(column), kMaxRows,
                                       [this, column](std::expected<WalkResult, Error> reply) {
                                           onWalk(column, std::move(reply));
                                       });
    if (!started) {
        finish(PollOutcome{.kind = PollKind::kFailed, .result = {}, .message = started.error()});
    }
}

void Poller::onWalk(Column column, std::expected<WalkResult, Error> reply) {
    const ColumnInfo& info = columnInfos()[column_];
    const bool fdb = column == Column::kFdbQBridge || column == Column::kFdbBridge ||
                     column == Column::kFdbQBridgeStatus || column == Column::kFdbBridgeStatus;
    if (!reply) {
        if (reply.error().kind == ErrorKind::kTimeout || info.required) {
            fail(reply.error());
            return;
        }
        snapshot_.warnings.push_back(std::string(info.name) + " failed: " + reply.error().message);
        snapshot_.fdb_failed = snapshot_.fdb_failed || fdb;
    } else {
        // Texts of the network are cut where they come in, so that a poll stays small.
        for (VarBind& row : reply->rows) {
            if (row.value.type == ValueType::kOctetString) {
                row.value.bytes = cutUtf8(row.value.bytes, kMaxTextBytes);
            }
        }
        snapshot_.rows[static_cast<size_t>(column)] = std::move(reply->rows);
        if (reply->capped) {
            snapshot_.warnings.push_back(std::string(info.name) + " has more than " +
                                         std::to_string(kMaxRows) + " rows");
            snapshot_.fdb_capped = snapshot_.fdb_capped || fdb;
        }
    }
    ++column_;
    nextColumn();
}

void Poller::fail(const Error& error) {
    finish(PollOutcome{
        .kind = error.kind == ErrorKind::kTimeout ? PollKind::kUnreachable : PollKind::kFailed,
        .result = {},
        .message = error.message});
}

void Poller::finish(PollOutcome outcome) {
    polling_ = false;
    snapshot_ = Snapshot{};
    timer_->start(std::chrono::duration_cast<Duration>(target_.interval));
    done_(std::move(outcome));
}

}  // namespace marmot::snmp
