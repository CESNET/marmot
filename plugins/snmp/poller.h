#pragma once

#include <chrono>
#include <expected>
#include <functional>
#include <memory>
#include <string>

#include "core/clock.h"
#include "core/timer.h"
#include "snmp/client.h"
#include "snmp/snapshot.h"
#include "snmp/targets.h"

namespace marmot::snmp {

/// The time a poll may take before it is dropped, by default.
inline constexpr Duration kPollDeadline = std::chrono::seconds{30};

/// The times of a poller, parameters of the tests.
struct PollTimes {
    Duration request_timeout = kRequestTimeout;  ///< How long a request waits for a reply.
    Duration deadline = kPollDeadline;           ///< How long a whole poll may take.
};

/// How a poll ended.
enum class PollKind : uint8_t {
    kOk,           ///< The switch answered, `result` holds what it said.
    kUnreachable,  ///< A request used all its tries without a valid reply.
    kFailed,       ///< The switch answered, but the poll did not work, see `message`.
    kDeadline,     ///< The poll took longer than the deadline, nothing is reported.
};

/// The end of a poll.
struct PollOutcome {
    PollKind kind = PollKind::kFailed;  ///< How it ended.
    PollResult result;                  ///< The data, only after kOk.
    std::string message;                ///< Why it did not work, empty after kOk.
};

/// Polls one switch again and again.
///
/// A poll is a Get of sysName, sysUpTime and the bridge address, and then a walk of each column
/// of columnInfos() (the BRIDGE-MIB FDB only if the Q-BRIDGE one has no rows), one request at a
/// time. A column that the switch does not have gives an empty walk. A request that gets no
/// answer is a poll that ends as kUnreachable. Any other failure of a required column is a poll
/// that ends as kFailed, and one of an optional column only a warning of the result (a failed
/// FDB makes the FDB unusable). The next poll starts the interval of the target after the end of
/// the previous one, and the first one at once. A poll that takes longer than the deadline is
/// dropped together with its client, which starts over.
///
/// The callback gets every end, and must not destroy the poller. The Uloop must exist while the
/// poller does.
class Poller {
  public:
    /// What the poller tells at the end of a poll.
    using Done = std::move_only_function<void(PollOutcome)>;

    /// Creates the poller of @p target, which starts to poll at once on the main loop.
    ///
    /// A socket that cannot be set up is not an error here: the poll that needs it ends as kFailed
    /// with the reason, and the next poll tries again. @p clock tells when the switch told its
    /// uptime.
    static std::unique_ptr<Poller> create(TimerFactory& timers, const Clock& clock,
                                          const Target& target, Done done,
                                          const PollTimes& times = {});

    Poller(const Poller&) = delete;
    Poller& operator=(const Poller&) = delete;

    /// Cancels the poll in flight without calling the callback.
    ~Poller();

    /// Polls @p target from now on: drops the poll in flight and starts a new one at once.
    void retarget(const Target& target);

    /// Returns what the clients of the poller did, those that were dropped included.
    ClientCounters counters() const;

  private:
    /// Takes the state, create() adds the client.
    Poller(TimerFactory& timers, const Clock& clock, Target target, Done done,
           const PollTimes& times);

    /// Replaces the client by a new one for the target, and keeps the counts of the old one. If
    /// the socket cannot be set up there is no client and client_error_ tells why.
    void resetClient();

    /// Called by the timer: starts a poll, or drops the one that is over its deadline.
    void onTimer();

    /// Starts a poll.
    void startPoll();

    /// Handles the reply to the first request.
    void onScalars(std::expected<std::vector<VarBind>, Error> reply);

    /// Tells whether the walk of @p column is left out, by what the poll has read so far.
    bool skipped(Column column) const;

    /// Starts the walk of the next column, or completes the poll when there is none.
    void nextColumn();

    /// Handles the end of the walk of @p column.
    void onWalk(Column column, std::expected<WalkResult, Error> reply);

    /// Ends the poll with @p outcome and arms the timer for the next one.
    void finish(PollOutcome outcome);

    /// Ends the poll because of the error @p error.
    void fail(const Error& error);

    TimerFactory& timers_;            ///< Makes the clients.
    const Clock& clock_;              ///< Tells when the uptime arrived.
    Target target_;                   ///< The switch.
    Done done_;                       ///< Told about every end.
    PollTimes times_;                 ///< The timeouts.
    ClientCounters dropped_;          ///< The counters of clients that are gone.
    std::string client_error_;        ///< Why there is no client, empty if there is one.
    std::unique_ptr<Client> client_;  ///< Null if it could not be created.
    std::unique_ptr<Timer> timer_;    ///< The deadline of a poll, else the start of the next.
    bool polling_ = false;            ///< Whether a poll is in flight.
    Snapshot snapshot_;               ///< What the poll in flight has read.
    size_t column_ = 0;               ///< The index in columnInfos() of the walk in flight.
};

}  // namespace marmot::snmp
