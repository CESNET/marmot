#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/timer.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot {
class UloopFd;
}  // namespace marmot

namespace marmot::snmp {

class UdpSocket;

/// How long a request waits for a reply before it is sent again, by default.
inline constexpr Duration kRequestTimeout = std::chrono::seconds{2};

/// How many times a request is sent before it ends as a timeout.
inline constexpr int kMaxTries = 3;

/// How many rows a walk asks for in one GetBulk, at most.
inline constexpr int32_t kBulkRepetitions = 20;

/// Why a request failed.
enum class ErrorKind : uint8_t {
    kTimeout,  ///< No valid reply came in any of the tries, the only sign that a switch is gone.
    kFailure,  ///< A reply came, but the request did not succeed.
};

/// The reason why a request failed.
struct Error {
    ErrorKind kind = ErrorKind::kFailure;  ///< Tells a silent switch from a reply that is no good.
    std::string message;                   ///< Plain text for the status of the module.
};

/// The rows of a walk.
struct WalkResult {
    std::vector<VarBind> rows;  ///< The rows in the column, in the order of the agent.
    bool capped = false;        ///< Whether the column has more rows than the cap.
};

/// Receives the varbinds of a get, in the order of the request.
using GetCallback = std::move_only_function<void(std::expected<std::vector<VarBind>, Error>)>;

/// Receives the rows of a walk.
using WalkCallback = std::move_only_function<void(std::expected<WalkResult, Error>)>;

/// What a client did, for the status of the module.
struct ClientCounters {
    uint64_t requests = 0;         ///< Datagrams sent, a retry counts again.
    uint64_t timeouts = 0;         ///< Requests that used all their tries without a valid reply.
    uint64_t dropped_replies = 0;  ///< Datagrams that were not the reply to the request in flight.
    uint64_t socket_errors = 0;    ///< Errors of send() and recv(), such as a refused connection.

    /// Adds the counts of @p other.
    ClientCounters& operator+=(const ClientCounters& other) {
        requests += other.requests;
        timeouts += other.timeouts;
        dropped_replies += other.dropped_replies;
        socket_errors += other.socket_errors;
        return *this;
    }
};

/// An SNMPv2c client of one switch, over a connected UDP socket.
///
/// One request is in flight at a time, which is also the rate limit towards the switch: starting
/// another one while a request runs is a contract violation. A request is sent up to kMaxTries
/// times with the same request id, and each wait is the timeout of the client. A datagram with
/// another request id or one that does not decode is dropped and counted, and the wait goes on.
/// A socket error is counted and otherwise treated like a lost datagram.
///
/// A callback may start the next request but must not destroy the client. Destroying the client
/// cancels the request in flight without calling its callback. The Uloop must exist while the
/// client does.
class Client {
  public:
    /// Opens a socket to @p address and @p port and registers it on the loop.
    ///
    /// @param timers Makes the timer of the timeout.
    /// @param address The IPv4 or IPv6 address of the switch.
    /// @param port The UDP port of its agent.
    /// @param community Sent with every request, never logged.
    /// @param timeout How long to wait for a reply, a parameter for the tests.
    /// @return The client, or the reason why the socket could not be set up.
    static std::expected<std::unique_ptr<Client>, std::string> create(
        TimerFactory& timers, const IpAddr& address, uint16_t port, std::string community,
        Duration timeout = kRequestTimeout);

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    /// Cancels the request in flight without calling its callback.
    ~Client();

    /// Asks for the values of @p oids with a GetRequest.
    ///
    /// The callback gets one varbind for each OID, exception values included, or a failure if
    /// the Response has an error status, a different number of varbinds, or a varbind for another
    /// OID than the request.
    /// @return The reason why the request cannot be encoded, nothing is sent then and the
    ///         callback is not called.
    std::expected<void, std::string> get(std::vector<Oid> oids, GetCallback callback);

    /// Reads the rows below @p column with GetBulk requests of kBulkRepetitions rows.
    ///
    /// The walk ends normally with the rows so far at an endOfMibView (checked first) or at the
    /// first OID outside the column. A Response with fewer rows than asked continues from its
    /// last OID. It is a failure if a Response has no varbind (no progress), or an OID that is
    /// in the column and does not come after the one before it. The walk stops with `capped` set
    /// when it saw a row in the column beyond the @p max_rows that it returns.
    /// @param column The OID of the column, without an index.
    /// @param max_rows The cap of rows, at least 1.
    /// @param callback Called once with the rows or the error.
    /// @return The reason why the first request cannot be encoded, see get().
    std::expected<void, std::string> walk(Oid column, size_t max_rows, WalkCallback callback);

    /// Returns what the client did so far.
    const ClientCounters& counters() const;

  private:
    /// Sets up the state, create() adds the socket, the watch and the timer.
    Client(std::string community, Duration timeout);

    /// Returns the request id of a new request.
    int32_t allocateId();

    /// Starts a request, which must not be started while another one is in flight.
    void begin(int32_t id, std::vector<uint8_t> packet);

    /// Sends the first try of @p packet, which has the id @p id.
    void send(int32_t id, std::vector<uint8_t> packet);

    /// Sends the packet once and arms the timeout.
    void transmit();

    /// Called when the wait for a reply is over: tries again or ends the request.
    void onTimeout();

    /// Called when a datagram is waiting, reads one.
    void onReadable();

    /// Completes the get with the varbinds of @p response.
    void onGetResponse(const Response& response);

    /// Adds the rows of @p response to the walk and continues or completes it.
    void onWalkResponse(const Response& response);

    /// Completes the walk with the rows so far, @p capped tells that the cap cut it.
    void finishWalk(bool capped);

    /// Ends the request with @p error. The request is over before the callback runs, so that
    /// the callback may start the next one.
    void finish(std::unexpected<Error> error);

    std::string community_;              ///< Sent with every request.
    Duration timeout_;                   ///< How long to wait for a reply.
    std::unique_ptr<UdpSocket> socket_;  ///< The connected socket, closed after the watch.
    std::unique_ptr<UloopFd> watch_;     ///< Calls onReadable().
    std::unique_ptr<Timer> timer_;       ///< Calls onTimeout().
    ClientCounters counters_;            ///< What the client did.
    int32_t next_id_ = 1;                ///< The id of the next request.

    bool in_flight_ = false;       ///< Whether a request waits for its reply.
    int32_t request_id_ = 0;       ///< The id of the request in flight.
    std::vector<uint8_t> packet_;  ///< The request in flight, for the retries.
    int tries_ = 0;                ///< How many times the packet was sent.

    bool walking_ = false;        ///< Whether the request is a walk, else a get.
    GetCallback get_callback_;    ///< Of the get in flight.
    std::vector<Oid> get_oids_;   ///< The OIDs of the get in flight.
    WalkCallback walk_callback_;  ///< Of the walk in flight.
    Oid column_;                  ///< The column of the walk in flight.
    size_t max_rows_ = 0;         ///< The row cap of the walk in flight.
    Oid last_;                    ///< The last OID of the walk in flight, where it goes on.
    WalkResult walk_;             ///< The rows so far.
};

}  // namespace marmot::snmp
