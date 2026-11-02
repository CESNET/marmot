#pragma once

// A fake switch for the tests: a UDP socket on the loopback address that answers SNMP requests on
// the main loop, from a small MIB or from a script.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "core/address.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot {
class UloopFd;
}  // namespace marmot

namespace marmot::snmp::fake {

using Bytes = std::vector<uint8_t>;

/// Returns a value of the type kInteger.
Value integerValue(int32_t number);

/// Returns a value of the type kOctetString.
Value textValue(std::string bytes);

/// Returns a value of an unsigned type or of an exception: kCounter32, kGauge32, kTimeTicks,
/// kCounter64 with @p number, or any type without a payload.
Value numberValue(ValueType type, uint64_t number = 0);

/// A request as the fake agent reads it.
struct Request {
    std::string community;   ///< The community of the message.
    uint8_t pdu_tag = 0;     ///< 0xA0 for a GetRequest, 0xA5 for a GetBulkRequest.
    int32_t request_id = 0;  ///< The id to answer with.
    int32_t first = 0;       ///< The error status, or the non-repeaters of a GetBulkRequest.
    int32_t second = 0;      ///< The error index, or the max-repetitions of a GetBulkRequest.
    std::vector<Oid> oids;   ///< The OIDs asked for.
};

/// Reads a request that our client built, or returns std::nullopt.
std::optional<Request> parseRequest(const Bytes& datagram);

/// Returns the request id of a request that our client built, 0 if it is not one.
int32_t requestIdOf(const Bytes& datagram);

/// Encodes a Response with the community "test", for any value type.
Bytes encodeResponse(int32_t request_id, const std::vector<VarBind>& varbinds,
                     int32_t error_status = 0);

/// A switch on the loopback address.
///
/// Without a script it serves `mib`: a Get answers each OID with its value, or noSuchInstance when
/// its object has other instances and noSuchObject otherwise, and a GetBulk walks on from each OID
/// for the repetitions, with one endOfMibView where the MIB ends. A request with another
/// community gets no answer, nor does any request while `silent` is set. With a script, it
/// sends what the script returns.
class TestAgent {
  public:
    /// What the agent sends for a request: the datagrams, in order. @p index counts the requests.
    using Script = std::function<std::vector<Bytes>(const Bytes& request, size_t index)>;

    /// Binds a socket to the loopback address, or returns null if the host has no such address.
    static std::unique_ptr<TestAgent> create(bool v6 = false);

    TestAgent(const TestAgent&) = delete;
    TestAgent& operator=(const TestAgent&) = delete;
    ~TestAgent();

    /// Closes the socket, so that a client that sends to the port is refused.
    void closeSocket();

    IpAddr address;                  ///< The loopback address.
    uint16_t port = 0;               ///< The port that the agent listens on.
    std::string community = "test";  ///< The only community that is answered, when serving `mib`.
    std::map<Oid, Value> mib;        ///< What the agent serves, in the order of the MIB.
    bool silent = false;             ///< Answers nothing, like a switch that is gone.
    /// Answers nothing from the request with this index on, counted from 0 over all requests.
    size_t silent_from = SIZE_MAX;
    /// A request whose first OID starts with one of these gets the error status genErr.
    std::vector<Oid> failing;
    size_t max_varbinds = 0;      ///< Cuts the reply of a GetBulk at this many, 0 for no cut.
    std::vector<Bytes> requests;  ///< Every datagram received.
    Script script;                ///< Answers instead of the MIB, when set.

  private:
    /// Takes over the bound socket @p fd.
    TestAgent(int fd, bool v6);

    /// Answers one datagram.
    void onReadable();

    /// Returns the Response to @p request, from the MIB.
    Bytes serve(const Request& request) const;

    int fd_;                          ///< The socket.
    bool v6_;                         ///< Whether it is an IPv6 socket.
    std::unique_ptr<UloopFd> watch_;  ///< Calls onReadable().
};

}  // namespace marmot::snmp::fake
