#include "snmp/client.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/contract.h"
#include "core/random_id.h"
#include "core/timer.h"
#include "openwrt/uloop.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot::snmp {
namespace {

/// Returns the text of the error number @p error.
std::string errnoText(int error) { return std::generic_category().message(error); }

/// Returns a failure of a request.
std::unexpected<Error> failure(std::string message) {
    return std::unexpected(Error{.kind = ErrorKind::kFailure, .message = std::move(message)});
}

}  // namespace

/// A UDP socket that is connected to one peer and closed with the object.
class UdpSocket {
  public:
    /// Opens a non-blocking socket of the family of @p address, connected to it and @p port.
    static std::expected<std::unique_ptr<UdpSocket>, std::string> connect(const IpAddr& address,
                                                                          uint16_t port);

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    /// Closes the descriptor.
    ~UdpSocket();

    /// Returns the descriptor, which stays open while the object exists.
    int fd() const { return fd_; }

  private:
    /// Takes over the open descriptor @p fd.
    explicit UdpSocket(int fd) : fd_(fd) {}

    int fd_;  ///< The descriptor.
};

UdpSocket::~UdpSocket() { ::close(fd_); }

std::expected<std::unique_ptr<UdpSocket>, std::string> UdpSocket::connect(const IpAddr& address,
                                                                          uint16_t port) {
    const int descriptor =
        ::socket(address.v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (descriptor < 0) {
        return std::unexpected("socket: " + errnoText(errno));
    }
    auto socket = std::unique_ptr<UdpSocket>(new UdpSocket(descriptor));
    int status = 0;
    if (address.v6) {
        sockaddr_in6 peer{};
        peer.sin6_family = AF_INET6;
        peer.sin6_port = htons(port);
        std::memcpy(&peer.sin6_addr, address.bytes.data(), sizeof(peer.sin6_addr));
        status = ::connect(descriptor, reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
    } else {
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_port = htons(port);
        std::memcpy(&peer.sin_addr, address.bytes.data(), sizeof(peer.sin_addr));
        status = ::connect(descriptor, reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
    }
    if (status != 0) {
        return std::unexpected("connect: " + errnoText(errno));
    }
    return socket;
}

Client::Client(std::string community, Duration timeout)
    : community_(std::move(community)), timeout_(timeout) {
    // From 1 to INT32_MAX - 1, so that the id stays positive when it is incremented.
    next_id_ = 1 + static_cast<int32_t>(randomId() % (std::numeric_limits<int32_t>::max() - 1));
}

Client::~Client() = default;

std::expected<std::unique_ptr<Client>, std::string> Client::create(TimerFactory& timers,
                                                                   const IpAddr& address,
                                                                   uint16_t port,
                                                                   std::string community,
                                                                   Duration timeout) {
    auto socket = UdpSocket::connect(address, port);
    if (!socket) {
        return std::unexpected(socket.error());
    }
    auto client = std::unique_ptr<Client>(new Client(std::move(community), timeout));
    Client* self = client.get();
    client->socket_ = std::move(*socket);
    client->timer_ = timers.create([self] { self->onTimeout(); });
    auto watch = UloopFd::add(client->socket_->fd(), [self] { self->onReadable(); });
    if (!watch) {
        return std::unexpected(watch.error());
    }
    client->watch_ = std::move(*watch);
    return client;
}

std::expected<void, std::string> Client::get(std::vector<Oid> oids, GetCallback callback) {
    const int32_t id = allocateId();
    auto packet = encodeGet(community_, id, oids);
    if (!packet) {
        return std::unexpected(packet.error());
    }
    walking_ = false;
    get_callback_ = std::move(callback);
    get_oids_ = std::move(oids);
    begin(id, std::move(*packet));
    return {};
}

std::expected<void, std::string> Client::walk(Oid column, size_t max_rows, WalkCallback callback) {
    if (max_rows == 0) {
        contractViolation("a SNMP walk needs at least one row");
    }
    const int32_t id = allocateId();
    const std::vector<Oid> oids{column};
    auto packet = encodeGetBulk(community_, id, 0, kBulkRepetitions, oids);
    if (!packet) {
        return std::unexpected(packet.error());
    }
    walking_ = true;
    walk_callback_ = std::move(callback);
    walk_ = WalkResult{};
    column_ = column;
    last_ = std::move(column);
    max_rows_ = max_rows;
    begin(id, std::move(*packet));
    return {};
}

const ClientCounters& Client::counters() const { return counters_; }

int32_t Client::allocateId() {
    const int32_t id = next_id_;
    next_id_ = id == std::numeric_limits<int32_t>::max() - 1 ? 1 : id + 1;
    return id;
}

void Client::begin(int32_t id, std::vector<uint8_t> packet) {
    if (in_flight_) {
        contractViolation("a SNMP client has one request at a time");
    }
    in_flight_ = true;
    send(id, std::move(packet));
}

void Client::send(int32_t id, std::vector<uint8_t> packet) {
    request_id_ = id;
    packet_ = std::move(packet);
    tries_ = 0;
    transmit();
}

void Client::transmit() {
    ++tries_;
    ++counters_.requests;
    if (::send(socket_->fd(), packet_.data(), packet_.size(), 0) < 0) {
        ++counters_.socket_errors;
    }
    timer_->start(timeout_);
}

void Client::onTimeout() {
    if (tries_ < kMaxTries) {
        transmit();
        return;
    }
    ++counters_.timeouts;
    finish(
        std::unexpected(Error{.kind = ErrorKind::kTimeout, .message = "no reply from the switch"}));
}

void Client::onReadable() {
    // One buffer for all clients, because the loop handles one datagram at a time.
    static std::array<uint8_t, kMaxMessageBytes + 1> buffer;
    const ssize_t size = ::recv(socket_->fd(), buffer.data(), buffer.size(), 0);
    if (size < 0) {
        // The loop calls it also when there is nothing, the other errors are such as a refused
        // connection, which the next send reports again.
        if (errno != EAGAIN) {
            ++counters_.socket_errors;
        }
        return;
    }
    const auto response =
        decodeResponse(std::span<const uint8_t>(buffer.data(), static_cast<size_t>(size)));
    if (!in_flight_ || !response || response->request_id != request_id_) {
        ++counters_.dropped_replies;
        return;
    }
    timer_->stop();
    if (response->error_status != 0) {
        finish(failure(std::format("error status {} at index {}", response->error_status,
                                   response->error_index)));
    } else if (walking_) {
        onWalkResponse(*response);
    } else {
        onGetResponse(*response);
    }
}

void Client::onGetResponse(const Response& response) {
    if (response.varbinds.size() != get_oids_.size()) {
        finish(failure(
            std::format("{} varbinds for {} OIDs", response.varbinds.size(), get_oids_.size())));
        return;
    }
    for (size_t i = 0; i < get_oids_.size(); ++i) {
        if (response.varbinds[i].oid != get_oids_[i]) {
            finish(failure("a varbind for another OID"));
            return;
        }
    }
    auto callback = std::move(get_callback_);
    in_flight_ = false;
    callback(response.varbinds);
}

void Client::onWalkResponse(const Response& response) {
    if (response.varbinds.empty()) {
        finish(failure("a reply without rows"));
        return;
    }
    for (const VarBind& varbind : response.varbinds) {
        if (varbind.value.type == ValueType::kEndOfMibView || !varbind.oid.startsWith(column_)) {
            finishWalk(false);
            return;
        }
        if (varbind.oid <= last_) {
            finish(failure("the OID of a row does not increase"));
            return;
        }
        if (walk_.rows.size() == max_rows_) {
            finishWalk(true);
            return;
        }
        last_ = varbind.oid;
        walk_.rows.push_back(varbind);
    }
    const int32_t id = allocateId();
    const std::vector<Oid> oids{last_};
    auto packet = encodeGetBulk(community_, id, 0, kBulkRepetitions, oids);
    if (!packet) {
        finish(failure(packet.error()));
        return;
    }
    send(id, std::move(*packet));
}

void Client::finishWalk(bool capped) {
    walk_.capped = capped;
    auto callback = std::move(walk_callback_);
    auto result = std::move(walk_);
    in_flight_ = false;
    callback(std::move(result));
}

void Client::finish(std::unexpected<Error> error) {
    timer_->stop();
    in_flight_ = false;
    if (walking_) {
        auto callback = std::move(walk_callback_);
        callback(std::move(error));
    } else {
        auto callback = std::move(get_callback_);
        callback(std::move(error));
    }
}

}  // namespace marmot::snmp
