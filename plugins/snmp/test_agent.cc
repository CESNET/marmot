#include "snmp/test_agent.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "openwrt/uloop.h"
#include "snmp/message.h"
#include "snmp/oid.h"

namespace marmot::snmp::fake {
namespace {

/// Returns a TLV with the length in the shortest form.
Bytes tlv(uint8_t tag, const Bytes& content) {
    Bytes out{tag};
    if (content.size() < 0x80) {
        out.push_back(static_cast<uint8_t>(content.size()));
    } else if (content.size() < 0x100) {
        out.insert(out.end(), {0x81, static_cast<uint8_t>(content.size())});
    } else {
        out.insert(out.end(), {0x82, static_cast<uint8_t>(content.size() >> 8),
                               static_cast<uint8_t>(content.size())});
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

void append(Bytes& out, const Bytes& more) { out.insert(out.end(), more.begin(), more.end()); }

/// Returns @p number as the shortest two's complement INTEGER content.
Bytes signedContent(int32_t number) {
    const auto value = static_cast<uint32_t>(number);
    Bytes content{static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16),
                  static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value)};
    while (content.size() > 1 && ((content[0] == 0x00 && (content[1] & 0x80) == 0) ||
                                  (content[0] == 0xff && (content[1] & 0x80) != 0))) {
        content.erase(content.begin());
    }
    return content;
}

/// Returns @p number as the content of an unsigned type, with a zero byte if the top bit is set.
Bytes unsignedContent(uint64_t number) {
    Bytes content;
    do {
        content.insert(content.begin(), static_cast<uint8_t>(number & 0xff));
        number >>= 8;
    } while (number != 0);
    if ((content[0] & 0x80) != 0) {
        content.insert(content.begin(), 0);
    }
    return content;
}

/// Appends @p id in base 128.
void appendSubId(Bytes& out, uint32_t id) {
    std::array<uint8_t, 5> groups{};
    size_t count = 0;
    do {
        groups[count++] = id & 0x7f;
        id >>= 7;
    } while (id != 0);
    for (size_t i = count; i > 0; --i) {
        out.push_back(static_cast<uint8_t>(groups[i - 1] | (i > 1 ? 0x80 : 0)));
    }
}

/// Returns the OBJECT IDENTIFIER TLV of @p value, which has at least two sub-identifiers.
Bytes oidTlv(const Oid& value) {
    Bytes content;
    appendSubId(content, (value.ids[0] * 40) + value.ids[1]);
    for (size_t i = 2; i < value.ids.size(); ++i) {
        appendSubId(content, value.ids[i]);
    }
    return tlv(0x06, content);
}

/// Returns the TLV of @p value.
Bytes valueTlv(const Value& value) {
    switch (value.type) {
        case ValueType::kInteger:
            return tlv(0x02, signedContent(value.integer));
        case ValueType::kOctetString:
            return tlv(0x04, Bytes(value.bytes.begin(), value.bytes.end()));
        case ValueType::kNull:
            return tlv(0x05, {});
        case ValueType::kObjectId:
            return oidTlv(value.oid);
        case ValueType::kIpAddress:
            return tlv(0x40, Bytes(value.bytes.begin(), value.bytes.end()));
        case ValueType::kCounter32:
            return tlv(0x41, unsignedContent(value.number));
        case ValueType::kGauge32:
            return tlv(0x42, unsignedContent(value.number));
        case ValueType::kTimeTicks:
            return tlv(0x43, unsignedContent(value.number));
        case ValueType::kOpaque:
            return tlv(0x44, Bytes(value.bytes.begin(), value.bytes.end()));
        case ValueType::kCounter64:
            return tlv(0x46, unsignedContent(value.number));
        case ValueType::kNoSuchObject:
            return tlv(0x80, {});
        case ValueType::kNoSuchInstance:
            return tlv(0x81, {});
        case ValueType::kEndOfMibView:
            return tlv(0x82, {});
    }
    return tlv(0x05, {});
}

/// Reads TLVs from the front of a request.
class Reader {
  public:
    explicit Reader(std::span<const uint8_t> data) : data_(data) {}

    /// Reads the next TLV, with the lengths that the client writes (up to 2 bytes).
    std::optional<std::pair<uint8_t, std::span<const uint8_t>>> next() {
        if (data_.size() < 2) {
            return std::nullopt;
        }
        const uint8_t tag = data_[0];
        size_t length = data_[1];
        size_t pos = 2;
        if (length >= 0x80) {
            const size_t count = length & 0x7fU;
            if (count == 0 || count > 2 || data_.size() < pos + count) {
                return std::nullopt;
            }
            length = 0;
            for (size_t i = 0; i < count; ++i) {
                length = (length << 8) | data_[pos++];
            }
        }
        if (data_.size() - pos < length) {
            return std::nullopt;
        }
        const auto content = data_.subspan(pos, length);
        data_ = data_.subspan(pos + length);
        return std::pair{tag, content};
    }

  private:
    std::span<const uint8_t> data_;  ///< What is left.
};

/// Reads the signed number of an INTEGER.
int32_t signedValue(std::span<const uint8_t> content) {
    const uint32_t start = !content.empty() && (content[0] & 0x80) != 0 ? 0xffffffffU : 0;
    return static_cast<int32_t>(
        std::accumulate(content.begin(), content.end(), start,
                        [](uint32_t value, uint8_t byte) { return (value << 8) | byte; }));
}

/// Reads the OID of an OBJECT IDENTIFIER.
Oid oidValue(std::span<const uint8_t> content) {
    Oid out;
    uint32_t id = 0;
    bool first = true;
    for (const uint8_t byte : content) {
        id = (id << 7) | (byte & 0x7fU);
        if ((byte & 0x80) != 0) {
            continue;
        }
        if (first) {
            const uint32_t arc = id < 80 ? id / 40 : 2;
            out.ids.push_back(arc);
            id -= arc * 40;
            first = false;
        }
        out.ids.push_back(id);
        id = 0;
    }
    return out;
}

/// Tells whether @p mib has another instance of the object of @p oid, that is an OID that is the
/// same but for the last sub-identifier.
bool hasSibling(const std::map<Oid, Value>& mib, const Oid& oid) {
    if (oid.ids.empty()) {
        return false;
    }
    Oid parent = oid;
    parent.ids.pop_back();
    const auto next = mib.lower_bound(parent);
    return next != mib.end() && next->first.startsWith(parent);
}

}  // namespace

Value integerValue(int32_t number) {
    Value value;
    value.type = ValueType::kInteger;
    value.integer = number;
    return value;
}

Value textValue(std::string bytes) {
    Value value;
    value.type = ValueType::kOctetString;
    value.bytes = std::move(bytes);
    return value;
}

Value numberValue(ValueType type, uint64_t number) {
    Value value;
    value.type = type;
    value.number = number;
    return value;
}

std::optional<Request> parseRequest(const Bytes& datagram) {
    Reader outer(datagram);
    const auto message = outer.next();
    if (!message || message->first != 0x30) {
        return std::nullopt;
    }
    Reader fields(message->second);
    const auto version = fields.next();
    const auto community = fields.next();
    const auto pdu = fields.next();
    if (!version || !community || !pdu) {
        return std::nullopt;
    }
    Request request;
    request.community.assign(community->second.begin(), community->second.end());
    request.pdu_tag = pdu->first;
    Reader body(pdu->second);
    const auto id = body.next();
    const auto first = body.next();
    const auto second = body.next();
    const auto list = body.next();
    if (!id || !first || !second || !list) {
        return std::nullopt;
    }
    request.request_id = signedValue(id->second);
    request.first = signedValue(first->second);
    request.second = signedValue(second->second);
    Reader varbinds(list->second);
    while (const auto varbind = varbinds.next()) {
        Reader parts(varbind->second);
        const auto name = parts.next();
        if (!name) {
            return std::nullopt;
        }
        request.oids.push_back(oidValue(name->second));
    }
    return request;
}

int32_t requestIdOf(const Bytes& datagram) {
    const auto request = parseRequest(datagram);
    return request ? request->request_id : 0;
}

Bytes encodeResponse(int32_t request_id, const std::vector<VarBind>& varbinds,
                     int32_t error_status) {
    Bytes list;
    for (const VarBind& varbind : varbinds) {
        Bytes content = oidTlv(varbind.oid);
        append(content, valueTlv(varbind.value));
        append(list, tlv(0x30, content));
    }
    Bytes pdu = tlv(0x02, signedContent(request_id));
    append(pdu, tlv(0x02, signedContent(error_status)));
    append(pdu, tlv(0x02, signedContent(error_status == 0 ? 0 : 1)));
    append(pdu, tlv(0x30, list));
    Bytes message = tlv(0x02, {1});
    append(message, tlv(0x04, Bytes{'t', 'e', 's', 't'}));
    append(message, tlv(0xA2, pdu));
    return tlv(0x30, message);
}

std::unique_ptr<TestAgent> TestAgent::create(bool v6) {
    const int fd = ::socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return nullptr;
    }
    auto agent = std::unique_ptr<TestAgent>(new TestAgent(fd, v6));
    sockaddr_storage storage{};
    socklen_t length = 0;
    if (v6) {
        auto* sa = reinterpret_cast<sockaddr_in6*>(&storage);
        sa->sin6_family = AF_INET6;
        sa->sin6_addr = in6addr_loopback;
        length = sizeof(*sa);
    } else {
        auto* sa = reinterpret_cast<sockaddr_in*>(&storage);
        sa->sin_family = AF_INET;
        sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        length = sizeof(*sa);
    }
    if (::bind(fd, reinterpret_cast<sockaddr*>(&storage), length) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &length) != 0) {
        return nullptr;
    }
    agent->port = ntohs(v6 ? reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port
                           : reinterpret_cast<sockaddr_in*>(&storage)->sin_port);
    agent->address = IpAddr::parse(v6 ? "::1" : "127.0.0.1").value_or(IpAddr{});
    TestAgent* raw = agent.get();
    auto watch = UloopFd::add(fd, [raw] { raw->onReadable(); });
    if (!watch) {
        return nullptr;
    }
    agent->watch_ = std::move(*watch);
    return agent;
}

TestAgent::TestAgent(int fd, bool v6) : fd_(fd), v6_(v6) {}

TestAgent::~TestAgent() {
    watch_.reset();
    ::close(fd_);
}

void TestAgent::closeSocket() {
    watch_.reset();
    ::close(fd_);
    fd_ = ::socket(v6_ ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
}

void TestAgent::onReadable() {
    Bytes buffer(2000);
    sockaddr_storage from{};
    socklen_t length = sizeof(from);
    const ssize_t size = ::recvfrom(fd_, buffer.data(), buffer.size(), MSG_DONTWAIT,
                                    reinterpret_cast<sockaddr*>(&from), &length);
    if (size <= 0) {
        return;
    }
    buffer.resize(static_cast<size_t>(size));
    requests.push_back(buffer);
    std::vector<Bytes> replies;
    if (script) {
        replies = script(buffer, requests.size() - 1);
    } else if (const auto request = parseRequest(buffer); request && !silent &&
                                                          requests.size() <= silent_from &&
                                                          request->community == community) {
        replies.push_back(serve(*request));
    }
    for (const Bytes& reply : replies) {
        ::sendto(fd_, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&from), length);
    }
}

Bytes TestAgent::serve(const Request& request) const {
    if (!request.oids.empty() && std::ranges::any_of(failing, [&](const Oid& prefix) {
            return request.oids[0].startsWith(prefix);
        })) {
        return encodeResponse(request.request_id, {}, 5);
    }
    std::vector<VarBind> answers;
    if (request.pdu_tag == 0xA0) {
        for (const Oid& oid : request.oids) {
            const auto found = mib.find(oid);
            Value value;
            if (found != mib.end()) {
                value = found->second;
            } else {
                value.type =
                    hasSibling(mib, oid) ? ValueType::kNoSuchInstance : ValueType::kNoSuchObject;
            }
            answers.push_back(VarBind{.oid = oid, .value = std::move(value)});
        }
        return encodeResponse(request.request_id, answers);
    }
    const size_t limit = max_varbinds == 0 ? kMaxVarBinds : max_varbinds;
    for (const Oid& start : request.oids) {
        auto next = mib.upper_bound(start);
        for (int32_t i = 0; i < request.second && answers.size() < limit; ++i) {
            if (next == mib.end()) {
                answers.push_back(
                    VarBind{.oid = start, .value = numberValue(ValueType::kEndOfMibView)});
                break;
            }
            answers.push_back(VarBind{.oid = next->first, .value = next->second});
            ++next;
        }
    }
    return encodeResponse(request.request_id, answers);
}

}  // namespace marmot::snmp::fake
