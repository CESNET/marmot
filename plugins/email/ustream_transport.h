#pragma once

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>

#include "core/clock.h"
#include "email/smtp_session.h"

namespace marmot::email {

/// The connection to a server on ustream and ustream-ssl, driven by the uloop of the process.
///
/// The calls wait, so this is for a process that does nothing else, such as marmot-smtp. The
/// Uloop must exist while the object does.
///
/// ustream-ssl does not refuse a certificate that is not valid, it only tells. So the handshake
/// is accepted only when the certificate is valid for the name of the server, and nothing is
/// written before that.
class UstreamTransport final : public SmtpTransport {
  public:
    /// Creates a transport that trusts the CA files that match the glob @p ca_glob.
    explicit UstreamTransport(std::string ca_glob);

    UstreamTransport(const UstreamTransport&) = delete;
    UstreamTransport& operator=(const UstreamTransport&) = delete;
    ~UstreamTransport() override;

    std::expected<void, TransportError> connect(const std::string& host, uint16_t port, bool tls,
                                                Duration timeout) override;
    std::expected<std::string, TransportError> read(Duration timeout) override;
    std::expected<void, TransportError> write(std::string_view data, Duration timeout) override;
    std::expected<void, TransportError> startTls(const std::string& host,
                                                 Duration timeout) override;
    std::expected<std::string, TransportError> localAddress() override;

  private:
    struct Impl;

    std::unique_ptr<Impl> impl_;  ///< The streams, which must not move.
};

}  // namespace marmot::email
