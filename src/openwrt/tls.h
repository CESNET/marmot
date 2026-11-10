#pragma once

#include <string>

#include "openwrt/c_types.h"

namespace marmot {

/// The TLS context of libustream-ssl with the trusted CA certificates, or the reason why there is
/// none.
///
/// The library is loaded at run time the way uclient-fetch does it, once. A client creates the
/// context when it needs it and keeps a failed setup as long as it lives, so the library or the
/// certificates have to be there before then.
class Tls {
  public:
    /// The certificates that are trusted unless the caller says otherwise.
    static constexpr const char* kDefaultCaGlob = "/etc/ssl/certs/*.crt";

    /// Creates the context and loads the CA files that match the pattern @p ca_glob.
    explicit Tls(const std::string& ca_glob = kDefaultCaGlob);

    Tls(const Tls&) = delete;
    Tls& operator=(const Tls&) = delete;
    ~Tls();

    /// The functions of the library, null without the library.
    const struct ustream_ssl_ops* ops() const { return ops_; }

    /// The context, shared by the connections, null without the library.
    ustream_ssl_ctx* context() const { return ctx_; }

    /// Why TLS cannot be used, empty if it can.
    const std::string& error() const { return error_; }

  private:
    const struct ustream_ssl_ops* ops_ = nullptr;  ///< Functions of the library.
    ustream_ssl_ctx* ctx_ = nullptr;               ///< The context, null without the library.
    std::string error_;                            ///< Why TLS cannot be used, empty if it can.
};

}  // namespace marmot
