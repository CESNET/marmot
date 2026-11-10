#include "openwrt/tls.h"

extern "C" {
#include <libubox/uclient.h>
#include <libubox/ustream-ssl.h>
}

#include <glob.h>

#include <cstddef>
#include <string>

namespace marmot {

Tls::Tls(const std::string& ca_glob) {
    ctx_ = uclient_new_ssl_context(&ops_);
    if (ctx_ == nullptr) {
        error_ = "TLS is not available, libustream-ssl is missing";
        return;
    }
    size_t certificate_files = 0;
    glob_t found{};
    if (glob(ca_glob.c_str(), 0, nullptr, &found) == 0) {
        for (size_t i = 0; i < found.gl_pathc; ++i) {
            if (ops_->context_add_ca_crt_file(ctx_, found.gl_pathv[i]) == 0) {
                ++certificate_files;
            }
        }
    }
    globfree(&found);
    if (certificate_files == 0) {
        error_ = "TLS is not available, there are no trusted CA certificates";
    }
}

Tls::~Tls() {
    if (ctx_ != nullptr) {
        ops_->context_free(ctx_);
    }
}

}  // namespace marmot
