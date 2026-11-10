// marmot-smtp: sends one e-mail for marmotd.
//
// The request is a JSON object on the standard input, the answer a JSON object on the standard
// output (see smtpRequestJson() and smtpAnswerJson()). The password is never in the arguments.
// The only argument is `--ca-file <path>`, which trusts that file instead of /etc/ssl/certs/*.crt
// and is there for the tests.

#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>

#include "email/address.h"
#include "email/smtp_request.h"
#include "email/smtp_session.h"
#include "email/ustream_transport.h"
#include "openwrt/helper_process.h"
#include "openwrt/tls.h"
#include "openwrt/uloop.h"

namespace {

using marmot::email::SmtpResult;

/// Reads the standard input to its end. Returns false if it is longer than a request may be, or
/// cannot be read.
bool readRequest(std::string& text) {
    std::array<char, 4096> buffer{};
    while (true) {
        const ssize_t count = read(STDIN_FILENO, buffer.data(), buffer.size());
        if (count == 0) {
            return true;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 ||
            text.size() + static_cast<size_t>(count) > marmot::HelperProcess::kMaxRequestBytes) {
            return false;
        }
        text.append(buffer.data(), static_cast<size_t>(count));
    }
}

/// Returns what the client calls itself in EHLO: the host name, or an address literal if it is
/// not a valid host name.
std::string ehloName() {
    std::array<char, 256> name{};
    if (gethostname(name.data(), name.size() - 1) == 0 &&
        marmot::email::validHostName(name.data())) {
        return name.data();
    }
    return "[127.0.0.1]";
}

/// Writes @p text to the standard output. Returns whether it went out.
bool writeAnswer(const std::string& text) {
    const std::string line = text + "\n";
    return fwrite(line.data(), 1, line.size(), stdout) == line.size() && fflush(stdout) == 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string ca_glob = marmot::Tls::kDefaultCaGlob;
    if (argc == 3 && std::string_view(argv[1]) == "--ca-file") {
        ca_glob = argv[2];
    } else if (argc != 1) {
        return 2;
    }
    std::string input;
    if (!readRequest(input)) {
        return 1;
    }
    auto request = marmot::email::parseSmtpRequest(input);
    SmtpResult result{.outcome = SmtpResult::Outcome::kDropped,
                      .error = "the SMTP request is not valid"};
    if (request) {
        const auto loop = marmot::Uloop::create();
        if (loop) {
            request->ehlo_name = ehloName();
            marmot::email::UstreamTransport transport(ca_glob);
            result = marmot::email::SmtpSession(transport).run(*request);
        } else {
            result = SmtpResult{.outcome = SmtpResult::Outcome::kRetry,
                                .error = "cannot start the event loop"};
        }
    }
    return writeAnswer(marmot::email::smtpAnswerJson(result)) ? 0 : 1;
}
