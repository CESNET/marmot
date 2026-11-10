#include "email/smtp_request.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "email/smtp_session.h"
#include "openwrt/blob.h"

namespace marmot::email {

namespace {

using Outcome = SmtpResult::Outcome;

/// Returns the string member @p name of @p view, or std::nullopt.
std::optional<std::string> stringOf(const BlobView& view, std::string_view name) {
    const auto member = view.find(name);
    const auto text = member ? member->asString() : std::nullopt;
    if (!text) {
        return std::nullopt;
    }
    return std::string(*text);
}

/// Returns the name of @p outcome in the answer.
std::string_view outcomeName(Outcome outcome) {
    switch (outcome) {
        case Outcome::kDelivered:
            return "delivered";
        case Outcome::kRetry:
            return "retry";
        case Outcome::kDropped:
            return "dropped";
    }
    std::unreachable();
}

}  // namespace

std::string smtpRequestJson(const SmtpRequest& request) {
    BlobBuilder out;
    out.addString("server", request.server);
    out.addInt64("port", request.port);
    out.addString("security", request.implicit_tls ? "tls" : "starttls");
    out.addString("username", request.username);
    out.addString("password", request.password);
    out.addString("from", request.from);
    {
        const auto array = out.openArray("to");
        for (const std::string& to : request.to) {
            out.addString("", to);
        }
    }
    out.addString("message", request.message);
    return out.toJson();
}

std::optional<SmtpRequest> parseSmtpRequest(std::string_view json) {
    const auto parsed = BlobBuilder::fromJson(json);
    if (!parsed) {
        return std::nullopt;
    }
    const BlobView view = parsed->view();
    const auto server = stringOf(view, "server");
    const auto security = stringOf(view, "security");
    const auto username = stringOf(view, "username");
    const auto password = stringOf(view, "password");
    const auto from = stringOf(view, "from");
    const auto message = stringOf(view, "message");
    const auto port = view.find("port");
    const auto to = view.find("to");
    if (!server || !security || !username || !password || !from || !message || !port ||
        !port->asInt64() || !to || !to->isArray() ||
        (*security != "tls" && *security != "starttls")) {
        return std::nullopt;
    }
    const int64_t number = port->asInt64().value_or(0);
    if (number < 1 || number > UINT16_MAX) {
        return std::nullopt;
    }
    SmtpRequest request;
    request.server = *server;
    request.port = static_cast<uint16_t>(number);
    request.implicit_tls = *security == "tls";
    request.username = *username;
    request.password = *password;
    request.from = *from;
    request.message = *message;
    for (const auto& [name, item] : to->children()) {
        const auto address = item.asString();
        if (!address) {
            return std::nullopt;
        }
        request.to.emplace_back(*address);
    }
    return request;
}

std::string smtpAnswerJson(const SmtpResult& result) {
    BlobBuilder out;
    out.addString("outcome", outcomeName(result.outcome));
    out.addString("error", result.error);
    return out.toJson();
}

SmtpResult parseSmtpAnswer(std::string_view json) {
    SmtpResult failed{.outcome = Outcome::kRetry, .error = "the SMTP helper failed"};
    const auto parsed = BlobBuilder::fromJson(json);
    if (!parsed) {
        return failed;
    }
    const BlobView view = parsed->view();
    const auto outcome = stringOf(view, "outcome");
    const auto error = stringOf(view, "error");
    if (!outcome || !error) {
        return failed;
    }
    if (*outcome == "delivered") {
        return SmtpResult{.outcome = Outcome::kDelivered, .error = ""};
    }
    if (*outcome == "retry" || *outcome == "dropped") {
        return SmtpResult{.outcome = *outcome == "retry" ? Outcome::kRetry : Outcome::kDropped,
                          .error = *error};
    }
    return failed;
}

}  // namespace marmot::email
