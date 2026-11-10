#include "email/smtp_request.h"

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "email/smtp_session.h"

namespace marmot::email {
namespace {

using Outcome = SmtpResult::Outcome;

/// Returns a request with everything set.
SmtpRequest sample() {
    SmtpRequest request;
    request.server = "smtp.example.com";
    request.port = 465;
    request.implicit_tls = true;
    request.username = "user\"name";
    request.password = "p\\ss\nword";
    request.from = "a@example.com";
    request.to = {"b@example.com", "c@example.com"};
    request.message = "Subject: x\r\n\r\n\xc3\xa9\r\n";
    return request;
}

TEST_CASE("a request goes through its JSON and back", "[smtp-request]") {
    const SmtpRequest request = sample();
    const auto parsed = parseSmtpRequest(smtpRequestJson(request));
    REQUIRE(parsed.has_value());
    const SmtpRequest back = parsed.value_or(SmtpRequest{});
    CHECK(back.server == request.server);
    CHECK(back.port == 465);
    CHECK(back.implicit_tls);
    CHECK(back.username == request.username);
    CHECK(back.password == request.password);
    CHECK(back.from == request.from);
    CHECK(back.to == request.to);
    CHECK(back.message == request.message);

    SmtpRequest plain = sample();
    plain.implicit_tls = false;
    plain.port = 587;
    const auto starttls = parseSmtpRequest(smtpRequestJson(plain));
    REQUIRE(starttls.has_value());
    CHECK_FALSE(starttls.value_or(SmtpRequest{}).implicit_tls);
}

TEST_CASE("a request that is not complete or not right is refused", "[smtp-request]") {
    CHECK_FALSE(parseSmtpRequest("").has_value());
    CHECK_FALSE(parseSmtpRequest("not json").has_value());
    CHECK_FALSE(parseSmtpRequest("{}").has_value());
    const std::string good = smtpRequestJson(sample());
    CHECK(parseSmtpRequest(good).has_value());
    const std::vector<std::string> members{"server",   "port", "security", "username",
                                           "password", "from", "to",       "message"};
    for (const std::string& member : members) {
        std::string broken = good;
        broken.replace(broken.find("\"" + member + "\""), member.size() + 2, "\"x" + member + "\"");
        CHECK_FALSE(parseSmtpRequest(broken).has_value());
    }
    const auto with = [&](const std::string& from, const std::string& to) {
        std::string text = good;
        text.replace(text.find(from), from.size(), to);
        return parseSmtpRequest(text);
    };
    CHECK_FALSE(with("\"tls\"", "\"plain\"").has_value());
    CHECK_FALSE(with("465", "0").has_value());
    CHECK_FALSE(with("465", "65536").has_value());
    CHECK_FALSE(with("\"b@example.com\"", "5").has_value());
    CHECK(with("465", "65535").has_value());
}

TEST_CASE("an answer goes through its JSON and back", "[smtp-request]") {
    for (const Outcome outcome : {Outcome::kDelivered, Outcome::kRetry, Outcome::kDropped}) {
        const SmtpResult result{
            .outcome = outcome,
            .error = outcome == Outcome::kDelivered ? "" : "SMTP recipient rejected (550)"};
        const SmtpResult back = parseSmtpAnswer(smtpAnswerJson(result));
        CHECK(back.outcome == outcome);
        CHECK(back.error == result.error);
    }
}

TEST_CASE("an answer that is garbage is a retry that says the helper failed", "[smtp-request]") {
    const std::vector<std::string> texts{"",
                                         "garbage",
                                         "{}",
                                         R"({"outcome":"delivered"})",
                                         R"({"outcome":"maybe","error":""})",
                                         R"({"outcome":3,"error":""})",
                                         R"({"error":"x"})"};
    for (const std::string& text : texts) {
        const SmtpResult result = parseSmtpAnswer(text);
        CHECK(result.outcome == Outcome::kRetry);
        CHECK(result.error == "the SMTP helper failed");
    }
}

}  // namespace
}  // namespace marmot::email
