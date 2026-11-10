#include "modules/sinks/webhook_types.h"

#include <string>

#include <catch2/catch_test_macros.hpp>

#include "modules/sinks/channel.h"
#include "openwrt/http_client.h"

namespace marmot {
namespace {

/// Returns whether the type @p kind accepts @p url as its only option.
bool accepts(WebhookType::Kind kind, const std::string& url) {
    HttpClient client;
    const WebhookType type(kind, client);
    return type.check(ChannelOptions{{"url", {url}}}).has_value();
}

TEST_CASE("the URL of a webhook must be https, or http for a self-hosted type", "[webhook]") {
    using Kind = WebhookType::Kind;
    CHECK(accepts(Kind::kDiscord, "https://discord.com/api/webhooks/1/x"));
    CHECK_FALSE(accepts(Kind::kDiscord, "http://discord.com/api/webhooks/1/x"));
    CHECK_FALSE(accepts(Kind::kDiscord, "https://"));
    CHECK(accepts(Kind::kWebhook, "http://192.168.1.10:8123/api/webhook/x"));
    CHECK_FALSE(accepts(Kind::kWebhook, "http://"));
    CHECK_FALSE(accepts(Kind::kWebhook, "ftp://host/x"));
    CHECK(accepts(Kind::kMattermost, "http://chat.lan/hooks/x"));
    CHECK_FALSE(accepts(Kind::kSlack, "http://hooks.slack.com/services/x"));
}

TEST_CASE("a webhook needs exactly one URL and never repeats it", "[webhook]") {
    HttpClient client;
    const WebhookType type(WebhookType::Kind::kSlack, client);
    CHECK_FALSE(type.check({}).has_value());
    CHECK_FALSE(type.check({{"url", {}}}).has_value());
    const auto two = type.check({{"url", {"https://a/secret-token", "https://b"}}});
    REQUIRE_FALSE(two.has_value());
    CHECK(two.error().find("secret-token") == std::string::npos);
    const auto bad = type.check({{"url", {"http://secret-token"}}});
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().find("secret-token") == std::string::npos);
}

TEST_CASE("the webhook types have their names", "[webhook]") {
    using Kind = WebhookType::Kind;
    HttpClient client;
    CHECK(WebhookType(Kind::kDiscord, client).name() == "discord");
    CHECK(WebhookType(Kind::kWebhook, client).name() == "webhook");
    CHECK(WebhookType(Kind::kSlack, client).name() == "slack");
    CHECK(WebhookType(Kind::kMattermost, client).name() == "mattermost");
}

}  // namespace
}  // namespace marmot
