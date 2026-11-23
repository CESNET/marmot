#include "modules/sinks/renderers.h"

#include <sys/syslog.h>

#include <chrono>
#include <cstddef>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "modules/sinks/notification.h"

namespace marmot {
namespace {

/// A notification about a new device at a wall time of the year 2027.
Notification newDevice() {
    return Notification{.kind = NotificationKind::kFiring,
                        .title = "New device",
                        .summary = "New device 192.168.1.23 (android-1234)",
                        .severity = Severity::kInfo,
                        .peak = Severity::kInfo,
                        .type = "new_device",
                        .key = "",
                        .subject = "android-1234 (00:11:22:33:44:55)",
                        .subject_name = "",
                        .details = {{"ip", "192.168.1.23"}, {"interface", "br-lan"}},
                        .time = Clock::WallTime{std::chrono::seconds{1'800'000'000}},
                        .router = "router1"};
}

TEST_CASE("a new device renders as a Discord embed", "[render]") {
    const std::string expected =
        R"j({"username":"Marmot","embeds":[{"title":"New device",)j"
        R"j("description":"New device 192.168.1.23 \\(android\\-1234\\)","color":3447003,)j"
        R"j("fields":[{"name":"Subject","value":"android\\-1234 \\(00:11:22:33:44:55\\)",)j"
        R"j("inline":true},{"name":"ip","value":"192.168.1.23","inline":true},)j"
        R"j({"name":"interface","value":"br\\-lan","inline":true}],)j"
        R"j("footer":{"text":"router1"},"timestamp":"2027-01-15T08:00:00Z"}],)j"
        R"j("allowed_mentions":{"parse":[]}})j";
    CHECK(renderDiscord(newDevice()) == expected);
}

TEST_CASE("a new device renders as the JSON of Marmot", "[render]") {
    const std::string expected =
        R"j({"schema":"marmot-alert/1","status":"firing","type":"new_device",)j"
        R"j("title":"New device","summary":"New device 192.168.1.23 (android-1234)",)j"
        R"j("severity":"info","peak":"info","subject":"android-1234 (00:11:22:33:44:55)",)j"
        R"j("details":{"ip":"192.168.1.23","interface":"br-lan"},"router":"router1",)j"
        R"j("time":"2027-01-15T08:00:00Z"})j";
    CHECK(renderWebhook(newDevice()) == expected);
}

TEST_CASE("the JSON of Marmot carries the state and escapes text from the network", "[render]") {
    Notification resolved = newDevice();
    resolved.kind = NotificationKind::kResolved;
    resolved.time.reset();
    resolved.subject = "\"<script>\" \xff";
    const std::string json = renderWebhook(resolved);
    CHECK(json.find(R"("status":"resolved")") != std::string::npos);
    CHECK(json.find(R"("subject":"\"<script>\" ?")") != std::string::npos);
    CHECK(json.find("time") == std::string::npos);

    Notification test = newDevice();
    test.kind = NotificationKind::kTest;
    CHECK(renderWebhook(test).find(R"("status":"test")") != std::string::npos);
}

TEST_CASE("a new device renders as a Slack attachment", "[render]") {
    const std::string expected =
        R"j({"username":"Marmot","attachments":[{"fallback":"New device","color":"#3498DB",)j"
        R"j("title":"New device","text":"New device 192.168.1.23 (android-1234)",)j"
        R"j("fields":[{"title":"Subject","value":"android-1234 (00:11:22:33:44:55)",)j"
        R"j("short":true},{"title":"ip","value":"192.168.1.23","short":true},)j"
        R"j({"title":"interface","value":"br-lan","short":true}],"footer":"router1",)j"
        R"j("ts":1800000000}]})j";
    CHECK(renderSlack(newDevice()) == expected);
}

TEST_CASE("a new device renders as a Mattermost attachment", "[render]") {
    Notification n = newDevice();
    n.router = "marmot-test-router";
    const std::string expected =
        R"j({"username":"Marmot","attachments":[{"fallback":"New device","color":"#3498DB",)j"
        R"j("title":"New device","text":"New device 192.168.1.23 \\(android\\-1234\\)",)j"
        R"j("fields":[{"title":"Subject","value":"android\\-1234 \\(00:11:22:33:44:55\\)",)j"
        R"j("short":true},{"title":"ip","value":"192.168.1.23","short":true},)j"
        R"j({"title":"interface","value":"br\\-lan","short":true}],)j"
        R"j("footer":"marmot-test-router","ts":1800000000}]})j";
    CHECK(renderMattermost(n) == expected);
}

TEST_CASE("Slack and Mattermost get no mention from a device name", "[render]") {
    Notification hostile = newDevice();
    hostile.kind = NotificationKind::kResolved;
    hostile.subject = "@channel <!here> *x* & <script>";
    const std::string slack = renderSlack(hostile);
    CHECK(slack.find(R"("value":"@channel &lt;!here&gt; *x* &amp; &lt;script&gt;")") !=
          std::string::npos);
    CHECK(slack.find(R"("title":"Resolved: New device")") != std::string::npos);
    CHECK(slack.find(R"("color":"#2ECC71")") != std::string::npos);

    const std::string mattermost = renderMattermost(hostile);
    CHECK(mattermost.find("@\xE2\x80\x8B"
                          "channel") != std::string::npos);
    CHECK(mattermost.find(R"(\\*x\\*)") != std::string::npos);
    CHECK(mattermost.find("@channel") == std::string::npos);
}

TEST_CASE("Slack text is cut before it is escaped", "[render]") {
    Notification n = newDevice();
    n.summary = std::string(kTextMax + 10, '<');
    n.time.reset();
    const std::string slack = renderSlack(n);
    size_t escaped = 0;
    for (size_t at = slack.find("&lt;"); at != std::string::npos; at = slack.find("&lt;", at + 1)) {
        ++escaped;
    }
    CHECK(escaped == kTextMax);
    CHECK(slack.find(R"("ts")") == std::string::npos);
    CHECK(escapeSlack("a&b<c>d") == "a&amp;b&lt;c&gt;d");
    CHECK(escapeSlack("a\xFF") == "a?");
}

TEST_CASE("a resolution and a test have their own look", "[render]") {
    Notification resolved = newDevice();
    resolved.kind = NotificationKind::kResolved;
    resolved.time.reset();
    resolved.details.clear();
    resolved.subject.clear();
    const std::string json = renderDiscord(resolved);
    CHECK(json.find(R"("title":"Resolved: New device")") != std::string::npos);
    CHECK(json.find(R"("color":3066993)") != std::string::npos);
    CHECK(json.find("timestamp") == std::string::npos);
    CHECK(json.find(R"("fields":[])") != std::string::npos);

    Notification test = newDevice();
    test.kind = NotificationKind::kTest;
    CHECK(renderDiscord(test).find(R"("color":9807270)") != std::string::npos);
}

TEST_CASE("a change has a prefix and the colour of the severity", "[render]") {
    Notification changed = newDevice();
    changed.kind = NotificationKind::kChanged;
    changed.severity = Severity::kCritical;
    const std::string json = renderDiscord(changed);
    CHECK(json.find(R"("title":"Changed: New device")") != std::string::npos);
    CHECK(json.find(R"("color":15158332)") != std::string::npos);
    CHECK(renderSyslogLine(changed).starts_with("changed new_device: "));
}

TEST_CASE("the colour follows the severity", "[render]") {
    Notification warning = newDevice();
    warning.severity = Severity::kWarning;
    CHECK(renderDiscord(warning).find(R"("color":15105570)") != std::string::npos);
    warning.severity = Severity::kCritical;
    CHECK(renderDiscord(warning).find(R"("color":15158332)") != std::string::npos);
}

TEST_CASE("text from the network cannot format the message or mention anyone", "[render]") {
    CHECK(escapeMarkdown("*bold* _it_ ~s~ `c` |h| > # - [l](u)") ==
          R"(\*bold\* \_it\_ \~s\~ \`c\` \|h\| \> \# \- \[l\]\(u\))");
    CHECK(escapeMarkdown(R"(a\b)") == R"(a\\b)");
    CHECK(escapeMarkdown("@everyone <@123>") ==
          "@\xE2\x80\x8B"
          "everyone <@\xE2\x80\x8B"
          "123\\>");
    CHECK(escapeMarkdown("caf\xC3\xA9") == "caf\xC3\xA9");
    // Bytes that are not UTF-8 would make the whole request invalid.
    CHECK(escapeMarkdown("a\xFF"
                         "b") == "a?b");
}

TEST_CASE("every text of the embed is valid UTF-8", "[render]") {
    Notification bad = newDevice();
    bad.title = "T\xFF";
    bad.router = "r\xFE";
    bad.details = {{"k\xFF", "v"}};
    const std::string json = renderDiscord(bad);
    CHECK(json.find("T?") != std::string::npos);
    CHECK(json.find("r?") != std::string::npos);
    CHECK(json.find("k?") != std::string::npos);
    CHECK(validUtf8("caf\xC3\xA9") == "caf\xC3\xA9");
}

TEST_CASE("the embed keeps to the limits of Discord", "[render]") {
    Notification big = newDevice();
    big.title = std::string(400, 't');
    big.summary = std::string(5000, 's');
    big.details.clear();
    for (int i = 0; i < 40; ++i) {
        big.details.push_back({std::string(300, 'k'), std::string(2000, 'v')});
    }
    const std::string json = renderDiscord(big);
    // The title and description are cut, and the fields give way to the total of 6000.
    CHECK(json.find(std::string(257, 't')) == std::string::npos);
    CHECK(json.find(std::string(256, 't')) != std::string::npos);
    CHECK(json.find(std::string(4097, 's')) == std::string::npos);
    CHECK(json.size() < 7500);
    CHECK(json.find(std::string(1025, 'v')) == std::string::npos);
}

TEST_CASE("at most 25 fields and no empty value", "[render]") {
    Notification many = newDevice();
    many.details.clear();
    for (int i = 0; i < 30; ++i) {
        many.details.push_back({"k" + std::to_string(i), ""});
    }
    const std::string json = renderDiscord(many);
    CHECK(json.find(R"("name":"k23")") != std::string::npos);
    CHECK(json.find(R"("name":"k24")") == std::string::npos);
    CHECK(json.find(R"("value":"-")") != std::string::npos);
}

TEST_CASE("a cut never leaves a lone backslash", "[render]") {
    Notification n = newDevice();
    n.summary = std::string(4095, 'a') + "*";
    const std::string json = renderDiscord(n);
    CHECK(json.find(R"(a\\")") == std::string::npos);
}

TEST_CASE("the log line has the state, the type and the text on one line", "[render]") {
    CHECK(renderSyslogLine(newDevice()) ==
          "firing new_device: New device 192.168.1.23 (android-1234) "
          "subject=android-1234 (00:11:22:33:44:55) ip=192.168.1.23 interface=br-lan");
    Notification messy = newDevice();
    messy.kind = NotificationKind::kResolved;
    messy.summary = "a\nb\r\tc";
    messy.subject.clear();
    messy.details.clear();
    CHECK(renderSyslogLine(messy) == "resolved new_device: a b  c");
    messy.summary = std::string(3000, 'x');
    CHECK(renderSyslogLine(messy).size() == 1000);
}

TEST_CASE("the log line tells two resolutions of a subject apart by the key", "[render]") {
    Notification resolved = newDevice();
    resolved.kind = NotificationKind::kResolved;
    resolved.type = "device_traffic";
    resolved.summary = "Resolved after 2 min";
    resolved.subject = "phone (00:11:22:33:44:55)";
    resolved.details.clear();
    resolved.key = "download";
    CHECK(renderSyslogLine(resolved) ==
          "resolved device_traffic: Resolved after 2 min "
          "subject=phone (00:11:22:33:44:55) key=download");
    resolved.key = "upload";
    CHECK(renderSyslogLine(resolved) ==
          "resolved device_traffic: Resolved after 2 min "
          "subject=phone (00:11:22:33:44:55) key=upload");
}

TEST_CASE("the severity sets the priority of the log line", "[render]") {
    CHECK(syslogPriority(Severity::kInfo) == LOG_INFO);
    CHECK(syslogPriority(Severity::kWarning) == LOG_WARNING);
    CHECK(syslogPriority(Severity::kCritical) == LOG_CRIT);
}

}  // namespace
}  // namespace marmot
