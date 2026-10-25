#include "core/alert_manager.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/capped.h"
#include "core/clock.h"
#include "core/contract.h"
#include "core/subject.h"

namespace marmot {
namespace {

// Restored counters skip this far ahead of the saved ones, so numbers handed out after the last
// save are not reused after a crash.
constexpr uint64_t kRestoreSkip = uint64_t{1} << 20;

void shift(std::optional<TimePoint>& time, TimePoint limit, Duration correction) {
    if (time && *time < limit) {
        time = *time - correction;
    }
}

/// Tells whether @p rule matches an alert of @p type about @p subject.
bool ruleMatches(const IgnoreRule& rule, AlertType type, const Subject& subject) {
    return (!rule.type || *rule.type == type) && (!rule.subject || *rule.subject == subject);
}

}  // namespace

bool isOpen(const Alert& alert) {
    return alertTypeInfo(alert.type).kind == AlertKind::kCondition && !alert.resolved;
}

AlertManager::AlertManager(const Clock& clock, std::move_only_function<void(const Alert&)> notify,
                           size_t max_alerts)
    : clock_(clock),
      notify_(std::move(notify)),
      start_(clock.monotonicNow()),
      alerts_(max_alerts) {}

void AlertManager::bump(Alert& alert) { alert.seq = next_seq_++; }

Alert* AlertManager::findOpen(AlertType type, const Subject& subject, std::string_view key) {
    Alert* found = nullptr;
    alerts_.forEach([&](uint64_t, Alert& alert) {
        if (found == nullptr && isOpen(alert) && alert.type == type && alert.subject == subject &&
            alert.key == key) {
            found = &alert;
        }
    });
    return found;
}

bool AlertManager::ignored(AlertType type, const Subject& subject) const {
    return std::ranges::any_of(
        rules_, [&](const IgnoreRule& rule) { return ruleMatches(rule, type, subject); });
}

void AlertManager::openAlert(AlertType type, const Subject& subject, std::string_view key) {
    if (alerts_.full()) {
        // Open alerts are never evicted.
        // The oldest closed alert: ids grow with time.
        const std::optional<uint64_t> victim = alerts_.victim([](uint64_t id, const Alert& alert) {
            return isOpen(alert) ? std::nullopt : std::optional(id);
        });
        if (!victim) {
            ++alerts_dropped_;
            return;
        }
        alerts_.erase(*victim);
    }
    const TimePoint now = clock_.monotonicNow();
    const uint64_t id = next_id_++;
    Alert* alert = alerts_.insert(id, Alert{.id = id,
                                            .seq = 0,
                                            .type = type,
                                            .severity = alertTypeInfo(type).severity,
                                            .subject = subject,
                                            .key = std::string(key),
                                            .first = now,
                                            .last = now,
                                            .count = 1,
                                            .resolved = std::nullopt,
                                            .resolving_since = std::nullopt,
                                            .acked = std::nullopt});
    bump(*alert);
    notify_(*alert);
}

void AlertManager::set(AlertType type, const Subject& subject, std::string_view key, bool active) {
    if (alertTypeInfo(type).kind != AlertKind::kCondition) {
        contractViolation("AlertManager::set: not a condition type");
    }
    const TimePoint now = clock_.monotonicNow();
    Alert* open = findOpen(type, subject, key);
    if (active) {
        if (open != nullptr) {
            // A held resolution is cancelled silently, and the acknowledgement with it.
            if (open->resolving_since) {
                open->resolving_since.reset();
                open->acked.reset();
            }
            ++open->count;
            open->last = now;
            bump(*open);
        } else if (!ignored(type, subject)) {
            openAlert(type, subject, key);
        }
    } else if (open != nullptr && !open->resolving_since) {
        if (flap_window_ <= Duration::zero()) {
            open->resolved = now;
            bump(*open);
            notify_(*open);
        } else {
            open->resolving_since = now;
            bump(*open);
        }
    }
}

void AlertManager::fire(AlertType type, const Subject& subject, std::string_view key) {
    const AlertTypeInfo& info = alertTypeInfo(type);
    if (info.kind != AlertKind::kOneOff) {
        contractViolation("AlertManager::fire: not a one-off type");
    }
    const TimePoint now = clock_.monotonicNow();
    // The newest unacknowledged alert of the same kind, if it is still inside the window.
    Alert* recent = nullptr;
    alerts_.forEach([&](uint64_t, Alert& alert) {
        if (alert.type == type && alert.subject == subject && alert.key == key && !alert.acked &&
            now - alert.first < info.window) {
            recent = &alert;
        }
    });
    if (recent != nullptr) {
        ++recent->count;
        recent->last = now;
        bump(*recent);
    } else if (!ignored(type, subject)) {
        openAlert(type, subject, key);
    }
}

template <typename Pred>
size_t AlertManager::resolveMatching(Pred matches, bool notify_sinks) {
    const TimePoint now = clock_.monotonicNow();
    std::vector<uint64_t> ids;
    alerts_.forEach([&](uint64_t id, const Alert& alert) {
        if (isOpen(alert) && matches(alert)) {
            ids.push_back(id);
        }
    });
    for (const uint64_t id : ids) {
        Alert* alert = alerts_.find(id);
        alert->resolved = now;
        alert->resolving_since.reset();
        bump(*alert);
        if (notify_sinks) {
            notify_(*alert);
        }
    }
    return ids.size();
}

void AlertManager::expire() {
    const TimePoint now = clock_.monotonicNow();
    std::vector<uint64_t> ids;
    alerts_.forEach([&](uint64_t id, const Alert& alert) {
        if (isOpen(alert) && alert.resolving_since &&
            now - *alert.resolving_since >= flap_window_) {
            ids.push_back(id);
        }
    });
    for (const uint64_t id : ids) {
        Alert* alert = alerts_.find(id);
        alert->resolved = alert->resolving_since;
        alert->resolving_since.reset();
        bump(*alert);
        notify_(*alert);
    }
}

void AlertManager::resolveSubject(const Subject& subject) {
    resolveMatching([&](const Alert& alert) { return alert.subject == subject; }, true);
}

size_t AlertManager::resolveSilently(std::move_only_function<bool(const Alert&)> matches) {
    return resolveMatching([&](const Alert& alert) { return matches(alert); }, false);
}

std::optional<uint32_t> AlertManager::addIgnore(std::optional<AlertType> type,
                                                std::optional<Subject> subject) {
    if (rules_.size() >= kMaxIgnoreRules) {
        return std::nullopt;
    }
    const uint32_t id = next_rule_id_++;
    const IgnoreRule& rule =
        rules_.emplace_back(IgnoreRule{.id = id, .type = type, .subject = std::move(subject)});
    resolveMatching(
        [&](const Alert& alert) { return ruleMatches(rule, alert.type, alert.subject); }, false);
    return id;
}

bool AlertManager::removeIgnore(uint32_t id) {
    return std::erase_if(rules_, [id](const IgnoreRule& rule) { return rule.id == id; }) != 0;
}

bool AlertManager::acknowledge(uint64_t id) {
    Alert* alert = alerts_.find(id);
    if (alert == nullptr) {
        return false;
    }
    alert->acked = clock_.monotonicNow();
    bump(*alert);
    return true;
}

bool AlertManager::restore(AlertSnapshot snapshot) {
    bool complete = true;
    for (Alert& alert : snapshot.alerts) {
        alert.resolving_since.reset();
        if (alerts_.find(alert.id) == nullptr && !alerts_.full()) {
            const uint64_t id = alert.id;
            alerts_.insert(id, std::move(alert));
        } else {
            complete = false;
        }
    }
    for (IgnoreRule& rule : snapshot.rules) {
        if (rules_.size() < kMaxIgnoreRules) {
            next_rule_id_ = std::max(next_rule_id_, rule.id + 1);
            rules_.push_back(std::move(rule));
        } else {
            complete = false;
        }
    }
    if (snapshot.next_id) {
        next_id_ = *snapshot.next_id + kRestoreSkip;
    }
    if (snapshot.next_seq) {
        next_seq_ = *snapshot.next_seq + kRestoreSkip;
    }
    return complete;
}

void AlertManager::correctTimes(Duration correction) {
    const TimePoint limit = start_;
    alerts_.forEach([&](uint64_t, Alert& alert) {
        if (alert.first < limit) {
            alert.first -= correction;
        }
        if (alert.last < limit) {
            alert.last -= correction;
        }
        shift(alert.resolved, limit, correction);
        shift(alert.acked, limit, correction);
    });
}

}  // namespace marmot
