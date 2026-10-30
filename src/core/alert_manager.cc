#include "core/alert_manager.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "core/alert_type.h"
#include "core/capped.h"
#include "core/clock.h"
#include "core/contract.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "core/utf8.h"

namespace marmot {
namespace {

void shift(std::optional<TimePoint>& time, TimePoint limit, Duration correction) {
    if (time && *time < limit) {
        time = *time - correction;
    }
}

/// Tells whether @p rule matches an alert of @p type about @p subject.
bool ruleMatches(const IgnoreRule& rule, AlertType type, const Subject& subject) {
    return (!rule.type || *rule.type == type) && (!rule.subject || *rule.subject == subject);
}

/// Cuts the summary and the details to the limits of the AlertManager.
void limitContent(std::string& summary, Details& details) {
    summary = cutUtf8(summary, AlertManager::kMaxSummaryBytes);
    if (details.size() > AlertManager::kMaxDetails) {
        // A new vector, so that the allocation of a long list is freed.
        details = Details(std::make_move_iterator(details.begin()),
                          std::make_move_iterator(details.begin() + AlertManager::kMaxDetails));
    }
    for (Detail& detail : details) {
        detail.key = cutUtf8(detail.key, AlertManager::kMaxDetailKeyBytes);
        detail.value = cutUtf8(detail.value, AlertManager::kMaxDetailValueBytes);
    }
}

/// Aborts unless @p subject and @p key are within the bounds that set() and fire() state.
void checkIdentity(const Subject& subject, std::string_view key) {
    if (!subjectWithinBounds(subject) || key.size() > AlertManager::kMaxKeyBytes) {
        contractViolation("AlertManager: the subject or the key is too long");
    }
}

}  // namespace

bool subjectWithinBounds(const Subject& subject) {
    if (const auto* port = std::get_if<PortRef>(&subject)) {
        return port->switch_id.size() <= kMaxTextBytes && port->name.size() <= kMaxTextBytes;
    }
    if (const auto* sw = std::get_if<SwitchId>(&subject)) {
        return sw->id.size() <= kMaxTextBytes;
    }
    if (const auto* network = std::get_if<NetworkName>(&subject)) {
        return network->name.size() <= kMaxTextBytes;
    }
    return true;
}

bool openedLater(const Alert& a, const Alert& b) {
    return a.first != b.first ? a.first > b.first : a.id > b.id;
}

bool isOpen(const Alert& alert) {
    return alertTypeInfo(alert.type).kind == AlertKind::kCondition && !alert.resolved;
}

AlertManager::AlertManager(const Clock& clock,
                           std::move_only_function<void(const Alert&, AlertEvent)> notify,
                           size_t max_alerts, IdSource ids)
    : clock_(clock),
      notify_(std::move(notify)),
      start_(clock.monotonicNow()),
      alerts_(max_alerts),
      ids_(std::move(ids)) {}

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

void AlertManager::openAlert(AlertType type, const Subject& subject, std::string_view key,
                             std::string summary, Details details,
                             std::optional<Severity> severity) {
    if (alerts_.full()) {
        // Open alerts are never evicted. The victim is the closed alert that opened longest ago
        // (ties go to the lowest id).
        const std::optional<uint64_t> victim = alerts_.victim([](uint64_t, const Alert& alert) {
            return isOpen(alert) ? std::nullopt : std::optional(alert.first);
        });
        if (!victim) {
            ++alerts_dropped_;
            return;
        }
        alerts_.erase(*victim);
    }
    limitContent(summary, details);
    const TimePoint now = clock_.monotonicNow();
    uint64_t id = ids_();
    while (alerts_.find(id) != nullptr) {
        id = ids_();
    }
    Alert* alert =
        alerts_.insert(id, Alert{.id = id,
                                 .type = type,
                                 .severity = severity.value_or(alertTypeInfo(type).severity),
                                 .peak = severity.value_or(alertTypeInfo(type).severity),
                                 .subject = subject,
                                 .key = std::string(key),
                                 .summary = std::move(summary),
                                 .details = std::move(details),
                                 .first = now,
                                 .last = now,
                                 .count = 1,
                                 .resolved = std::nullopt,
                                 .closure = Closure::kRecovered,
                                 .resolving_since = std::nullopt,
                                 .acked = std::nullopt});
    notify_(*alert, AlertEvent::kOpened);
}

void AlertManager::set(AlertType type, const Subject& subject, std::string_view key, bool active,
                       std::string summary, Details details, std::optional<Severity> severity) {
    if (alertTypeInfo(type).kind != AlertKind::kCondition) {
        contractViolation("AlertManager::set: not a condition type");
    }
    checkIdentity(subject, key);
    const TimePoint now = clock_.monotonicNow();
    Alert* open = findOpen(type, subject, key);
    if (active) {
        if (open != nullptr) {
            // A held resolution is cancelled silently, and the acknowledgement with it. That is a
            // repeat of the condition, a report of one that stays active only moves the time.
            if (open->resolving_since) {
                open->resolving_since.reset();
                open->acked.reset();
                ++open->count;
            }
            open->last = now;
            if (severity && *severity != open->severity) {
                open->severity = *severity;
                open->peak = std::max(open->peak, *severity);
                limitContent(summary, details);
                open->summary = std::move(summary);
                open->details = std::move(details);
                notify_(*open, AlertEvent::kChanged);
            }
        } else if (!ignored(type, subject)) {
            openAlert(type, subject, key, std::move(summary), std::move(details), severity);
        }
    } else if (open != nullptr && !open->resolving_since) {
        if (flap_window_ <= Duration::zero() || alertTypeInfo(type).sustained) {
            close(*open, now, Closure::kRecovered);
        } else {
            open->resolving_since = now;
        }
    }
}

void AlertManager::fire(AlertType type, const Subject& subject, std::string_view key,
                        std::string summary, Details details) {
    const AlertTypeInfo& info = alertTypeInfo(type);
    if (info.kind != AlertKind::kOneOff) {
        contractViolation("AlertManager::fire: not a one-off type");
    }
    checkIdentity(subject, key);
    const TimePoint now = clock_.monotonicNow();
    // The newest unacknowledged alert of the same kind, if it is still inside the window.
    Alert* recent = nullptr;
    alerts_.forEach([&](uint64_t, Alert& alert) {
        if (alert.type == type && alert.subject == subject && alert.key == key && !alert.acked &&
            now - alert.first < info.window && (recent == nullptr || openedLater(alert, *recent))) {
            recent = &alert;
        }
    });
    if (recent != nullptr) {
        ++recent->count;
        recent->last = now;
    } else if (!ignored(type, subject)) {
        openAlert(type, subject, key, std::move(summary), std::move(details), std::nullopt);
    }
}

void AlertManager::close(Alert& alert, TimePoint when, Closure closure) {
    // A resolution on hold means that the condition had already ended.
    if (alert.resolving_since) {
        when = *alert.resolving_since;
        closure = Closure::kRecovered;
    }
    alert.resolved = when;
    alert.closure = closure;
    alert.resolving_since.reset();
    notify_(alert, AlertEvent::kResolved);
}

template <typename Pred>
size_t AlertManager::resolveMatching(Pred matches, Closure closure) {
    const TimePoint now = clock_.monotonicNow();
    std::vector<uint64_t> ids;
    alerts_.forEach([&](uint64_t id, const Alert& alert) {
        if (isOpen(alert) && matches(alert)) {
            ids.push_back(id);
        }
    });
    for (const uint64_t id : ids) {
        close(*alerts_.find(id), now, closure);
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
        close(*alerts_.find(id), now, Closure::kRecovered);
    }
}

void AlertManager::resolveSubject(const Subject& subject) {
    resolveUntracked([&](const Alert& alert) { return alert.subject == subject; });
}

size_t AlertManager::resolveUntracked(std::move_only_function<bool(const Alert&)> matches) {
    return resolveMatching([&](const Alert& alert) { return matches(alert); }, Closure::kUntracked);
}

std::optional<uint32_t> AlertManager::addIgnore(std::optional<AlertType> type,
                                                std::optional<Subject> subject) {
    const auto equal = std::ranges::find_if(rules_, [&](const IgnoreRule& rule) {
        return rule.type == type && rule.subject == subject;
    });
    if (equal != rules_.end()) {
        return equal->id;
    }
    if (rules_.size() >= max_ignore_rules_) {
        return std::nullopt;
    }
    const uint32_t id = next_rule_id_++;
    const IgnoreRule& rule =
        rules_.emplace_back(IgnoreRule{.id = id, .type = type, .subject = std::move(subject)});
    resolveMatching(
        [&](const Alert& alert) { return ruleMatches(rule, alert.type, alert.subject); },
        Closure::kIgnored);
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
    return true;
}

bool AlertManager::restoreRule(IgnoreRule rule) {
    if (rules_.size() >= kMaxIgnoreRules) {
        return false;
    }
    next_rule_id_ = std::max(next_rule_id_, rule.id + 1);
    rules_.push_back(std::move(rule));
    return true;
}

bool AlertManager::restore(Alert alert) {
    if (alerts_.full() || alerts_.find(alert.id) != nullptr) {
        return false;
    }
    limitContent(alert.summary, alert.details);
    alert.resolving_since.reset();
    // The alert may be older than the rules, which are saved as soon as they are added.
    if (isOpen(alert) && ignored(alert.type, alert.subject)) {
        alert.resolved = clock_.monotonicNow();
        alert.closure = Closure::kIgnored;
    }
    const uint64_t id = alert.id;
    alerts_.insert(id, std::move(alert));
    return true;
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
