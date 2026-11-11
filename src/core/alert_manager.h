#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/capped.h"
#include "core/clock.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "core/tuning.h"

namespace marmot {

/// One line of the details of an alert, such as `ip` and `192.168.1.23`.
///
/// The key is a fixed name that the producer chooses, never network data, so the keys of an alert
/// are unique and their order is kept in the JSON object that the details are saved and shown as.
struct Detail {
    std::string key;    ///< Name of the line.
    std::string value;  ///< Text of the line.
};

/// The details of an alert, in the order that the producer gave.
using Details = std::vector<Detail>;

/// Tells whether the strings of @p subject are at most kMaxTextBytes long, which is what the
/// Inventory cuts the names of switches, ports and networks to.
///
/// The subject of an alert is an identity, so a longer one is refused instead of cut, which could
/// make two subjects one.
bool subjectWithinBounds(const Subject& subject);

/// How a condition alert was closed.
enum class Closure : uint8_t {
    kRecovered,    ///< The condition ended.
    kIgnored,      ///< An ignore rule closed it.
    kUntracked,    ///< Nothing can tell the state any more (the subject or the rule is gone).
    kDisregarded,  ///< The user accepted the state with disregard().
};

/// Why the AlertManager hands an alert to the sinks.
enum class AlertEvent : uint8_t {
    kOpened,    ///< The alert opened, or a one-off alert happened.
    kResolved,  ///< The condition alert closed, @c closure tells how.
    kChanged,   ///< The severity of an open condition alert changed.
};

/// A problem or an event worth the user's attention.
struct Alert {
    uint64_t id = 0;  ///< Identifies the alert, random and unique in the history.
    AlertType type = AlertType::kNewDevice;  ///< What happened.
    /// The current severity: from the type or set(), changed by a fold with another one.
    Severity severity = Severity::kInfo;
    Severity peak = Severity::kInfo;  ///< The highest severity that the alert reached.
    Subject subject;                  ///< What it is about, within subjectWithinBounds().
    /// Tells apart several alerts of a subject, at most AlertManager::kMaxKeyBytes.
    std::string key;
    std::string summary;  ///< One line for people (may be empty).
    Details details;      ///< More lines for people (may be empty).
    TimePoint first;      ///< When it opened.
    TimePoint last;       ///< Latest repeat or fold.
    uint32_t count = 1;   ///< Opening plus repeats (of a condition, the cancelled holds).
    std::optional<TimePoint> resolved;      ///< When a condition ended.
    Closure closure = Closure::kRecovered;  ///< How it ended, meaningful when @c resolved is set.
    std::optional<TimePoint> resolving_since;  ///< Resolution on hold since (RAM only).
};

/// Tells whether @p alert is an unresolved condition.
///
/// One-off alerts are never open.
bool isOpen(const Alert& alert);

/// A user rule that stops matching alerts from opening.
///
/// An empty field matches anything, so a rule with both empty matches everything.
struct IgnoreRule {
    uint32_t id = 0;                 ///< Identifies the rule.
    std::optional<AlertType> type;   ///< Alert type to ignore.
    std::optional<Subject> subject;  ///< Subject to ignore.
};

/// Tells whether @p a opened later than @p b, with the higher id deciding a tie.
///
/// Ids are random, so the age of an alert is told by when it opened.
bool openedLater(const Alert& a, const Alert& b);

/// Hands out the ids of new alerts, each in [1, kIdEnd). randomId() is the real one.
using IdSource = std::move_only_function<uint64_t()>;

/// Owns the lifecycle of alerts.
///
/// Opens, folds, resolves and de-duplicates alerts and keeps a bounded history.
/// It knows nothing about devices or ports: analyzers tell it what is wrong. Condition alerts
/// are driven by set(), one-off alerts by fire().
class AlertManager {
  public:
    /// Most ignore rules that a restore holds, and the largest limit of setMaxIgnoreRules().
    static constexpr size_t kMaxIgnoreRules = 1000;
    /// Longest key of an alert in bytes. Keys are fixed names of the producers, so a longer one is
    /// a programming error, and a saved alert with a longer one is not restored.
    static constexpr size_t kMaxKeyBytes = 64;
    /// Longest summary of an alert in bytes, longer text is cut.
    static constexpr size_t kMaxSummaryBytes = 256;
    /// Most details of an alert, further ones are dropped.
    static constexpr size_t kMaxDetails = 8;
    /// Longest detail key in bytes, longer text is cut.
    static constexpr size_t kMaxDetailKeyBytes = 32;
    /// Longest detail value in bytes, longer text is cut.
    static constexpr size_t kMaxDetailValueBytes = 128;
    /// Limit of the ignore rules that addIgnore() adds until setMaxIgnoreRules() changes it.
    static constexpr size_t kDefaultIgnoreRules = 100;

    /// Creates an empty manager.
    /// @param clock Source of the alert times.
    /// @param notify Hands alerts to the sinks: called when an alert opens and when it closes
    /// (the event tells which) and when its severity changes, not for folds, holds and the
    /// resolution of a restored alert.
    /// @param max_alerts Size of the history, at least 1.
    /// @param ids Source of the alert ids. A number that is already in the history is not used,
    /// the next one is taken.
    AlertManager(const Clock& clock, std::move_only_function<void(const Alert&, AlertEvent)> notify,
                 size_t max_alerts, IdSource ids);

    AlertManager(const AlertManager&) = delete;
    AlertManager& operator=(const AlertManager&) = delete;
    ~AlertManager() = default;

    /// Reports whether a condition holds. The type must be a condition (aborts otherwise), the
    /// subject must be within subjectWithinBounds() and the key at most kMaxKeyBytes (aborts
    /// otherwise), because the Inventory has cut the subjects and the keys are fixed names.
    ///
    /// Active: folds into the open alert of the same type, subject and key, or else opens an
    /// alert unless an ignore rule matches. A fold moves `last` and counts only if it cancels a
    /// held resolution, which it does silently, so a condition that is reported on every
    /// evaluation does not grow its count. Inactive: resolves the open alert at once if the flap
    /// window is zero or the type is sustained (AlertTypeInfo::sustained), else puts its resolution
    /// on hold, and expire() resolves it after the window.
    ///
    /// The @p summary and @p details are used only when a new alert opens or the severity of an
    /// open one changes, and they are ignored when inactive. Like for fire(), they may
    /// include text from the network and are cut to the limits above. A new alert gets the
    /// severity @p severity if there is one, else the default severity of the type.
    ///
    /// A fold with a @p severity other than the open alert's (higher or lower) changes the
    /// severity, replaces the summary and the details (cut to the limits above), raises the peak
    /// and notifies with AlertEvent::kChanged, so one alert follows a condition with levels. A
    /// fold without a severity, or with the same one, keeps the content and sends nothing.
    void set(AlertType type, const Subject& subject, std::string_view key, bool active,
             std::string summary = {}, Details details = {},
             std::optional<Severity> severity = std::nullopt);

    /// Sets the flap window of Tuning, for a reload of the configuration. expire() reads it, so
    /// it applies to the holds that are already running.
    void setTuning(const Tuning& tuning) { flap_window_ = tuning.flap_window; }

    /// Sets the limit of the rules that addIgnore() adds, for a reload of the configuration. A
    /// lower limit than the number of rules keeps them and refuses new ones.
    void setMaxIgnoreRules(size_t count) { max_ignore_rules_ = count; }

    /// Reports an event. The type must be a one-off type (aborts otherwise), the subject and the
    /// key must be within the bounds that set() states (aborts otherwise).
    ///
    /// A repeat of an alert of the same type, subject and key within the type's window only
    /// counts and keeps the summary and details of the alert. Otherwise a new alert opens with
    /// @p summary and @p details, unless an ignore rule matches. The summary and the values may
    /// include text from the network, they are cut to the limits above. The detail keys are
    /// fixed, unique names of the producer, because the details are saved as a JSON object.
    void fire(AlertType type, const Subject& subject, std::string_view key, std::string summary,
              Details details);

    /// Resolves held alerts whose flap window has passed. Call it every minute.
    void expire();

    /// Closes all open alerts of a subject that left the Inventory as untracked, without a hold.
    void resolveSubject(const Subject& subject);

    /// Closes the open alerts that @p matches accepts as untracked, without a hold. The user saw
    /// them open, so they get the resolution message.
    /// @return The number of alerts closed.
    size_t resolveUntracked(std::move_only_function<bool(const Alert&)> matches);

    /// Closes an open alert as disregarded now, without a hold, and notifies the sinks with the
    /// resolution message. A held resolution is dropped, the user decided before it ended.
    ///
    /// The manager only closes the alert. The analyzer that owns the type learns of it from the
    /// event AlertDisregarded, which the caller publishes.
    /// @return False if there is no alert with the id, it is not open or its type is not
    /// AlertTypeInfo::disregardable.
    bool disregard(uint64_t id);

    /// Adds an ignore rule and closes the open alerts it matches as ignored, with the message. A
    /// rule with the same type and subject is not added again (its id is returned), so a retry is
    /// safe.
    /// @return The rule id, or nullopt if a new rule would exceed the limit of the rules.
    std::optional<uint32_t> addIgnore(std::optional<AlertType> type,
                                      std::optional<Subject> subject);

    /// Removes a rule (alerts it suppressed are not recovered).
    /// @return Whether the rule existed.
    bool removeIgnore(uint32_t id);

    /// Loads a saved ignore rule, without notifying. Call it on a fresh manager, before restore().
    /// @return False if the rule was not kept because kMaxIgnoreRules rules are held.
    bool restoreRule(IgnoreRule rule);

    /// Loads a saved alert, without notifying. Call it on a fresh manager, after the rules.
    ///
    /// The summary and the details are cut to the limits before the alert is kept, and a hold of
    /// the resolution is dropped. An open alert that a restored rule matches is closed as ignored,
    /// without a message (it may have been sent before a crash).
    /// @return False if the alert was not kept because its id is in the history or it is full.
    bool restore(Alert alert);

    /// Moves every stored time earlier than the construction of the manager back by
    /// @p correction, for times loaded with an estimated clock offset.
    void correctTimes(Duration correction);

    /// Returns the alert, or nullptr.
    const Alert* find(uint64_t id) const { return alerts_.find(id); }
    /// Returns the history by id.
    const CappedMap<uint64_t, Alert>& alerts() const { return alerts_; }
    /// Returns the construction time, the limit that correctTimes() corrects times before.
    TimePoint started() const { return start_; }
    /// Returns the ignore rules.
    const std::vector<IgnoreRule>& ignoreRules() const { return rules_; }
    /// Returns how many new alerts were dropped because all history entries were open.
    uint64_t alertsDropped() const { return alerts_dropped_; }

  private:
    /// Returns the open alert of a condition, or nullptr.
    Alert* findOpen(AlertType type, const Subject& subject, std::string_view key);
    /// Tells whether an ignore rule matches.
    bool ignored(AlertType type, const Subject& subject) const;
    /// Opens a new alert and notifies, or counts a drop if the history is full of open ones.
    void openAlert(AlertType type, const Subject& subject, std::string_view key,
                   std::string summary, Details details, std::optional<Severity> severity);
    /// Closes @p alert at @p when with @p closure and notifies the sinks. An alert whose
    /// resolution is on hold closes as recovered at the start of the hold, because its condition
    /// had already ended, unless the closure is Closure::kDisregarded.
    void close(Alert& alert, TimePoint when, Closure closure);
    /// Closes the open alerts that @p matches accepts with @p closure and notifies the sinks.
    /// @return The number of alerts closed.
    template <typename Pred>
    size_t resolveMatching(Pred matches, Closure closure);

    const Clock& clock_;  ///< Source of the alert times.
    std::move_only_function<void(const Alert&, AlertEvent)> notify_;  ///< Hand-off to the sinks.
    TimePoint start_;                                                 ///< Construction time.
    Duration flap_window_ = Tuning{}.flap_window;  ///< How long a resolution is held back.
    CappedMap<uint64_t, Alert> alerts_;  ///< The history (evicts the oldest closed alert).
    size_t max_ignore_rules_ = kDefaultIgnoreRules;  ///< Limit for addIgnore().
    std::vector<IgnoreRule> rules_;                  ///< Applied when an alert would open.
    IdSource ids_;                                   ///< Source of the alert ids.
    uint32_t next_rule_id_ = 1;                      ///< Next rule id.
    uint64_t alerts_dropped_ = 0;                    ///< For the health report.
};

}  // namespace marmot
