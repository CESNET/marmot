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
#include "core/subject.h"
#include "core/tuning.h"

namespace marmot {

/// A problem or an event worth the user's attention.
struct Alert {
    uint64_t id = 0;  ///< Identifies the alert, random and unique in the history.
    /// Number of the latest change in this run, for clients that poll for changes. 0 for an alert
    /// that was loaded and has not changed since.
    uint64_t seq = 0;
    AlertType type = AlertType::kNewDevice;    ///< What happened.
    Severity severity = Severity::kInfo;       ///< Copied from the type when the alert opens.
    Subject subject;                           ///< What it is about.
    std::string key;                           ///< Tells apart several alerts of a subject.
    TimePoint first;                           ///< When it opened.
    TimePoint last;                            ///< Latest repeat or fold.
    uint32_t count = 1;                        ///< Opening plus repeats folded into it.
    std::optional<TimePoint> resolved;         ///< When a condition ended.
    std::optional<TimePoint> resolving_since;  ///< Resolution on hold since (RAM only).
    std::optional<TimePoint> acked;            ///< When the user acknowledged it.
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

/// The saved state of an AlertManager.
struct AlertSnapshot {
    std::vector<Alert> alerts;      ///< The history.
    std::vector<IgnoreRule> rules;  ///< The ignore rules.
};

/// Hands out the ids of new alerts, each in [1, kIdEnd). randomId() is the real one.
using IdSource = std::move_only_function<uint64_t()>;

/// Owns the lifecycle of alerts.
///
/// Opens, folds, resolves, de-duplicates and acknowledges alerts and keeps a bounded history.
/// It knows nothing about devices or ports: analyzers tell it what is wrong. Condition alerts
/// are driven by set(), one-off alerts by fire().
class AlertManager {
  public:
    /// Maximum number of ignore rules.
    static constexpr size_t kMaxIgnoreRules = 100;

    /// Creates an empty manager.
    /// @param clock Source of the alert times.
    /// @param notify Hands alerts to the sinks: called when an alert opens and when a
    /// resolution is sent (@c resolved tells which), not for folds, holds, acknowledgements
    /// and silent resolutions.
    /// @param max_alerts Size of the history, at least 1.
    /// @param ids Source of the alert ids. A number that is already in the history is not used,
    /// the next one is taken. The run id (see run()) always comes from randomId(), not from this.
    AlertManager(const Clock& clock, std::move_only_function<void(const Alert&)> notify,
                 size_t max_alerts, IdSource ids);

    AlertManager(const AlertManager&) = delete;
    AlertManager& operator=(const AlertManager&) = delete;
    ~AlertManager() = default;

    /// Reports whether a condition holds. The type must be a condition (aborts otherwise).
    ///
    /// Active: folds into the open alert of the same type, subject and key, cancelling a held
    /// resolution silently, or else opens an alert unless an ignore rule matches. Inactive:
    /// puts the open alert's resolution on hold, and expire() resolves it after the flap window
    /// (at once if that is zero).
    void set(AlertType type, const Subject& subject, std::string_view key, bool active);

    /// Sets the flap window of Tuning, for a reload of the configuration. expire() reads it, so
    /// it applies to the holds that are already running.
    void setTuning(const Tuning& tuning) { flap_window_ = tuning.flap_window; }

    /// Reports an event. The type must be a one-off type (aborts otherwise).
    ///
    /// A repeat of an unacknowledged alert of the same type, subject and key within the type's
    /// window only counts. Otherwise a new alert opens, unless an ignore rule matches.
    void fire(AlertType type, const Subject& subject, std::string_view key);

    /// Resolves held alerts whose flap window has passed. Call it every minute.
    void expire();

    /// Resolves all open alerts of a subject that left the Inventory, without a hold.
    ///
    /// The user saw these alerts open, so they get the resolution message.
    void resolveSubject(const Subject& subject);

    /// Resolves the open alerts that @p matches accepts, without a message.
    /// @return The number of alerts resolved.
    size_t resolveSilently(std::move_only_function<bool(const Alert&)> matches);

    /// Adds an ignore rule and silently resolves the open alerts it matches. A rule with the
    /// same type and subject is not added again (its id is returned), so a retry is safe.
    /// @return The rule id, or nullopt if a new rule would exceed kMaxIgnoreRules.
    std::optional<uint32_t> addIgnore(std::optional<AlertType> type,
                                      std::optional<Subject> subject);

    /// Removes a rule (alerts it suppressed are not recovered).
    /// @return Whether the rule existed.
    bool removeIgnore(uint32_t id);

    /// Marks any alert as acknowledged.
    /// @return False if there is no such alert.
    bool acknowledge(uint64_t id);

    /// Loads saved state, without notifying. Call it on a fresh manager.
    ///
    /// Open alerts stay open. The alerts count as not changed in this run (sequence number 0).
    /// @return False if the alerts or rules did not all fit.
    bool restore(AlertSnapshot snapshot);

    /// Moves every stored time earlier than the construction of the manager back by
    /// @p correction, for times loaded with an estimated clock offset.
    void correctTimes(Duration correction);

    /// Returns the alert, or nullptr.
    const Alert* find(uint64_t id) const { return alerts_.find(id); }
    /// Returns the history by id.
    const CappedMap<uint64_t, Alert>& alerts() const { return alerts_; }
    /// Returns the random number that tells this run from the others, in [1, kIdEnd).
    ///
    /// Sequence numbers start at 1 in every run, so a client that polls for changes starts over
    /// when the run changes.
    uint64_t run() const { return run_; }
    /// Returns the sequence number the next change gets.
    uint64_t nextSeq() const { return next_seq_; }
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
    void openAlert(AlertType type, const Subject& subject, std::string_view key);
    /// Resolves the open alerts that @p matches accepts, optionally notifying the sinks.
    /// @return The number of alerts resolved.
    template <typename Pred>
    size_t resolveMatching(Pred matches, bool notify_sinks);
    /// Gives @p alert the next change number.
    void bump(Alert& alert);

    const Clock& clock_;                                  ///< Source of the alert times.
    std::move_only_function<void(const Alert&)> notify_;  ///< Hand-off to the sinks.
    TimePoint start_;                                     ///< Construction time.
    Duration flap_window_ = Tuning{}.flap_window;         ///< How long a resolution is held back.
    CappedMap<uint64_t, Alert> alerts_;  ///< The history (evicts the oldest closed alert).
    std::vector<IgnoreRule> rules_;      ///< Applied when an alert would open.
    IdSource ids_;                       ///< Source of the alert ids.
    uint64_t run_;                       ///< See run().
    uint64_t next_seq_ = 1;              ///< Next change number.
    uint32_t next_rule_id_ = 1;          ///< Next rule id.
    uint64_t alerts_dropped_ = 0;        ///< For the health report.
};

}  // namespace marmot
