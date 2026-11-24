#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/module.h"
#include "core/options.h"

namespace marmot {

/// Reads the options of a module from its ModuleConfig, with a default for each.
///
/// An option that is not set gives the default. One that is not a plain number, is out of
/// bounds or has several values gives the default too, as does a value that is not a severity
/// name, and its name is remembered for message().
class OptionReader {
  public:
    /// Creates a reader of @p config, which has to outlive the reader.
    explicit OptionReader(const ModuleConfig& config) : config_(config) {}

    /// Reads the flag @p name, which is 1, true, yes, on or enabled, or 0, false, no, off or
    /// disabled.
    bool flag(std::string_view name, bool fallback);

    /// Reads the text option @p name, which may be empty.
    std::string text(std::string_view name, std::string fallback);

    /// Reads the option @p name as a severity, `info`, `warning` or `critical`.
    Severity severity(std::string_view name, Severity fallback);

    /// Reads the integer option @p name from @p minimum to @p maximum.
    uint64_t number(std::string_view name, uint64_t minimum, uint64_t maximum, uint64_t fallback);

    /// Reads the option @p name as minutes from @p minimum to @p maximum.
    Duration minutes(std::string_view name, uint64_t minimum, uint64_t maximum, Duration fallback);

    /// Reads the option @p name as hours from @p minimum to @p maximum.
    Duration hours(std::string_view name, uint64_t minimum, uint64_t maximum, Duration fallback);

    /// Reads the option @p name as a hold time in minutes from 1 to 1440, which defaults to the
    /// hold time of the configuration.
    Duration hold(std::string_view name) { return minutes(name, 1, 1440, config_.default_hold); }

    /// Returns the text for the status message that names the ignored options, empty if none.
    std::string message() const;

  private:
    /// Returns the value of @p result, or std::nullopt if it is absent. An invalid option is
    /// noted as ignored.
    template <typename T>
    std::optional<T> value(const OptionResult<T>& result, std::string_view name);

    /// Reads the integer option @p name, or returns std::nullopt if it is not set or ignored.
    std::optional<uint64_t> parse(std::string_view name, uint64_t minimum, uint64_t maximum);

    /// Notes that the option @p name was ignored.
    void ignore(std::string_view name);

    const ModuleConfig& config_;  ///< What is read.
    std::string ignored_;         ///< Names of the ignored options, separated by commas.
};

}  // namespace marmot
