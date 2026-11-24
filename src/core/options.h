#pragma once

#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"

namespace marmot {

/// The options of a section by name. A plain option has one value, a list has several.
using Options = std::map<std::string, std::vector<std::string>>;

/// The result of reading an option: std::nullopt if it is not set, the value if it is valid, or
/// why it is not. The message names the option and never its value, which may be a secret.
template <typename T>
using OptionResult = std::expected<std::optional<T>, std::string>;

/// Reads the option @p name as text. It has to have exactly one value, which may be empty. The
/// map does not keep whether a value came from `option` or `list`, so both are accepted.
OptionResult<std::string> textOption(const Options& options, std::string_view name);

/// Reads the option @p name as a number from @p minimum to @p maximum. A @p maximum of
/// UINT64_MAX means that there is no upper bound.
OptionResult<uint64_t> numberOption(const Options& options, std::string_view name, uint64_t minimum,
                                    uint64_t maximum);

/// Reads the flag @p name, which is 1, true, yes, on or enabled, or 0, false, no, off or
/// disabled.
OptionResult<bool> flagOption(const Options& options, std::string_view name);

/// Reads the severity @p name, which is `info`, `warning` or `critical`.
OptionResult<Severity> severityOption(const Options& options, std::string_view name);

}  // namespace marmot
