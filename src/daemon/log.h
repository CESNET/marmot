#pragma once

#include <string_view>

namespace marmot {

/// Opens the system log for marmotd. With @p to_stderr the messages go to stderr too.
void initLog(bool to_stderr);

/// Logs an informational message.
void logInfo(std::string_view message);

/// Logs a warning.
void logWarning(std::string_view message);

/// Logs an error.
void logError(std::string_view message);

}  // namespace marmot
