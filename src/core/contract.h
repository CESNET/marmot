#pragma once

namespace marmot {

/// Reports a programming error and aborts.
///
/// Used where a caller broke a documented precondition. Prints @p message as one line to stderr.
/// Unlike assert(), it is not removed by NDEBUG.
[[noreturn]] void contractViolation(const char* message);

}  // namespace marmot
