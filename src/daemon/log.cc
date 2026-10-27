#include "daemon/log.h"

#include <sys/syslog.h>

#include <string_view>

namespace marmot {

namespace {

/// Writes @p message to the system log with @p priority.
void write(int priority, std::string_view message) {
    syslog(priority, "%.*s", static_cast<int>(message.size()), message.data());
}

}  // namespace

void logMessage(int priority, std::string_view message) { write(priority, message); }

void initLog(bool to_stderr) {
    openlog("marmotd", LOG_PID | (to_stderr ? LOG_PERROR : 0), LOG_DAEMON);
}

void logInfo(std::string_view message) { write(LOG_INFO, message); }

void logWarning(std::string_view message) { write(LOG_WARNING, message); }

void logError(std::string_view message) { write(LOG_ERR, message); }

}  // namespace marmot
