#pragma once

#include <vector>

#include "core/alert_manager.h"
#include "core/alert_type.h"

namespace marmot {

/// Returns the open alerts of the condition @p type, as copies, because the caller changes the
/// AlertManager.
std::vector<Alert> openAlerts(const AlertManager& alerts, AlertType type);

/// Closes every open alert of the condition @p type at once as untracked, for a rule that was
/// disabled.
void resolveOpen(AlertManager& alerts, AlertType type);

}  // namespace marmot
