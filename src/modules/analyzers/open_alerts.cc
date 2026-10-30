#include "modules/analyzers/open_alerts.h"

#include <cstdint>
#include <vector>

#include "core/alert_manager.h"
#include "core/alert_type.h"

namespace marmot {

std::vector<Alert> openAlerts(const AlertManager& alerts, AlertType type) {
    std::vector<Alert> found;
    alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == type && isOpen(alert)) {
            found.push_back(alert);
        }
    });
    return found;
}

void resolveOpen(AlertManager& alerts, AlertType type) {
    for (const Alert& alert : openAlerts(alerts, type)) {
        alerts.set(type, alert.subject, alert.key, false);
    }
}

}  // namespace marmot
