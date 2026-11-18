#include "modules/analyzers/port_text.h"

#include <string>

#include "core/alert_manager.h"
#include "core/subject.h"

namespace marmot {

std::string portText(const PortRef& port) {
    return port.switch_id.empty() ? port.name : port.switch_id + " " + port.name;
}

Details portDetails(const PortRef& port) {
    Details details = {{"port", port.name}};
    if (!port.switch_id.empty()) {
        details.push_back({"switch", port.switch_id});
    }
    return details;
}

}  // namespace marmot
