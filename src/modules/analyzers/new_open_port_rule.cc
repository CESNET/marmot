#include "modules/analyzers/new_open_port_rule.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>
#include <utility>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

NewOpenPortRule::NewOpenPortRule(Context& context, ModuleStatus& status)
    : context_(context), status_(status) {
    service_opened_ = context.core.bus.subscribe<ServiceOpened>(
        [this](const ServiceOpened& opened) { onServiceOpened(opened.mac, opened.tcp_port); });
}

void NewOpenPortRule::configure(OptionReader& options, const ModuleConfig& /*config*/) {
    enabled_ = options.flag("new_open_port_enabled", true);
    learning_ = options.hours("service_learning_h", 1, 720, std::chrono::hours{24});
}

void NewOpenPortRule::onServiceOpened(const MacAddr& mac, uint16_t port) {
    const Device* device = context_.core.inventory.device(mac);
    if (!enabled_ || device == nullptr) {
        return;
    }
    // The services of the first hours are the ones the device runs, a later one is news.
    const TimePoint now = context_.clock.monotonicNow();
    TimePoint oldest = now;
    device->services.forEach([&](uint16_t, const ServiceInfo& service) {
        oldest = std::min(oldest, service.first_seen);
    });
    if (now - oldest < learning_) {
        return;
    }
    const std::string port_text = std::to_string(port);
    Details details = {{"mac", mac.toString()}, {"port", port_text}};
    const ServiceInfo* service = device->services.find(port);
    if (service != nullptr && !service->banner.empty()) {
        details.push_back({"banner", service->banner});
    }
    context_.core.alerts.fire(
        kType, mac, port_text,
        context_.core.inventory.displayName(mac) + " opened TCP port " + port_text,
        std::move(details));
    countAlert(status_, now);
}

}  // namespace marmot
