#include "email/email_module.h"

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"
#include "email/email_type.h"
#include "modules/sinks/notifier.h"

namespace marmot::email {

std::string_view EmailModule::name() const { return "email"; }

std::expected<void, std::string> EmailModule::start(Context& context) {
    if (context.notifier == nullptr) {
        return std::unexpected("there is no notifier to add the channel type to");
    }
    auto type = std::make_unique<EmailType>(context.clock);
    if (!context.notifier->addType(*type)) {
        return std::unexpected("a channel type called email exists already");
    }
    type_ = std::move(type);
    notifier_ = context.notifier;
    return {};
}

void EmailModule::reload(const ModuleConfig& /*config*/) {}

void EmailModule::stop() {
    if (notifier_ != nullptr) {
        // Before the type goes, so that no channel is left that uses it.
        notifier_->removeType(type_->name());
        notifier_ = nullptr;
        type_.reset();
    }
}

ModuleStatus EmailModule::status() const {
    return ModuleStatus{
        .state = notifier_ != nullptr ? ModuleState::kRunning : ModuleState::kStopped,
        .last_data = std::nullopt,
        .message = "",
        .counters = {}};
}

std::vector<AlertType> EmailModule::alertTypes() const { return {}; }

}  // namespace marmot::email
