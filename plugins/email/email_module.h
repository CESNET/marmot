#pragma once

#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"
#include "email/email_type.h"
#include "modules/sinks/notifier.h"

namespace marmot::email {

/// The module `email`. It adds the channel type `email` to the Notifier when it starts and
/// removes it when it stops, which destroys the channels of that type. It raises no alerts, and
/// the configuration of the channels is in the `notifier` sections.
///
/// It fails to start without a Notifier in its Context, or if the name of the type is taken.
class EmailModule final : public Module {
  public:
    std::string_view name() const override;
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override;

  private:
    Notifier* notifier_ = nullptr;     ///< Where the type is added, null while stopped.
    std::unique_ptr<EmailType> type_;  ///< The type, made when the module starts.
};

}  // namespace marmot::email
