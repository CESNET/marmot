// The entry of the email plugin.

#include <array>
#include <memory>

#include "core/module.h"
#include "core/plugin.h"
#include "email/email_module.h"

namespace marmot::email {
namespace {

/// Creates the module of this plugin.
std::unique_ptr<Module> createEmail() { return std::make_unique<EmailModule>(); }

constexpr std::array<ModuleFactory, 1> kFactories = {&createEmail};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = kFactories.size(),
                           .factories = kFactories.data()};

}  // namespace
}  // namespace marmot::email

MARMOT_DEFINE_PLUGIN(marmot::email::kInfo)
