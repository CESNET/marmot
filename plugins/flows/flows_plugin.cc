// The entry of the flows plugin.

#include <array>
#include <memory>

#include "core/module.h"
#include "core/plugin.h"
#include "flows/flows_module.h"

namespace marmot::flows {
namespace {

/// Creates the module of this plugin.
std::unique_ptr<Module> createFlows() { return std::make_unique<FlowsModule>(); }

constexpr std::array<ModuleFactory, 1> kFactories = {&createFlows};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = kFactories.size(),
                           .factories = kFactories.data(),
                           .channel_type_count = 0,
                           .channel_types = nullptr};

}  // namespace
}  // namespace marmot::flows

MARMOT_DEFINE_PLUGIN(marmot::flows::kInfo)
