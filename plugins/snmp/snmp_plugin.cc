// The entry of the snmp plugin.

#include <array>
#include <memory>

#include "core/module.h"
#include "core/plugin.h"
#include "snmp/snmp_module.h"

namespace marmot::snmp {
namespace {

/// Creates the module of this plugin.
std::unique_ptr<Module> createSnmp() { return std::make_unique<SnmpModule>(); }

constexpr std::array<ModuleFactory, 1> kFactories = {&createSnmp};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = kFactories.size(),
                           .factories = kFactories.data(),
                           .channel_type_count = 0,
                           .channel_types = nullptr};

}  // namespace
}  // namespace marmot::snmp

MARMOT_DEFINE_PLUGIN(marmot::snmp::kInfo)
