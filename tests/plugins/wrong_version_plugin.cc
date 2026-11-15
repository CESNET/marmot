// A plugin that was built for another version of the plugin interface.

#include "core/plugin.h"

namespace marmot {
namespace {

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion + 1000,
                           .factory_count = 0,
                           .factories = nullptr,
                           .channel_type_count = 0,
                           .channel_types = nullptr};

}  // namespace
}  // namespace marmot

MARMOT_DEFINE_PLUGIN(marmot::kInfo)
