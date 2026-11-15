// The entry of the email plugin.

#include <array>
#include <memory>

#include "core/clock.h"
#include "core/plugin.h"
#include "email/email_type.h"
#include "modules/sinks/channel.h"

namespace marmot::email {
namespace {

/// Creates the channel type of this plugin.
std::unique_ptr<ChannelType> createEmail(const Clock& clock) {
    return std::make_unique<EmailType>(clock);
}

constexpr std::array<ChannelTypeFactory, 1> kChannelTypes = {&createEmail};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = 0,
                           .factories = nullptr,
                           .channel_type_count = kChannelTypes.size(),
                           .channel_types = kChannelTypes.data()};

}  // namespace
}  // namespace marmot::email

MARMOT_DEFINE_PLUGIN(marmot::email::kInfo)
