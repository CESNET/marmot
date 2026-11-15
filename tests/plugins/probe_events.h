#pragma once

#include <string_view>

namespace marmot::test {

/// Records @p event in the log of the host test. The host test executable defines it and the
/// probe plugin calls it, so that the order of events across the plugin boundary can be checked.
__attribute__((visibility("default"))) void probeEvent(std::string_view event);

}  // namespace marmot::test
