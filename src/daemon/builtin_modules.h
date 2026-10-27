#pragma once

#include <memory>
#include <vector>

#include "core/module.h"
#include "openwrt/ubus.h"

namespace marmot {

/// Creates the modules that are built into marmotd, in the order they start.
///
/// The list is where the daemon links the modules of `src/modules`, so the layer below does not
/// know about it. The modules get what they need from the daemon here, such as the ubus
/// connection, which the core does not know. The connection must outlive the modules.
std::vector<std::unique_ptr<Module>> builtInModules(UbusConnection& connection);

}  // namespace marmot
