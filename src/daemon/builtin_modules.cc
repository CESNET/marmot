#include "daemon/builtin_modules.h"

#include <memory>
#include <vector>

#include "core/module.h"
#include "modules/analyzers/inventory_rules.h"
#include "modules/analyzers/link_rules.h"
#include "modules/analyzers/load_rules.h"
#include "modules/analyzers/resource_rules.h"
#include "modules/sources/dhcp.h"
#include "modules/sources/links.h"
#include "modules/sources/neighbors.h"
#include "modules/sources/system.h"
#include "modules/sources/traffic.h"
#include "modules/sources/wifi.h"
#include "openwrt/ubus.h"

namespace marmot {

std::vector<std::unique_ptr<Module>> builtInModules(UbusConnection& connection) {
    std::vector<std::unique_ptr<Module>> modules;
    // The analyzers subscribe before any source can report, because a lookup on ubus handles the
    // replies of the sources that started earlier.
    modules.push_back(std::make_unique<InventoryRules>());
    modules.push_back(std::make_unique<LinkRules>());
    modules.push_back(std::make_unique<LoadRules>());
    modules.push_back(std::make_unique<ResourceRules>());
    // The sources that report the interfaces come before the ones that need them.
    modules.push_back(std::make_unique<LinksSource>(connection));
    modules.push_back(std::make_unique<NeighborsSource>());
    modules.push_back(std::make_unique<DhcpSource>(connection));
    modules.push_back(std::make_unique<WifiSource>(connection));
    modules.push_back(std::make_unique<TrafficSource>());
    modules.push_back(std::make_unique<SystemSource>());
    return modules;
}

}  // namespace marmot
