#include "daemon/builtin_modules.h"

#include <memory>
#include <vector>

#include "core/module.h"
#include "modules/sources/links.h"
#include "openwrt/ubus.h"

namespace marmot {

std::vector<std::unique_ptr<Module>> builtInModules(UbusConnection& connection) {
    std::vector<std::unique_ptr<Module>> modules;
    // The sources that report the interfaces come before the ones that need them.
    modules.push_back(std::make_unique<LinksSource>(connection));
    return modules;
}

}  // namespace marmot
