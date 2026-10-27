#include "daemon/builtin_modules.h"

#include <memory>
#include <vector>

#include "core/module.h"
#include "openwrt/ubus.h"

namespace marmot {

std::vector<std::unique_ptr<Module>> builtInModules(UbusConnection& /*connection*/) {
    std::vector<std::unique_ptr<Module>> modules;
    return modules;
}

}  // namespace marmot
