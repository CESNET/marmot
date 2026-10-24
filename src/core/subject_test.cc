#include "core/subject.h"

#include <map>
#include <variant>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"

namespace marmot {
namespace {

TEST_CASE("Subject alternatives with the same text stay distinct", "[subject]") {
    const Subject sw = SwitchId{.id = "lan"};
    const Subject net = NetworkName{.name = "lan"};
    CHECK(sw != net);
    CHECK(sw == Subject{SwitchId{.id = "lan"}});
    const Subject none;
    CHECK(none != sw);
}

PortRef port(const char* switch_id, const char* name) {
    return PortRef{.switch_id = switch_id, .name = name};
}

TEST_CASE("Subject can key a map", "[subject]") {
    std::map<Subject, int> map;
    map[port("sw1", "Gi1/0/1")] = 1;
    map[port("", "lan1")] = 2;
    map[MacAddr{}] = 3;
    map[Subject{}] = 4;
    CHECK(map.size() == 4);
    CHECK(map[port("sw1", "Gi1/0/1")] == 1);
    CHECK(map[Subject{port("", "lan1")}] == 2);
}

}  // namespace
}  // namespace marmot
