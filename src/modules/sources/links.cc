#include "modules/sources/links.h"

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/utf8.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

namespace {

/// How much of a refused network name the message shows.
constexpr size_t kMessageNameBytes = 24;

/// Returns the string member @p key of @p table, empty if there is none.
std::string stringOf(const BlobView& table, std::string_view key) {
    const auto member = table.find(key);
    return std::string(member ? member->asString().value_or("") : "");
}

/// Adds the prefixes in the list @p key of @p entry to @p prefixes. Each item has an `address`
/// and a `mask`, and one that does not is skipped.
void addPrefixes(const BlobView& entry, std::string_view key, std::vector<IpPrefix>& prefixes) {
    const auto list = entry.find(key);
    if (!list) {
        return;
    }
    for (const auto& [name, item] : list->children()) {
        const auto mask = item.find("mask");
        const auto number = mask ? mask->asInt64() : std::nullopt;
        if (!number) {
            continue;
        }
        const auto prefix =
            IpPrefix::parse(stringOf(item, "address") + "/" + std::to_string(*number));
        if (prefix) {
            prefixes.push_back(*prefix);
        }
    }
}

}  // namespace

std::vector<InterfaceState> parseInterfaceDump(const BlobView& reply) {
    std::vector<InterfaceState> states;
    const auto list = reply.find("interface");
    if (!list) {
        return states;
    }
    for (const auto& [name, entry] : list->children()) {
        InterfaceState state;
        state.network = stringOf(entry, "interface");
        state.device = stringOf(entry, "l3_device");
        if (state.device.empty()) {
            state.device = stringOf(entry, "device");
        }
        if (state.network.empty() || state.device.empty()) {
            continue;
        }
        const auto up = entry.find("up");
        state.up = up && up->asBool().value_or(false);
        addPrefixes(entry, "ipv4-address", state.prefixes);
        addPrefixes(entry, "ipv6-address", state.prefixes);
        addPrefixes(entry, "ipv6-prefix-assignment", state.prefixes);
        states.push_back(std::move(state));
    }
    return states;
}

std::expected<void, std::string> LinksSource::start(Context& context) {
    context_ = &context;
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    poll();
    return {};
}

void LinksSource::reload(const ModuleConfig& /*config*/) {}

void LinksSource::stop() {
    timer_.reset();
    call_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus LinksSource::status() const { return status_; }

void LinksSource::poll() {
    timer_->start(kPollInterval);
    if (call_) {
        return;
    }
    ++status_.counters["polls"];
    auto call = connection_.call(
        "network.interface", "dump", BlobBuilder(), call_timeout_,
        [this](UbusStatus result, const BlobView& reply) { onReply(result, reply); });
    if (!call) {
        ++status_.counters["failures"];
        status_.message = call.error() == UbusStatus::kNotFound
                              ? "netifd is not on ubus (network.interface)"
                              : "cannot ask netifd";
        return;
    }
    call_ = std::move(*call);
}

void LinksSource::onReply(UbusStatus status, const BlobView& reply) {
    call_.reset();
    if (status != UbusStatus::kOk) {
        ++status_.counters["failures"];
        status_.message = status == UbusStatus::kTimeout
                              ? "netifd did not answer network.interface dump"
                              : "network.interface dump failed";
        return;
    }
    const std::vector<InterfaceState> states = parseInterfaceDump(reply);
    std::string refused;
    size_t rejected = 0;
    for (const InterfaceState& state : states) {
        if (!context_->core.inventory.interfaceState(state)) {
            ++rejected;
            refused = state.network;
        }
    }
    status_.counters["interfaces"] = states.size();
    status_.counters["rejected"] = rejected;
    status_.last_data = context_->clock.monotonicNow();
    status_.message.clear();
    if (!refused.empty()) {
        status_.message = "network name longer than " + std::to_string(kMaxTextBytes) +
                          " bytes: " + cutUtf8(refused, kMessageNameBytes) + "...";
    }
}

}  // namespace marmot
