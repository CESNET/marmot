#include "flows/flows_module.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "core/subject.h"
#include "core/utf8.h"
#include "flows/blocklist_config.h"
#include "flows/blocklists.h"
#include "flows/enrichment.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "flows/scan_detector.h"
#include "flows/stats_reply.h"
#include "flows/unirec.h"
#include "openwrt/blob.h"
#include "openwrt/child_process.h"
#include "openwrt/helper_process.h"
#include "openwrt/http_helper.h"
#include "openwrt/uci.h"

namespace marmot::flows {

std::expected<void, std::string> FlowsModule::start(Context& context) {
    last_data_.reset();
    // The check uses libunirec, which is not thread safe, so it comes before the thread starts.
    if (const auto table = checkUnirecTable(); !table) {
        return std::unexpected(table.error());
    }
    auto reader = FlowReader::create(ifc_spec_);
    if (!reader) {
        releaseUnirecTable();
        return std::unexpected(reader.error());
    }
    reader_ = std::move(*reader);
    auto pump = FlowPump::create(
        *reader_, context.timers, [this, &context](std::span<const FlowRecord> flows) {
            enrichInventory(context.core.inventory, flows);
            const TimePoint now = context.clock.monotonicNow();
            stats_.add(context.core.inventory, flows, now);
            for (const ScanFinding& finding : scans_.add(context.core.inventory, flows, now)) {
                raiseScan(finding);
            }
            for (const Blocklists::Hit& hit : blocklists_->match(context.core.inventory, flows)) {
                raiseIoc(hit);
            }
            last_data_ = now;
        });
    if (!pump) {
        reader_.reset();
        releaseUnirecTable();
        return std::unexpected(pump.error());
    }
    pump_ = std::move(*pump);
    context_ = &context;
    confdir_ = context.config.confdir;
    wan_interface_ = context.config.wan_interface;
    // 10 s without data, and 2 minutes at most for a whole download, which the helper is killed
    // after.
    if (injected_transport_ == nullptr) {
        http_ = std::make_unique<HelperHttpClient>("/proc/self/exe", std::chrono::seconds{10},
                                                   std::chrono::seconds{110});
    }
    blocklists_ = std::make_unique<Blocklists>(
        context.clock, injected_transport_ != nullptr ? *injected_transport_ : *http_,
        blocklist_directory_);
    applyOptions(context.config);
    helper_error_.clear();
    capture_drops_.reset();
    force_ = true;
    // The dump of netifd is applied interface by interface, so the check waits for the loop to be
    // idle again, when the whole dump is in. The tick also starts the downloads that the WAN
    // coming up makes due.
    interface_changed_ =
        context.core.bus.subscribe<InterfaceChanged>([this](const InterfaceChanged& event) {
            // The first report after a start tells how the WAN is, not that it came up.
            if (event.before == false && event.up && event.network.name == wan_interface_) {
                blocklists_->wanUp();
            }
            timer_->start(std::chrono::seconds{0});
        });
    device_removed_ = context.core.bus.subscribe<DeviceRemoved>([this](const DeviceRemoved& event) {
        stats_.forget(event.mac);
        scans_.forget(event.mac);
    });
    timer_ = context.timers.create([this] { onTick(); });
    onTick();
    return {};
}

void FlowsModule::reload(const ModuleConfig& config) {
    if (context_ == nullptr) {
        return;
    }
    confdir_ = config.confdir;
    wan_interface_ = config.wan_interface;
    applyOptions(config);
    // A new list or a limit that was raised starts a download at once.
    blocklists_->poll();
    syncProfile();
    checkOffloading();
}

void FlowsModule::stop() {
    // The child finishes on its own, nobody waits for it.
    interface_changed_.reset();
    device_removed_.reset();
    timer_.reset();
    child_.reset();
    running_ = false;
    // Kills the question to ipfixprobe, its answer is not wanted.
    stats_query_.reset();
    context_ = nullptr;
    // The pump goes first, it uses the descriptor of the reader.
    pump_.reset();
    reader_.reset();
    // The running download is cancelled, and the files stay for the next start.
    blocklists_.reset();
    http_.reset();
    // The thread of the reader is gone, nothing uses libunirec now.
    releaseUnirecTable();
    // The statistics and the scans are RAM only and take up to a few MiB, which a stopped
    // module does not need. Nobody hears of removed devices while it is stopped either, so
    // keeping them would bring old figures back at the next start.
    stats_ = FlowStats{};
    scans_ = ScanDetector{};
}

std::vector<std::string> FlowsModule::monitoredDevices() const {
    const Inventory& inventory = context_->core.inventory;
    std::vector<std::string> devices;
    for (const NetworkName& network : inventory.monitoredNetworks()) {
        const Interface* interface = inventory.interfaces().find(network.name);
        // A network that is down may keep a netdev that does not exist, and ipfixprobe fails the
        // whole profile for such a netdev.
        if (interface != nullptr && !interface->device.empty() && interface->up.current() == true) {
            devices.push_back(interface->device);
        }
    }
    std::ranges::sort(devices);
    const auto duplicates = std::ranges::unique(devices);
    devices.erase(duplicates.begin(), duplicates.end());
    return devices;
}

bool FlowsModule::netifdReported() const {
    bool reported = false;
    context_->core.inventory.interfaces().forEach(
        [&reported](const std::string&, const Interface& interface) {
            reported = reported || interface.up.current().has_value();
        });
    return reported;
}

void FlowsModule::syncProfile() {
    // A change during a run is seen when the run ends. Before netifd reports, as after a restart
    // with the saved state, the netdevs are unknown, and no netdevs would disable the profile.
    if (running_ || !netifdReported()) {
        return;
    }
    const std::vector<std::string> devices = monitoredDevices();
    std::vector<std::string> argv{helper_, "-c", confdir_};
    if (force_) {
        argv.emplace_back("-f");
    }
    argv.emplace_back("--");
    argv.insert(argv.end(), devices.begin(), devices.end());
    auto child =
        ChildProcess::start(argv, [this, devices](int status) { onHelperExit(devices, status); });
    if (!child) {
        helper_error_ = "cannot set up the ipfixprobe profile: " + child.error();
        return;
    }
    child_ = std::move(*child);
    running_ = true;
}

void FlowsModule::onHelperExit(const std::vector<std::string>& netdevs, int status) {
    running_ = false;
    if (status != 0) {
        helper_error_ = "cannot set up the ipfixprobe profile, the script exited with " +
                        std::to_string(status);
        force_ = true;
        return;
    }
    helper_error_.clear();
    force_ = false;
    // The networks may have changed during the run, the timer checks that on the next turn. The
    // child object cannot be replaced from its own callback.
    if (monitoredDevices() != netdevs) {
        timer_->start(std::chrono::seconds{0});
    }
}

void FlowsModule::checkOffloading() {
    offloading_ = false;
    // No firewall file means no offloading.
    const auto firewall = UciPackage::load(confdir_, "firewall");
    if (!firewall) {
        return;
    }
    // Software offloading takes the packets of br-lan after the capture saw them.
    for (const UciSection& defaults : (*firewall)->sections("defaults")) {
        if (defaults.option("flow_offloading") == "1" &&
            defaults.option("flow_offloading_hw") == "1") {
            offloading_ = true;
        }
    }
}

void FlowsModule::applyOptions(const ModuleConfig& config) {
    OptionReader options(config);
    const ScanThresholds defaults;
    // The options are at most 1000, so they fit a size_t of 32 bits.
    const auto threshold = [&options](std::string_view name, size_t fallback) {
        return static_cast<size_t>(options.number(name, 2, 1000, fallback));
    };
    scans_.setThresholds(
        ScanThresholds{.ports = threshold("scan_ports", defaults.ports),
                       .hosts_inside = threshold("scan_hosts_inside", defaults.hosts_inside),
                       .hosts_outside = threshold("scan_hosts_outside", defaults.hosts_outside)});
    // A size in KiB has no upper limit but what fits 64 bits as bytes.
    constexpr uint64_t kMaxKiB = UINT64_MAX / 1024;
    const Blocklists::Limits limits{
        .max_entries = static_cast<size_t>(options.number("blocklist_max_entries", kMinMaxEntries,
                                                          kMaxMaxEntries, kDefaultMaxEntries)),
        .max_bytes =
            options.number("blocklist_max_kib", kMinMaxKiB, kMaxKiB, kDefaultMaxKiB) * 1024};
    option_message_ = options.message();

    const auto sections = config.sections.find("blocklist");
    const BlocklistSettings lists = readBlocklists(
        sections == config.sections.end() ? std::vector<ConfigSection>{} : sections->second);
    blocklist_warnings_.clear();
    for (const std::string& warning : lists.warnings) {
        blocklist_warnings_ += (blocklist_warnings_.empty() ? "" : ". ") + warning;
    }
    blocklists_->configure(lists.lists, limits);
}

void FlowsModule::raiseScan(const ScanFinding& finding) {
    const std::string name = context_->core.inventory.displayName(finding.source);
    const std::string count = std::to_string(finding.count);
    const std::string window = std::to_string(
        std::chrono::duration_cast<std::chrono::minutes>(ScanDetector::kWindow).count());
    Details details = {
        {"mac", finding.source.toString()}, {"count", count}, {"window_min", window}};
    std::string key;
    std::string summary;
    if (finding.kind == ScanKind::kVertical) {
        const std::string host = finding.host.toString();
        key = "ports";
        summary =
            name + " probed " + count + " TCP ports of " + host + " within " + window + " minutes";
        details.push_back({"kind", "ports"});
        details.push_back({"target", host});
    } else {
        const std::string port = std::to_string(finding.port);
        const std::string where = finding.inside ? "inside" : "outside";
        key = "hosts:" + where;
        summary = name + " probed TCP port " + port + " on " + count + " hosts " + where +
                  " the monitored networks within " + window + " minutes";
        details.push_back({"kind", "hosts"});
        details.push_back({"target", port});
        details.push_back({"location", where});
    }
    context_->core.alerts.fire(AlertType::kScan, finding.source, key, std::move(summary),
                               std::move(details));
    ++scan_findings_;
}

void FlowsModule::raiseIoc(const Blocklists::Hit& hit) {
    const BlocklistSetting& list = blocklists_->lists()[hit.list].setting;
    const std::string name = context_->core.inventory.displayName(hit.device);
    const std::string peer = hit.peer.toString();
    const bool has_ports = hit.protocol == kTcp || hit.protocol == kUdp;
    const std::string port = std::to_string(hit.port);
    std::string protocol = std::to_string(hit.protocol);
    if (hit.protocol == kTcp) {
        protocol = "TCP";
    } else if (hit.protocol == kUdp) {
        protocol = "UDP";
    }
    const std::string where = has_ports ? protocol + " port " + port : "IP protocol " + protocol;
    const std::string on_list = ", which is on the blocklist " + list.name;
    std::string summary;
    if (!hit.outbound) {
        summary =
            name + " answered a TCP connection attempt from " + peer + " to port " + port + on_list;
    } else if (hit.protocol == kTcp) {
        summary = name + " attempted to connect to " + peer + " (" + where + ")" + on_list;
    } else {
        summary = name + " sent traffic to " + peer + " (" + where + ")" + on_list;
    }
    const std::string direction = hit.outbound ? "out" : "in";
    Details details = {{"mac", hit.device.toString()},  {"list", list.name},
                       {"direction", direction},        {"peer", peer},
                       {"range", hit.range.toString()}, {"protocol", protocol}};
    if (has_ports) {
        details.push_back({"port", port});
    }
    context_->core.alerts.fire(AlertType::kIocHit, hit.device, list.id + ":" + direction,
                               std::move(summary), std::move(details), list.severity);
}

void FlowsModule::deviceDetail(const MacAddr& mac, BlobBuilder& reply) const {
    if (context_ == nullptr) {
        return;
    }
    const Clock& clock = context_->clock;
    if (const auto summary = stats_.summary(mac, clock.monotonicNow())) {
        addStatsSummary(reply, *summary, clock);
    }
}

void FlowsModule::deviceQuery(const MacAddr& mac, BlobBuilder& reply) const {
    if (context_ == nullptr) {
        return;
    }
    const Clock& clock = context_->clock;
    const TimePoint now = clock.monotonicNow();
    addHours(reply, stats_.hours(context_->core.inventory, mac, now), now, clock);
}

void FlowsModule::queryCapture() {
    if (stats_query_) {
        return;
    }
    stats_query_ = HelperProcess::start(
        stats_program_, {"-t", "5", "call", "ipfixprobe.marmot", "stats"}, "", stats_deadline_,
        "ipfixprobe statistics helper", [this](std::expected<std::string, std::string> answer) {
            // Lets go of the finished helper, which a callback may do.
            stats_query_.reset();
            onCaptureAnswer(answer);
        });
}

void FlowsModule::onCaptureAnswer(const std::expected<std::string, std::string>& answer) {
    capture_drops_.reset();
    if (!answer) {
        return;
    }
    const auto reply = BlobBuilder::fromJson(*answer);
    if (!reply) {
        return;
    }
    const BlobView view = reply->view();
    const auto read = view.find("packets_read");
    const auto dropped = view.find("dropped");
    if (!read || !read->asInt64() || !dropped) {
        return;
    }
    const auto count = dropped->asInt64();
    if (!count || *count < 0) {
        return;
    }
    capture_drops_ = static_cast<uint64_t>(*count);
}

void FlowsModule::onTick() {
    scans_.prune(context_->clock.monotonicNow());
    blocklists_->poll();
    syncProfile();
    queryCapture();
    checkOffloading();
    timer_->start(kSyncInterval);
}

ModuleStatus FlowsModule::status() const {
    ModuleStatus status{.failed = false, .last_data = last_data_, .message = {}, .counters = {}};
    if (reader_) {
        // Everything that applies, the most important first.
        std::string message = reader_->error();
        if (!message.empty()) {
            status.failed = true;
        }
        const auto add = [&message](const std::string& text) {
            if (!text.empty()) {
                message += message.empty() ? "" : ". ";
                message += text;
            }
        };
        add(helper_error_);
        add(option_message_);
        add(offloading_ ? "Hardware flow offloading is on, so most packets bypass the flow capture"
                        : "");
        add(reader_->note());
        add(blocklist_warnings_);
        add(blocklists_->message());
        status.message = cutUtf8(message, kMaxStatusBytes);
        status.counters = {
            {"records", reader_->records()},        {"dropped", reader_->dropped()},
            {"malformed", reader_->malformed()},    {"scan_findings", scan_findings_},
            {"scan_untracked", scans_.untracked()}, {"stats_untracked", stats_.untracked()}};
        if (capture_drops_) {
            status.counters["capture_drops"] = *capture_drops_;
        }
        status.counters.merge(blocklists_->counters());
    }
    return status;
}

}  // namespace marmot::flows
