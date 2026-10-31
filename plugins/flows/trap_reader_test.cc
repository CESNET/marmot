// Writes records with libtrap the way ipfixprobe does and reads them back through TrapReader.

#include <stdlib.h>  // NOLINT(modernize-deprecated-headers): mkdtemp is not in <cstdlib>.

extern "C" {
#include <libtrap/trap.h>
#include <unirec/unirec.h>
}

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>  // NOLINT(build/c++17): removes the temporary directory.
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "flows/flow_record.h"
#include "flows/unirec.h"

namespace marmot::flows {
namespace {

/// The format of the producer: the basic fields of ipfixprobe, the payload fields and two that
/// the plugin does not use.
constexpr const char* kFormat =
    "uint64 BYTES,time TIME_FIRST,ipaddr SRC_IP,ipaddr DST_IP,macaddr SRC_MAC,macaddr DST_MAC,"
    "uint16 SRC_PORT,uint16 DST_PORT,uint8 PROTOCOL,uint8 TCP_FLAGS,uint8 TCP_FLAGS_REV,"
    "string DNSSD_QUERIES,string DNSSD_RESPONSES,bytes IDP_CONTENT,bytes IDP_CONTENT_REV";

/// A temporary directory that is removed with its content.
class ScopedDir {
  public:
    /// Creates the directory.
    ScopedDir() {
        std::string pattern =
            (std::filesystem::temp_directory_path() / "marmot-flows-XXXXXX").string();
        REQUIRE(mkdtemp(pattern.data()) != nullptr);
        path_ = pattern;
    }

    ScopedDir(const ScopedDir&) = delete;
    ScopedDir& operator=(const ScopedDir&) = delete;

    /// Removes the directory.
    ~ScopedDir() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    /// Returns the path of @p name in the directory.
    std::string file(std::string_view name) const { return (path_ / name).string(); }

  private:
    std::filesystem::path path_;  ///< The directory.
};

/// Points TRAP_SOCKET_DIR at a directory for the lifetime of the object.
class ScopedSocketDir {
  public:
    /// Sets the variable to @p dir.
    explicit ScopedSocketDir(const std::string& dir) {
        REQUIRE(setenv("TRAP_SOCKET_DIR", dir.c_str(), 1) == 0);
    }

    ScopedSocketDir(const ScopedSocketDir&) = delete;
    ScopedSocketDir& operator=(const ScopedSocketDir&) = delete;

    /// Removes the variable.
    ~ScopedSocketDir() { unsetenv("TRAP_SOCKET_DIR"); }
};

/// What the producer writes into one record.
struct Sample {
    std::array<uint8_t, 4> src = {10, 0, 0, 1};   ///< SRC_IP of an IPv4 flow.
    std::array<uint8_t, 4> dst = {10, 0, 0, 99};  ///< DST_IP of an IPv4 flow.
    uint16_t src_port = 0;                        ///< SRC_PORT.
    uint16_t dst_port = 0;                        ///< DST_PORT.
    uint8_t protocol = 6;                         ///< PROTOCOL.
    uint8_t flags = 0;                            ///< TCP_FLAGS.
    uint8_t flags_rev = 0;                        ///< TCP_FLAGS_REV.
    std::string queries;                          ///< DNSSD_QUERIES.
    std::string responses;                        ///< DNSSD_RESPONSES.
    std::string idp;                              ///< IDP_CONTENT.
    std::string idp_rev;                          ///< IDP_CONTENT_REV.
};

/// Writes the samples to @p ifc_spec with libtrap, and returns whether it worked.
///
/// With @p end_marker the stream ends with a record of one byte, as `ipfixprobe -e` does.
bool produce(const std::string& ifc_spec, const std::vector<Sample>& samples,
             bool end_marker = false) {
    trap_ctx_t* ctx = trap_ctx_init3("producer", "test", 0, 1, ifc_spec.c_str(), nullptr);
    if (ctx == nullptr || trap_ctx_get_last_error(ctx) != TRAP_E_OK) {
        return false;
    }
    trap_ctx_set_data_fmt(ctx, 0, TRAP_FMT_UNIREC, kFormat);
    ur_template_t* tmplt = ur_define_fields_and_update_template(kFormat, nullptr);
    void* record = tmplt != nullptr ? ur_create_record(tmplt, UR_MAX_SIZE) : nullptr;
    bool ok = record != nullptr;
    const auto put = [&](const char* name, const void* value, size_t size) {
        const int id = ur_get_id_by_name(name);
        ok = ok && id >= 0;
        if (id < 0) {
            return;
        }
        std::memcpy(static_cast<char*>(record) + tmplt->offset[id], value, size);
    };
    const auto put_var = [&](const char* name, const std::string& value) {
        ok = ok && ur_set_var(tmplt, record, ur_get_id_by_name(name), value.data(),
                              static_cast<int>(value.size())) == UR_OK;
    };
    for (const Sample& sample : samples) {
        if (!ok) {
            break;
        }
        ur_clear_varlen(tmplt, record);
        std::array<uint8_t, 16> ip{};
        std::memset(ip.data() + 12, 0xff, 4);
        std::memcpy(ip.data() + 8, sample.src.data(), 4);
        put("SRC_IP", ip.data(), ip.size());
        std::memcpy(ip.data() + 8, sample.dst.data(), 4);
        put("DST_IP", ip.data(), ip.size());
        const std::array<uint8_t, 6> mac = {2, 0, 0, 0, 0, sample.src[3]};
        put("SRC_MAC", mac.data(), mac.size());
        put("DST_MAC", mac.data(), mac.size());
        put("SRC_PORT", &sample.src_port, sizeof sample.src_port);
        put("DST_PORT", &sample.dst_port, sizeof sample.dst_port);
        put("PROTOCOL", &sample.protocol, 1);
        put("TCP_FLAGS", &sample.flags, 1);
        put("TCP_FLAGS_REV", &sample.flags_rev, 1);
        put_var("DNSSD_QUERIES", sample.queries);
        put_var("DNSSD_RESPONSES", sample.responses);
        put_var("IDP_CONTENT", sample.idp);
        put_var("IDP_CONTENT_REV", sample.idp_rev);
        ok = ok && trap_ctx_send(ctx, 0, record, ur_rec_size(tmplt, record)) == TRAP_E_OK;
    }
    if (ok && end_marker) {
        const uint8_t end = 0;
        ok = trap_ctx_send(ctx, 0, &end, 1) == TRAP_E_OK;
    }
    trap_ctx_send_flush(ctx, 0);
    ur_free_record(record);
    ur_free_template(tmplt);
    trap_ctx_finalize(&ctx);
    return ok;
}

/// Returns three samples with odd lengths, which put the headers and the data of the variable
/// length fields at odd offsets.
std::vector<Sample> threeSamples() {
    std::vector<Sample> samples(3);
    samples[0] = {.src = {10, 0, 0, 1},
                  .dst = {10, 0, 0, 99},
                  .src_port = 40001,
                  .dst_port = 22,
                  .protocol = 6,
                  .flags = 0x02,
                  .flags_rev = 0x12,
                  .queries = "",
                  .responses = "",
                  .idp = "x",
                  .idp_rev = "SSH-2.0-OpenSSH_9.6\r\n"};
    samples[1] = {.src = {10, 0, 0, 2},
                  .dst = {224, 0, 0, 251},
                  .src_port = 5353,
                  .dst_port = 5353,
                  .protocol = 17,
                  .flags = 0,
                  .flags_rev = 0,
                  .queries = "q",
                  .responses = "a._x._tcp.local;80;host-one.local;;;b;-1;;;;",
                  .idp = "",
                  .idp_rev = ""};
    samples[2] = {.src = {10, 0, 0, 3},
                  .dst = {10, 0, 0, 99},
                  .src_port = 50000,
                  .dst_port = 22,
                  .protocol = 6,
                  .flags = 0x02,
                  .flags_rev = 0x12,
                  .queries = "abc",
                  .responses = "z",
                  .idp = "12345",
                  .idp_rev = "SSH-1.99-x\n"};
    return samples;
}

/// Reads and decodes every record of the file @p file, and counts the formats in @p formats.
std::vector<FlowRecord> readAll(const std::string& file, size_t& formats) {
    auto reader = TrapReader::create("f:" + file, std::chrono::milliseconds{200});
    REQUIRE(reader.has_value());
    std::vector<FlowRecord> flows;
    std::vector<FlowLayout> layouts;
    formats = 0;
    for (;;) {
        const Received got = (*reader)->recv();
        if (got.status == Received::Status::kEnd) {
            break;
        }
        REQUIRE(got.status == Received::Status::kRecord);
        if (got.format) {
            auto layout = FlowLayout::create(*got.format);
            REQUIRE(layout.has_value());
            layouts.clear();
            layouts.push_back(std::move(*layout));
            ++formats;
        }
        REQUIRE(layouts.size() == 1);
        const auto flow = decodeFlow(layouts[0], got.record);
        REQUIRE(flow.has_value());
        flows.push_back(*flow);
    }
    return flows;
}

TEST_CASE("records written by libtrap are read and decoded", "[trap]") {
    const ScopedDir dir;
    const std::string file = dir.file("flows.trap");
    REQUIRE(produce("f:" + file + ":w", threeSamples()));

    size_t formats = 0;
    const std::vector<FlowRecord> flows = readAll(file, formats);
    // The format came once, with the first record.
    CHECK(formats == 1);
    REQUIRE(flows.size() == 3);

    CHECK(flows[0].src_ip.toString() == "10.0.0.1");
    CHECK(flows[0].dst_ip.toString() == "10.0.0.99");
    CHECK(flows[0].src_mac.toString() == "02:00:00:00:00:01");
    CHECK(flows[0].src_port == 40001);
    CHECK(flows[0].dst_port == 22);
    CHECK(flows[0].protocol == 6);
    CHECK(flows[0].tcp_flags == 0x02);
    CHECK(flows[0].tcp_flags_rev == 0x12);
    CHECK(flows[0].server_banner == "SSH-2.0-OpenSSH_9.6");
    CHECK(flows[0].mdns_names.empty());

    CHECK(flows[1].src_ip.toString() == "10.0.0.2");
    CHECK(flows[1].dst_ip.toString() == "224.0.0.251");
    CHECK(flows[1].protocol == 17);
    CHECK(flows[1].mdns_names == std::vector<std::string>{"host-one"});
    CHECK(flows[1].server_banner.empty());

    CHECK(flows[2].src_ip.toString() == "10.0.0.3");
    CHECK(flows[2].server_banner == "SSH-1.99-x");
    CHECK(flows[2].mdns_names.empty());
}

TEST_CASE("a record of one byte ends the stream", "[trap]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("end.trap") + ":w", std::vector<Sample>(2), true));
    auto reader = TrapReader::create("f:" + dir.file("end.trap"), std::chrono::milliseconds{50});
    REQUIRE(reader.has_value());
    CHECK((*reader)->recv().status == Received::Status::kRecord);
    CHECK((*reader)->recv().status == Received::Status::kRecord);
    CHECK((*reader)->recv().status == Received::Status::kEnd);
}

TEST_CASE("a file without a format is an error", "[trap]") {
    const ScopedDir dir;
    REQUIRE(produce("f:" + dir.file("empty.trap") + ":w", {}));
    auto reader = TrapReader::create("f:" + dir.file("empty.trap"), std::chrono::milliseconds{50});
    REQUIRE(reader.has_value());
    const Received got = (*reader)->recv();
    CHECK(got.status == Received::Status::kError);
    CHECK_FALSE(got.error.empty());
}

TEST_CASE("a socket without a sender times out", "[trap]") {
    const ScopedDir dir;
    const ScopedSocketDir socket_dir(dir.file(""));
    auto reader = TrapReader::create("u:marmot-flows-test", std::chrono::milliseconds{20});
    REQUIRE(reader.has_value());
    CHECK((*reader)->recv().status == Received::Status::kTimeout);
    reader->reset();
}

}  // namespace
}  // namespace marmot::flows
