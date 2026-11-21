#pragma once

#include <signal.h>  // NOLINT(modernize-deprecated-headers): kill is not in <csignal>.
#include <stdlib.h>  // NOLINT(modernize-deprecated-headers): mkdtemp is not in <cstdlib>.
#include <sys/wait.h>
#include <unistd.h>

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
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace marmot::flows::test {

/// The format of the producer: the basic fields of ipfixprobe, the optional ones that the plugin
/// reads and some that it does not use.
inline constexpr const char* kProducerFormat =
    "uint64 BYTES,uint64 BYTES_REV,uint32 PACKETS,uint32 PACKETS_REV,time TIME_FIRST,ipaddr "
    "SRC_IP,ipaddr DST_IP,macaddr SRC_MAC,"
    "macaddr DST_MAC,uint16 SRC_PORT,uint16 DST_PORT,uint8 PROTOCOL,uint8 TCP_FLAGS_REV,"
    "uint8 IP_TTL,uint16 TCP_SYN_SIZE,string TLS_SNI,string HTTP_REQUEST_AGENT,"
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
    uint8_t flags_rev = 0;                        ///< TCP_FLAGS_REV.
    uint16_t syn_size = 0;                        ///< TCP_SYN_SIZE.
    uint64_t bytes = 0;                           ///< BYTES.
    uint64_t bytes_rev = 0;                       ///< BYTES_REV.
    uint32_t packets = 0;                         ///< PACKETS.
    uint32_t packets_rev = 0;                     ///< PACKETS_REV.
    uint8_t ip_ttl = 0;                           ///< IP_TTL.
    std::string tls_sni;                          ///< TLS_SNI.
    std::string http_agent;                       ///< HTTP_REQUEST_AGENT.
    std::string queries;                          ///< DNSSD_QUERIES.
    std::string responses;                        ///< DNSSD_RESPONSES.
    std::string idp;                              ///< IDP_CONTENT.
    std::string idp_rev;                          ///< IDP_CONTENT_REV.
};

/// Builds the records of kProducerFormat with libunirec.
///
/// libunirec keeps one global field table that is not thread safe. A test builds its records
/// before it starts a reader and does not touch libunirec while a reader runs.
class RecordWriter {
  public:
    /// Defines the fields and allocates a record.
    RecordWriter() {
        tmplt_ = ur_define_fields_and_update_template(kProducerFormat, nullptr);
        record_ = tmplt_ != nullptr ? ur_create_record(tmplt_, UR_MAX_SIZE) : nullptr;
        ok_ = record_ != nullptr;
    }

    RecordWriter(const RecordWriter&) = delete;
    RecordWriter& operator=(const RecordWriter&) = delete;

    /// Frees the record and the template.
    ~RecordWriter() {
        ur_free_record(record_);
        ur_free_template(tmplt_);
    }

    /// Returns whether everything written so far worked.
    bool ok() const { return ok_; }

    /// Writes @p sample into the record, which bytes() then returns.
    void set(const Sample& sample) {
        if (!ok_) {
            return;
        }
        ur_clear_varlen(tmplt_, record_);
        std::array<uint8_t, 16> ip{};
        std::memset(ip.data() + 12, 0xff, 4);
        std::memcpy(ip.data() + 8, sample.src.data(), 4);
        put("SRC_IP", ip.data(), ip.size());
        std::memcpy(ip.data() + 8, sample.dst.data(), 4);
        put("DST_IP", ip.data(), ip.size());
        const std::array<uint8_t, 6> mac = {2, 0, 0, 0, 0, sample.src[3]};
        put("SRC_MAC", mac.data(), mac.size());
        const std::array<uint8_t, 6> dst_mac = {2, 0, 0, 0, 0, sample.dst[3]};
        put("DST_MAC", dst_mac.data(), dst_mac.size());
        put("SRC_PORT", &sample.src_port, sizeof sample.src_port);
        put("DST_PORT", &sample.dst_port, sizeof sample.dst_port);
        put("PROTOCOL", &sample.protocol, 1);
        put("TCP_FLAGS_REV", &sample.flags_rev, 1);
        put("TCP_SYN_SIZE", &sample.syn_size, sizeof sample.syn_size);
        put("BYTES", &sample.bytes, sizeof sample.bytes);
        put("BYTES_REV", &sample.bytes_rev, sizeof sample.bytes_rev);
        put("PACKETS", &sample.packets, sizeof sample.packets);
        put("PACKETS_REV", &sample.packets_rev, sizeof sample.packets_rev);
        put("IP_TTL", &sample.ip_ttl, sizeof sample.ip_ttl);
        putVar("TLS_SNI", sample.tls_sni);
        putVar("HTTP_REQUEST_AGENT", sample.http_agent);
        putVar("DNSSD_QUERIES", sample.queries);
        putVar("DNSSD_RESPONSES", sample.responses);
        putVar("IDP_CONTENT", sample.idp);
        putVar("IDP_CONTENT_REV", sample.idp_rev);
    }

    /// Returns a copy of the record as it goes on the wire.
    std::vector<uint8_t> bytes() const {
        const auto* data = static_cast<const uint8_t*>(record_);
        return {data, data + ur_rec_size(tmplt_, record_)};
    }

  private:
    /// Writes @p size bytes at @p value into the static field @p name.
    void put(const char* name, const void* value, size_t size) {
        const int id = ur_get_id_by_name(name);
        ok_ = ok_ && id >= 0;
        if (id >= 0) {
            std::memcpy(static_cast<char*>(record_) + tmplt_->offset[id], value, size);
        }
    }

    /// Writes @p value into the variable length field @p name.
    void putVar(const char* name, const std::string& value) {
        ok_ = ok_ && ur_set_var(tmplt_, record_, ur_get_id_by_name(name), value.data(),
                                static_cast<int>(value.size())) == UR_OK;
    }

    ur_template_t* tmplt_ = nullptr;  ///< The template of kProducerFormat.
    void* record_ = nullptr;          ///< The record.
    bool ok_ = false;                 ///< Whether all went well.
};

/// Writes the samples to @p ifc_spec with libtrap, and returns whether it worked.
///
/// With @p end_marker the stream ends with a record of one byte, as `ipfixprobe -e` does.
inline bool produce(const std::string& ifc_spec, const std::vector<Sample>& samples,
                    bool end_marker = false) {
    trap_ctx_t* ctx = trap_ctx_init3("producer", "test", 0, 1, ifc_spec.c_str(), nullptr);
    if (ctx == nullptr || trap_ctx_get_last_error(ctx) != TRAP_E_OK) {
        return false;
    }
    trap_ctx_set_data_fmt(ctx, 0, TRAP_FMT_UNIREC, kProducerFormat);
    RecordWriter writer;
    bool ok = writer.ok();
    for (const Sample& sample : samples) {
        if (!ok) {
            break;
        }
        writer.set(sample);
        const std::vector<uint8_t> bytes = writer.bytes();
        ok = writer.ok() &&
             trap_ctx_send(ctx, 0, bytes.data(), static_cast<uint16_t>(bytes.size())) == TRAP_E_OK;
    }
    if (ok && end_marker) {
        const uint8_t end = 0;
        ok = trap_ctx_send(ctx, 0, &end, 1) == TRAP_E_OK;
    }
    trap_ctx_send_flush(ctx, 0);
    trap_ctx_finalize(&ctx);
    return ok;
}

/// The format of a producer without the payload fields.
inline constexpr const char* kPlainFormat =
    "ipaddr SRC_IP,ipaddr DST_IP,macaddr SRC_MAC,macaddr DST_MAC,uint16 SRC_PORT,"
    "uint16 DST_PORT,uint8 PROTOCOL,uint8 TCP_FLAGS_REV,uint64 BYTES,uint64 BYTES_REV,uint32 "
    "PACKETS,uint32 PACKETS_REV";

/// Size of the static part of kPlainFormat.
inline constexpr size_t kPlainBytes = 16 + 16 + 6 + 6 + 2 + 2 + 1 + 1 + 8 + 8 + 4 + 4;

/// Writes @p count records of @p size zero bytes each in @p format.
///
/// With @p end_marker a record of one byte follows.
///
/// It uses libtrap only, so that the format can be anything.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a count and a size.
inline bool produceRaw(const std::string& ifc_spec, const char* format, size_t count, size_t size,
                       bool end_marker) {
    trap_ctx_t* ctx = trap_ctx_init3("producer", "test", 0, 1, ifc_spec.c_str(), nullptr);
    if (ctx == nullptr || trap_ctx_get_last_error(ctx) != TRAP_E_OK) {
        return false;
    }
    trap_ctx_set_data_fmt(ctx, 0, TRAP_FMT_UNIREC, format);
    const std::vector<uint8_t> bytes(size);
    bool ok = true;
    for (size_t i = 0; ok && i < count; ++i) {
        ok = trap_ctx_send(ctx, 0, bytes.data(), static_cast<uint16_t>(size)) == TRAP_E_OK;
    }
    if (ok && end_marker) {
        const uint8_t end = 0;
        ok = trap_ctx_send(ctx, 0, &end, 1) == TRAP_E_OK;
    }
    trap_ctx_send_flush(ctx, 0);
    trap_ctx_finalize(&ctx);
    return ok;
}

/// Returns the bytes of the record that RecordWriter builds for @p sample.
///
/// It uses libunirec, so it is called before a reader exists.
inline std::vector<uint8_t> recordBytes(const Sample& sample) {
    RecordWriter writer;
    writer.set(sample);
    REQUIRE(writer.ok());
    return writer.bytes();
}

/// A producer on a UNIX socket in a process of its own, which sends one record again and again.
///
/// It drops what no reader takes, as ipfixprobe does. The destructor kills the process, so that
/// it never waits for a reader. A libtrap output that is closed in the normal way can wait for
/// a connected reader forever.
class SocketProducer {
  public:
    /// Starts the process, which waits @p delay, opens the output @p ifc_spec and sends @p bytes
    /// (see recordBytes()) every millisecond.
    SocketProducer(const std::string& ifc_spec, const std::vector<uint8_t>& bytes,
                   std::chrono::milliseconds delay)
        : pid_(fork()) {
        REQUIRE(pid_ >= 0);
        if (pid_ == 0) {
            run(ifc_spec, bytes, delay);
        }
    }

    SocketProducer(const SocketProducer&) = delete;
    SocketProducer& operator=(const SocketProducer&) = delete;

    /// Kills the process, which closes the output.
    ~SocketProducer() {
        kill(pid_, SIGKILL);
        waitpid(pid_, nullptr, 0);
    }

  private:
    /// The code of the process. It does not return.
    [[noreturn]] static void run(const std::string& ifc_spec, const std::vector<uint8_t>& bytes,
                                 std::chrono::milliseconds delay) {
        std::this_thread::sleep_for(delay);
        trap_ctx_t* ctx = trap_ctx_init3("producer", "test", 0, 1, ifc_spec.c_str(), nullptr);
        if (ctx == nullptr || trap_ctx_get_last_error(ctx) != TRAP_E_OK) {
            _exit(1);
        }
        trap_ctx_set_data_fmt(ctx, 0, TRAP_FMT_UNIREC, kProducerFormat);
        trap_ctx_ifcctl(ctx, TRAPIFC_OUTPUT, 0, TRAPCTL_SETTIMEOUT, TRAP_NO_WAIT);
        while (true) {
            trap_ctx_send(ctx, 0, bytes.data(), static_cast<uint16_t>(bytes.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    }

    pid_t pid_ = -1;  ///< The process.
};

}  // namespace marmot::flows::test
