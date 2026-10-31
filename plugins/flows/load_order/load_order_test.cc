// The flows plugin defines its UniRec fields at run time, so that it works whatever else the
// process loaded. This executable links neither libunirec nor libtrap, like marmotd, and loads
// the probes the way marmotd loads plugins.
//
// Every test case needs a process of its own, which ctest gives it: libunirec stays loaded after
// the probes are closed, and the load order of the first test case would decide the others.

#include <dlfcn.h>

#include <string>

#include <catch2/catch_test_macros.hpp>

namespace {

/// A probe plugin loaded with RTLD_NOW | RTLD_LOCAL, closed when the object goes away.
class Probe {
  public:
    /// Loads the probe called @p name from the directory of the test plugins.
    explicit Probe(const std::string& name)
        : handle_(dlopen((std::string(MARMOT_PROBE_DIR) + "/" + name + ".so").c_str(),
                         RTLD_NOW | RTLD_LOCAL)) {
        REQUIRE(handle_ != nullptr);
    }

    Probe(const Probe&) = delete;
    Probe& operator=(const Probe&) = delete;

    ~Probe() { dlclose(handle_); }

    /// Runs probeRoundTrip() of the probe and returns its result, 0 if it worked.
    int roundTrip() const {
        using Function = int (*)();
        // The cast is the dlsym() interface.
        const auto function = reinterpret_cast<Function>(dlsym(handle_, "probeRoundTrip"));
        REQUIRE(function != nullptr);
        return function();
    }

    /// Runs probeGuard() of the probe and returns its text, empty if the table is libunirec's.
    std::string guard() const {
        using Function = const char* (*)();
        const auto function = reinterpret_cast<Function>(dlsym(handle_, "probeGuard"));
        REQUIRE(function != nullptr);
        return function();
    }

  private:
    void* handle_;  ///< The handle from dlopen().
};

/// Loads the probes R1 and R2, R1 first if @p r1_first, and checks that both work.
void loadBoth(bool r1_first) {
    const Probe first(r1_first ? "probe_r1" : "probe_r2");
    const Probe second(r1_first ? "probe_r2" : "probe_r1");
    CHECK(first.roundTrip() == 0);
    CHECK(second.roundTrip() == 0);
    CHECK(first.guard().empty());
    CHECK(second.guard().empty());
    CHECK(first.roundTrip() == 0);
}

TEST_CASE("plugins with run time fields work when R1 is loaded first", "[load_order]") {
    loadBoth(true);
}

TEST_CASE("plugins with run time fields work when R2 is loaded first", "[load_order]") {
    loadBoth(false);
}

TEST_CASE("a plugin with run time fields loaded before a generated table keeps working",
          "[load_order]") {
    const Probe plain("probe_r1");
    const Probe table("probe_table");
    CHECK(plain.guard().empty());
    CHECK(plain.roundTrip() == 0);
    // The table of the other plugin is its own business, here it only has to be loaded.
    static_cast<void>(table.guard());
    CHECK(plain.roundTrip() == 0);
}

TEST_CASE("a generated table loaded first is found by the guard in a plugin loaded after it",
          "[load_order]") {
    const Probe table("probe_table");
    const Probe plain("probe_r1");
    CHECK_FALSE(plain.guard().empty());
}

}  // namespace
