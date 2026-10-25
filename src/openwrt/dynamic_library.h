#pragma once

#include <expected>
#include <memory>
#include <string>
#include <utility>

namespace marmot {

/// A shared library loaded with dlopen(), for the plugins.
///
/// The symbols are local to the library (RTLD_LOCAL) and resolved when it is loaded (RTLD_NOW),
/// so a missing dependency fails here and not in the middle of a call. Destroying the object
/// unloads the library. Everything that came out of it (code, objects with its vtables) must be
/// gone by then.
class DynamicLibrary {
  public:
    /// Loads the library at @p path, or returns the text of dlerror() as the error.
    static std::expected<std::unique_ptr<DynamicLibrary>, std::string> open(
        const std::string& path);

    DynamicLibrary(const DynamicLibrary&) = delete;
    DynamicLibrary& operator=(const DynamicLibrary&) = delete;
    ~DynamicLibrary();

    /// Returns the function @p name of type @p Function, or the text of dlerror() as the error.
    ///
    /// @tparam Function the function type, for example `int(const char*)`.
    template <typename Function>
    std::expected<Function*, std::string> function(const std::string& name) const {
        auto address = symbol(name);
        if (!address) {
            return std::unexpected(std::move(address.error()));
        }
        // POSIX requires a data pointer to a function to be convertible.
        return reinterpret_cast<Function*>(*address);
    }

  private:
    /// Takes over the dlopen() @p handle.
    explicit DynamicLibrary(void* handle) : handle_(handle) {}

    /// Looks up @p name, or returns the text of dlerror() as the error.
    std::expected<void*, std::string> symbol(const std::string& name) const;

    void* handle_;  ///< From dlopen(), closed by the destructor.
};

}  // namespace marmot
