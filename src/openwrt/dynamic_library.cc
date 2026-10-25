#include "openwrt/dynamic_library.h"

#include <dlfcn.h>

#include <expected>
#include <memory>
#include <string>

namespace marmot {

namespace {

/// Returns the text of the last dlopen() or dlsym() error.
std::string lastError() {
    const char* text = dlerror();
    return text != nullptr ? text : "unknown dlopen error";
}

}  // namespace

std::expected<std::unique_ptr<DynamicLibrary>, std::string> DynamicLibrary::open(
    const std::string& path) {
    void* handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        return std::unexpected(lastError());
    }
    return std::unique_ptr<DynamicLibrary>(new DynamicLibrary(handle));
}

DynamicLibrary::~DynamicLibrary() { dlclose(handle_); }

std::expected<void*, std::string> DynamicLibrary::symbol(const std::string& name) const {
    // dlsym() returns null both for an error and for a symbol whose value is null, so the error
    // state is cleared first and read afterwards.
    dlerror();
    void* address = dlsym(handle_, name.c_str());
    const char* error = dlerror();
    if (error != nullptr) {
        return std::unexpected(std::string(error));
    }
    if (address == nullptr) {
        // Not a function that can be called, and the caller would not check.
        return std::unexpected("symbol " + name + " is null");
    }
    return address;
}

}  // namespace marmot
