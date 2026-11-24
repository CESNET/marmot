#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include "core/clock.h"
#include "core/module.h"

// The interface between marmotd and a plugin, a shared library that holds modules and channel
// types.
//
// A plugin includes only headers. marmotd exports the functions of the core, so the plugin links
// against none of them and calls the ones in the process that loads it. It exports one symbol,
// marmot_plugin_entry(), and everything else stays local. marmotd and its plugins are built with
// the same compiler and the same libstdc++, because C++ objects cross the boundary.
//
// So a plugin is supported only with the marmotd built from the same source and SDK, and the
// packages of the feed require the marmotd of their build. kPluginApiVersion catches a change of
// this interface, not another toolchain or other build options.
//
// Every plugin instantiates its own copy of the templates and inline functions of the headers.
// So a core header must not get mutable static or inline state, which the copies would not share.

namespace marmot {

class ChannelType;

/// The version of this interface. A plugin that reports another one is not loaded.
inline constexpr uint32_t kPluginApiVersion = 19;

/// Creates a module. The caller owns it and destroys it before the plugin is unloaded.
using ModuleFactory = std::unique_ptr<Module> (*)();

/// Creates a channel type, which uses @p clock. The caller owns it and destroys it before the
/// plugin is unloaded, after it removed the type from the Notifier.
using ChannelTypeFactory = std::unique_ptr<ChannelType> (*)(const Clock& clock);

/// What the entry of a plugin returns. The first member never changes, so that marmotd can read
/// the version of a plugin that it does not understand.
struct PluginInfo {
    uint32_t api_version;                     ///< Must be kPluginApiVersion.
    size_t factory_count;                     ///< Length of @c factories.
    const ModuleFactory* factories;           ///< One for each module of the plugin.
    size_t channel_type_count;                ///< Length of @c channel_types.
    const ChannelTypeFactory* channel_types;  ///< One for each channel type of the plugin.
};

}  // namespace marmot

/// Defines the entry function of a plugin that has @p info as its static PluginInfo.
#define MARMOT_DEFINE_PLUGIN(info)                                              \
    extern "C" __attribute__((visibility("default"))) const marmot::PluginInfo* \
    marmot_plugin_entry();                                                      \
    extern "C" const marmot::PluginInfo* marmot_plugin_entry() { return &(info); }
