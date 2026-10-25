#pragma once

// The C structs of libubox, ubus and uci that the headers of this layer mention, declared here so
// that they need no C headers. The names are not ours.
// NOLINTNEXTLINE(readability-identifier-naming)
struct blob_attr;
// NOLINTNEXTLINE(readability-identifier-naming)
struct blob_buf;
// NOLINTNEXTLINE(readability-identifier-naming)
struct ubus_context;
// NOLINTNEXTLINE(readability-identifier-naming)
struct uci_context;
// NOLINTNEXTLINE(readability-identifier-naming)
struct uci_section;
// NOLINTNEXTLINE(readability-identifier-naming)
struct uci_package;
