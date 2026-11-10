#pragma once

#include <string_view>

namespace marmot::email {

/// Returns whether @p name is a host name: labels of letters, digits and hyphens separated by
/// dots, each of 1 to 63 bytes and with no hyphen at either end, at most 253 bytes in all.
bool validHostName(std::string_view name);

/// Returns whether @p name is the name of a server: a host name whose last label is not a number.
/// An address is refused, because ustream-ssl matches the certificate by DNS name only, and the
/// last label rules out every form of an IPv4 address (127.1 and 2130706433 as well).
bool validServer(std::string_view name);

/// Returns whether @p address is an e-mail address, a local part and a domain with an at sign
/// between them, at most 254 bytes long.
///
/// The local part is a dot-atom of at most 64 bytes: letters, digits and ``!#$%&'*+/=?^_`{|}~-``,
/// with dots between them, none first, last or doubled. The domain is a host name. There is no
/// quoted local part and no address literal, which keeps what is passed on to the server simple.
bool validAddress(std::string_view address);

}  // namespace marmot::email
