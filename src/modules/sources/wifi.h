#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "core/address.h"
#include "openwrt/blob.h"

namespace marmot {

/// One authorized station of the reply of `get_clients` of a hostapd object.
struct WifiClient {
    MacAddr mac;             ///< Hardware address of the station.
    int32_t signal_dbm = 0;  ///< Signal strength, 0 if hostapd did not report it.
    uint32_t rate_kbps = 0;  ///< Rate of the AP towards the station, 0 if not reported.
};

/// Reads the authorized stations of the reply of `get_clients`.
///
/// A station that is not authorized (still in the handshake) or whose key is no hardware address
/// is skipped. The list stops at @p max_clients entries.
///
/// hostapd reports the transmit rate as kbit/s times 100 (it scales the value of the driver twice),
/// so 300 Mbit/s reads 30000000. The rate here is the kbit/s.
std::vector<WifiClient> parseClients(const BlobView& reply, size_t max_clients);

/// What the reply of `get_status` of a hostapd object says about the BSS.
struct WifiApStatus {
    std::string ssid;       ///< Network name, empty if missing.
    std::string phy;        ///< The radio the BSS runs on, empty if missing.
    uint32_t freq_mhz = 0;  ///< Current channel frequency, 0 if missing.
};

/// Reads the reply of `get_status`. A missing member stays empty or 0.
WifiApStatus parseApStatus(const BlobView& reply);

}  // namespace marmot
