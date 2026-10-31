// A test plugin that uses libunirec the way the flows plugin does, defining its fields at run
// time. The load order test builds it several times with another prefix for the field names, and
// once with a generated field table that the flows plugin must never link.

extern "C" {
#include <unirec/unirec.h>
}

#include <cstdint>
#include <cstring>
#include <string>

#include "flows/unirec.h"

#ifndef PROBE_PREFIX
#error "PROBE_PREFIX names the fields of the probe"
#endif

namespace {

/// The values that the probe stores and reads back.
constexpr uint32_t kNumber = 0xA1B2C3D4U;
constexpr const char* kText = "odd";

/// Returns the field specification with the numeric and the text field of this probe.
std::string format() {
    return std::string("uint32 ") + PROBE_PREFIX + "_NUM,string " + PROBE_PREFIX + "_TXT";
}

}  // namespace

extern "C" {
/// Defines the fields, writes a record and reads it back, see the definition.
__attribute__((visibility("default"))) int probeRoundTrip();

/// Returns the empty string if the field table is the one of libunirec, or the reason.
__attribute__((visibility("default"))) const char* probeGuard();
}

/// Defines the fields, writes a record and reads it back, and returns 0 if all is well or the
/// number of the step that failed.
extern "C" __attribute__((visibility("default"))) int probeRoundTrip() {
    const std::string spec = format();
    ur_template_t* tmplt = ur_define_fields_and_update_template(spec.c_str(), nullptr);
    if (tmplt == nullptr) {
        return 1;
    }
    int result = 0;
    const int num = ur_get_id_by_name((std::string(PROBE_PREFIX) + "_NUM").c_str());
    const int txt = ur_get_id_by_name((std::string(PROBE_PREFIX) + "_TXT").c_str());
    void* record = ur_create_record(tmplt, UR_MAX_SIZE);
    if (num < 0 || txt < 0 || record == nullptr) {
        result = 2;
    } else if (ur_get_type(num) != UR_TYPE_UINT32 || ur_get_type(txt) != UR_TYPE_STRING) {
        // The table that this code reads is not the one that libunirec filled.
        result = 3;
    } else if (ur_set_var(tmplt, record, txt, kText, 3) != UR_OK) {
        result = 4;
    } else {
        std::memcpy(static_cast<char*>(record) + tmplt->offset[num], &kNumber, sizeof kNumber);
        uint32_t number = 0;
        std::memcpy(&number, static_cast<char*>(record) + tmplt->offset[num], sizeof number);
        const std::string text(static_cast<const char*>(ur_get_ptr_by_id(tmplt, record, txt)),
                               ur_get_var_len(tmplt, record, txt));
        if (number != kNumber || text != kText) {
            result = 5;
        }
    }
    ur_free_record(record);
    ur_free_template(tmplt);
    return result;
}

/// Returns the empty string if the field table is the one of libunirec, or the reason.
extern "C" __attribute__((visibility("default"))) const char* probeGuard() {
    static std::string reason;
    const auto checked = marmot::flows::checkUnirecTable();
    reason = checked ? "" : checked.error();
    return reason.c_str();
}
