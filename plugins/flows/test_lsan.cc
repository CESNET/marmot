// Leak suppressions of the tests that run a libtrap producer in the process.
//
// A libtrap output that is closed while a reader is connected leaks the record of the client,
// and every context leaks the socket path format that TRAP_SOCKET_DIR sets. Both are in libtrap
// and not in the code under test, so only these two allocations are suppressed.

extern "C" {
/// Returns the suppressions that LeakSanitizer reads at start, see its documentation.
const char* __lsan_default_suppressions();  // NOLINT

const char* __lsan_default_suppressions() {  // NOLINT
    return "leak:accept_clients_thread\nleak:trap_check_global_vars\n";
}
}
