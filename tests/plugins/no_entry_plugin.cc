// A shared library that is built like a plugin and lacks the entry function.

namespace marmot {

extern "C" int marmotNotTheEntry();

/// Something that is not the entry.
extern "C" int marmotNotTheEntry() { return 1; }

}  // namespace marmot
