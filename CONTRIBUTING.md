# Contributing to Marmot

## Development setup

CI uses `ubuntu:26.04`, where all tools come from the distribution (GCC 15.2 and 14.3, clang,
clang-format and clang-tidy 21, cppcheck 2.19, CMake 4.2):

```sh
sudo apt install build-essential g++-14 clang cmake ninja-build git python3-venv \
    clang-format clang-tidy cppcheck doxygen
```

On Ubuntu 26.04, GCC is 15.2 by default, but OpenWrt toolchain uses GCC 14, so both are used here.
Strictly speaking, GCC 14 or newer is required.

pre-commit comes from PyPI, in a virtual environment inside the repository. It installs cpplint
and shellcheck into its own environments.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.dev.txt
pre-commit install
```

clang-tidy reads `build/compile_commands.json`: configure the `dev` preset before committing, and
again after adding source files.

## Build and test

| Preset | Purpose |
|---|---|
| `dev` | Debug in `build/`, used by clang-tidy |
| `asan` | Debug with ASan and UBSan |
| `release` | `-Os`, like the OpenWrt packages |
| `gcc14` | GCC 14, the compiler and libstdc++ of OpenWrt 25.12 |
| `clang` | clang, which rejects some code that GCC accepts |
| `coverage` | Debug with gcov, for the coverage report |

```sh
cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

Test coverage comes from gcovr (in `requirements.dev.txt`), configured by `gcovr.cfg`. CI prints
the summary and keeps the HTML report as the `coverage-html` artifact.

```sh
cmake --preset coverage
cmake --build --preset coverage
ctest --preset coverage
gcovr --html-details build-coverage/html/
```

Unit tests sit next to the code as `<name>_test.cc`. `tests/` holds the shared test support and
the scenario tests. Each layer (`src/core`, `src/openwrt`, `src/modules`, `plugins`) links only the
layers before it.

## Host prefix

To run marmotd on a development machine against a private `ubusd`, with no root and no OpenWrt,
`FEED_DIR=<feed-the-marmots checkout> scripts/build-host-deps.sh` builds libubox, ubus, uci,
libnl-tiny, libtrap, libunirec and ipfixprobe into `~/.local/owrt-host` (`PREFIX`), with the
feed's patches and a host-only ubusd patch that trusts clients of its own user. The presets add
that prefix to `CMAKE_PREFIX_PATH`. A git-ignored `CMakeUserPresets.json` can point elsewhere.

## Code style

[Google C++ Style](https://google.github.io/styleguide/cppguide.html), with these changes:

- C++23, limited to what GCC 14 supports
- braces on all conditionals and loops
- 100 columns
- 4-space indentation, access specifiers at half of it
- camelCase functions and methods (`monotonicNow()`)
- `#pragma once` instead of include guards.

Avoid `<iostream>`, `<sstream>` and `std::regex`: they are large on the router.

## No exceptions

Marmot code is built with `-fno-exceptions`. Only Catch2 and the `*_test.cc` files use exceptions.

- Fallible functions return `std::expected<T, Error>`, absent values are `std::optional`.
- Constructors cannot fail: fallible construction goes through a static `create()`.
- No calls that report errors only by throwing: `at()`, `std::sto*()` (use `std::from_chars()`),
  unchecked `value()`, runtime format strings. Without exceptions they abort.

## Comments

Everything declared in `src/` and `tests/support/`, private members included, is documented with
Doxygen comments, always in the `@` form:

- Classes, structs, enums, functions, methods, aliases and namespace-scope variables: a leading
  `///` block. Its first sentence, up to the first full stop followed by a space, is the brief, so
  there is no `@brief` tag. It is necessary to keep `e.g.` and similar abbreviations out of it.
  Details may follow after a blank `///` line.
- Members and enumerators: a trailing `///<` comment.
- `@param`, `@return` and `@tparam` where they say more than the brief. Names must match, and
  `@return` is never used on `void` functions.
- Comments say why and state contracts (units, ownership, when `std::nullopt` is returned), not
  restate the name.
- Comments inside function bodies are plain `//`.

Clang builds check the comments with `-Wdocumentation`. Doxygen generates the API docs from the
`Doxyfile`: run `doxygen` in the repository root or `cmake --build --preset dev --target docs`, and
open `build-docs/html/index.html`. An undocumented item is an error, and CI fails on it.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) specification is followed:

- Title: `<type>[(<scope>)]: <imperative, lower case>`, e.g. `feat(core): add injectable clock`.
  The scope is optional.
- Body, if needed: description of the changes. Generally written in third person ("Adds ...",
  "Makes it possible to ...").
- At most 74 characters per line.
