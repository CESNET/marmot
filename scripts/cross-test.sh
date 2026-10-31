#!/bin/sh
# Builds the flows tests that need no OpenWrt libraries with the toolchain of an OpenWrt SDK and
# runs them with qemu-user. Usage: scripts/cross-test.sh <sdk-dir> [build-dir]
#
# The SDK must have libtrap and libunirec built, for example with
# `make package/nemea-framework/compile` after adding the feed of Marmot.
set -eu

[ $# -ge 1 ] || { echo "usage: $0 <sdk-dir> [build-dir]" >&2; exit 2; }
src=$(cd "$(dirname "$0")/.." && pwd)
sdk=$(cd "$1" && pwd)
stage=$sdk/staging_dir

# An SDK has one of each, the checks below catch a pattern that matches nothing.
toolchain=$(echo "$stage"/toolchain-*)
target=$(echo "$stage"/target-*)
cxx=$(echo "$toolchain"/bin/*-openwrt-linux-musl-g++)
[ -x "$cxx" ] || { echo "no C++ compiler in $toolchain/bin" >&2; exit 1; }
[ -d "$target/usr/lib" ] || { echo "no staged target in $stage" >&2; exit 1; }

triple=$(basename "$cxx" -g++)
arch=${triple%%-*}
build=${2:-$src/build-cross-$(basename "$target" | sed 's/^target-//')}

# ur_processor.sh runs on the build host, the SDK stages it with the host tools of the target.
PATH=$PATH:$target/host/bin:$stage/host/bin
export PATH
# The wrappers of the toolchain look for the toolchain here.
STAGING_DIR=$stage
export STAGING_DIR

# The musl loader and the C++ runtime are in the toolchain, libtrap and libunirec in the target.
libs=$target/usr/lib:$toolchain/lib
emulator="qemu-$arch;-L;$toolchain;-E;LD_LIBRARY_PATH=$libs"

# 64-bit atomics of the plugin are a call into libatomic on 32-bit MIPS.
libraries=-latomic

cmake -S "$src" -B "$build" -G Ninja \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR="$arch" \
    -DCMAKE_CXX_COMPILER="$cxx" \
    -DCMAKE_FIND_ROOT_PATH="$target" \
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCMAKE_CXX_STANDARD_LIBRARIES="$libraries" \
    -DCMAKE_CROSSCOMPILING_EMULATOR="$emulator" \
    -DMARMOT_BUILD_TESTS=ON \
    -DMARMOT_FLOWS_TESTS_ONLY=ON \
    -DMARMOT_WERROR=ON
cmake --build "$build"
ctest --test-dir "$build" --output-on-failure
