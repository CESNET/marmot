#!/usr/bin/env bash
# Builds libubox, ubus, uci, libnl-tiny, ustream-ssl and uclient (as in OpenWrt 25.12.5) and
# libtrap, libunirec and ipfixprobe (as packaged by feed-the-marmots) into PREFIX, to run marmotd on
# a host without root.
#
#   FEED_DIR  feed-the-marmots checkout (required)
#   PREFIX    install prefix (default: ~/.local/owrt-host)
#
# Needs: cmake ninja-build git patch autoconf automake libtool pkg-config libjson-c-dev
#        libpcap-dev libssl-dev liblz4-dev libfuse3-dev libunwind-dev
set -euo pipefail

if [ ! -f "${FEED_DIR:-}/ipfixprobe/Makefile" ]; then
    echo "error: set FEED_DIR to a feed-the-marmots checkout" >&2
    exit 1
fi
PREFIX="${PREFIX:-$HOME/.local/owrt-host}"
WORK="${XDG_CACHE_HOME:-$HOME/.cache}/marmot/host-deps"
HOST_PATCHES="$(cd "$(dirname "$0")" && pwd)/host-patches"
OPENWRT=https://git.openwrt.org/project

# fetch <name> <url> <commit>: a clean checkout in $WORK/src/<name>.
fetch() {
    local dir="$WORK/src/$1"
    [ -d "$dir/.git" ] || git clone -q "$2" "$dir"
    git -C "$dir" cat-file -e "$3^{commit}" 2> /dev/null || git -C "$dir" fetch -q origin
    git -C "$dir" checkout -q -f --detach "$3"
    git -C "$dir" clean -q -ffdx
}

apply() {
    local dir="$WORK/src/$1" p
    shift
    for p in "$@"; do
        patch -d "$dir" -p1 -s --batch < "$p"
    done
}

cmake_build() {
    local name=$1
    shift
    cmake -S "$WORK/src/$name" -B "$WORK/build/$name" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_PREFIX_PATH="$PREFIX" \
        -DCMAKE_INSTALL_RPATH="$PREFIX/lib" "$@" > /dev/null
    cmake --build "$WORK/build/$name"
    cmake --install "$WORK/build/$name" > /dev/null
}

# feed_var <package> <variable>: a value from the feed's package Makefile.
feed_var() {
    sed -n "s/^$2:=//p" "$FEED_DIR/$1/Makefile"
}

rm -rf "$WORK/build"
mkdir -p "$WORK/src" "$PREFIX"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"

fetch libubox "$OPENWRT/libubox.git" 7dd127841e82eb1cfb61185da37dde7b9bd9ba6d
cmake_build libubox -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF
fetch ubus "$OPENWRT/ubus.git" 24864e7840b3a02a9ef76284a373f6b2f00b8a9b
apply ubus "$HOST_PATCHES"/ubus/*.patch
cmake_build ubus -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF -DENABLE_SYSTEMD=OFF
fetch uci "$OPENWRT/uci.git" 66127cd76c5d0bd46d5a90302cc6110f53a4e2f8
cmake_build uci -DBUILD_LUA=OFF
fetch libnl-tiny "$OPENWRT/libnl-tiny.git" 40493a655d8caa2ccf5206dde1e733abe2920432
cmake_build libnl-tiny
# uclient includes the header of ustream-ssl, which the daemon loads at run time. Here it is built
# with OpenSSL, on the router it is the mbedtls variant.
fetch ustream-ssl "$OPENWRT/ustream-ssl.git" 99f1c0db5a729f615bc5114b3b52fd8ac8083f34
cmake_build ustream-ssl
fetch uclient "$OPENWRT/uclient.git" daad21fa2c17cae54d37149bf27bb3dd78e50a3f
cmake_build uclient -DBUILD_UCODE=OFF

fetch nemea-framework "$(feed_var nemea-framework PKG_SOURCE_URL)" \
    "$(feed_var nemea-framework PKG_SOURCE_VERSION)"
apply nemea-framework "$FEED_DIR"/nemea-framework/patches/*.patch
(
    cd "$WORK/src/nemea-framework"
    autoreconf -fi > /dev/null
    # The feed's options.
    ./configure -q --prefix="$PREFIX" --disable-static --without-openssl --without-libxml2 \
        --disable-python --disable-pycommon --disable-pytrap --disable-examples --disable-tests \
        --with-ifcbuffercount=50 --with-ifcbuffersize=5000 --with-ifcmaxclients=8 \
        LDFLAGS="-Wl,-rpath,$PREFIX/lib"
    make -j"$(nproc)" > /dev/null
    make install > /dev/null
)

fetch ipfixprobe "$(feed_var ipfixprobe PKG_SOURCE_URL)" "$(feed_var ipfixprobe PKG_SOURCE_VERSION)"
fetch telemetry https://github.com/CESNET/telemetry.git \
    "$(feed_var ipfixprobe TELEMETRY_SOURCE_VERSION)"
# Patches 2xx only change OpenWrt's Release flags.
apply ipfixprobe "$FEED_DIR"/ipfixprobe/patches/1*.patch
# With ENABLE_NEMEA every plugin includes unirec/unirec.h, but only the UniRec ones get the include
# directory of libunirec. In OpenWrt it is on the default path, CPATH does the same here.
CPATH="$PREFIX/include" cmake_build ipfixprobe -DENABLE_RPMBUILD=OFF -DENABLE_TESTS=OFF \
    -DENABLE_INPUT_PCAP=ON -DENABLE_PROCESS_QUIC=ON -DENABLE_NEMEA=ON -DENABLE_OUTPUT_UNIREC=ON \
    -DUR_PROCESSOR="$PREFIX/bin/ur_processor.sh" -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
    -DFETCHCONTENT_SOURCE_DIR_TELEMETRY="$WORK/src/telemetry"
# As in the feed: process plugins link the IPFIX output plugin.
ln -sfn ipfixprobe/output/libipfixprobe-output-ipfix.so "$PREFIX/lib/libipfixprobe-output-ipfix.so"
