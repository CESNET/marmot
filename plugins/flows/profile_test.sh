#!/bin/sh
# Runs marmot-flows-profile against a temporary UCI directory with the host uci.
#
# Usage: profile_test.sh <marmot-flows-profile> <directory of uci>

script=$1
PATH=$2:$PATH
export PATH

dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
conf=$dir/config
mkdir "$conf"

failures=0

check() {
    if ! "$@"; then
        echo "FAILED: $*" >&2
        failures=$((failures + 1))
    fi
}

# Runs the script with the arguments, which must succeed.
run() {
    "$script" -c "$conf" -- "$@" || {
        echo "FAILED: the script failed with: $*" >&2
        failures=$((failures + 1))
    }
}

# Returns the value of the option or list that uci shows.
show() {
    uci -c "$conf" -t "$dir/save" show "ipfixprobe.$1" 2>/dev/null
}

equals() {
    [ "$(show "$1")" = "$2" ]
}

profile_is() {
    equals marmot "ipfixprobe.marmot=profile
ipfixprobe.marmot.enabled='1'
ipfixprobe.marmot.output='unirec'
ipfixprobe.marmot.unirec_ifc='u:marmot-flows:timeout=-2'
ipfixprobe.marmot.plugins='basicplus' 'dnssd;txt=/usr/share/marmot/dnssd-txt.conf' 'http' 'idpcontent' 'tls'
ipfixprobe.marmot.interfaces=$1"
}

# The profile is created, and the file with it.
run br-lan eth1
check profile_is "'br-lan' 'eth1'"

# A second run with the same netdevs leaves the file alone.
cp "$conf/ipfixprobe" "$dir/before"
touch -d '2001-01-01 00:00:00' "$conf/ipfixprobe"
run br-lan eth1
check cmp -s "$dir/before" "$conf/ipfixprobe"
check [ "$(date -r "$conf/ipfixprobe" +%Y)" = 2001 ]

# With -f a profile that matches is accepted and not written again (the reload that it makes sure
# of is not checked, the script runs the init script of the host only if it has one).
check "$script" -c "$conf" -f -- br-lan eth1
check cmp -s "$dir/before" "$conf/ipfixprobe"
check [ "$(date -r "$conf/ipfixprobe" +%Y)" = 2001 ]

# Other netdevs replace the old ones.
run br-lan
check profile_is "'br-lan'"
run eth1 eth2 eth3
check profile_is "'eth1' 'eth2' 'eth3'"

# Whatever the user did to the plugins is undone, the other options are not touched.
uci -c "$conf" -t "$dir/save" delete ipfixprobe.marmot.plugins
uci -c "$conf" -t "$dir/save" add_list ipfixprobe.marmot.plugins=ssdp
uci -c "$conf" -t "$dir/save" add_list ipfixprobe.marmot.plugins=dnssd
uci -c "$conf" -t "$dir/save" set ipfixprobe.marmot.cache_size=19
uci -c "$conf" -t "$dir/save" commit ipfixprobe
run eth1 eth2 eth3
check equals marmot.plugins "ipfixprobe.marmot.plugins='basicplus' 'dnssd;txt=/usr/share/marmot/dnssd-txt.conf' 'http' 'idpcontent' 'tls'"
check equals marmot.cache_size "ipfixprobe.marmot.cache_size='19'"

# A profile with the old interface spec gets the timeout.
uci -c "$conf" -t "$dir/save" set ipfixprobe.marmot.unirec_ifc=u:marmot-flows
uci -c "$conf" -t "$dir/save" commit ipfixprobe
run eth1 eth2 eth3
check equals marmot.unirec_ifc "ipfixprobe.marmot.unirec_ifc='u:marmot-flows:timeout=-2'"

# A disabled profile is enabled again.
uci -c "$conf" -t "$dir/save" set ipfixprobe.marmot.enabled=0
uci -c "$conf" -t "$dir/save" commit ipfixprobe
run eth1 eth2 eth3
check equals marmot.enabled "ipfixprobe.marmot.enabled='1'"

# Other profiles and the lines before the profile stay as they are.
uci -c "$conf" -t "$dir/save" set ipfixprobe.other=profile
uci -c "$conf" -t "$dir/save" set ipfixprobe.other.enabled=1
uci -c "$conf" -t "$dir/save" add_list ipfixprobe.other.interfaces=lan3
uci -c "$conf" -t "$dir/save" commit ipfixprobe
run eth9
check equals other "ipfixprobe.other=profile
ipfixprobe.other.enabled='1'
ipfixprobe.other.interfaces='lan3'"
check equals marmot.interfaces "ipfixprobe.marmot.interfaces='eth9'"

# A profile in a file that holds other things is added to them.
printf "config ipfixprobe 'settings'\n\toption verbose '1'\n" >"$conf/ipfixprobe"
run eth1
check equals settings "ipfixprobe.settings=ipfixprobe
ipfixprobe.settings.verbose='1'"
check profile_is "'eth1'"

# Without netdevs the profile is disabled and loses its interfaces, the other options stay.
uci -c "$conf" -t "$dir/save" set ipfixprobe.marmot.cache_size=19
uci -c "$conf" -t "$dir/save" commit ipfixprobe
run
check equals marmot.enabled "ipfixprobe.marmot.enabled='0'"
check equals marmot.cache_size "ipfixprobe.marmot.cache_size='19'"
check equals marmot.interfaces ""
check equals settings "ipfixprobe.settings=ipfixprobe
ipfixprobe.settings.verbose='1'"

# A second run without netdevs leaves the file alone.
cp "$conf/ipfixprobe" "$dir/before"
run
check cmp -s "$dir/before" "$conf/ipfixprobe"

# The netdevs enable the profile again.
run eth2
check equals marmot.enabled "ipfixprobe.marmot.enabled='1'"
check equals marmot.interfaces "ipfixprobe.marmot.interfaces='eth2'"

# A profile that does not exist is not created, neither is the file.
printf "config ipfixprobe 'settings'\n\toption verbose '1'\n" >"$conf/ipfixprobe"
cp "$conf/ipfixprobe" "$dir/before"
run
check cmp -s "$dir/before" "$conf/ipfixprobe"
check equals marmot ""
rm "$conf/ipfixprobe"
run
check [ ! -e "$conf/ipfixprobe" ]

# A directory that cannot be written is an error.
if "$script" -c "$dir/none" eth1 2>/dev/null; then
    echo "FAILED: a missing directory was accepted" >&2
    failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || exit 1
echo "all checks passed"
