#!/bin/sh
# Samples the load of the router once a second into /tmp/bench-samples.txt, for marmot-bench.
# Every block starts with a line "T <epoch seconds> <uptime>" and holds raw lines of /proc and
# the status of marmotd (one line), the parsing is done by the harness. A process that is not
# running just has no lines.

OUT=/tmp/bench-samples.txt

# Prints the process id of the main process of a service (procd starts it, so its parent is init),
# marmotd has short-lived children of the same name.
main_pid() {
	for pid in $(pidof "$1"); do
		if read -r _ _ _ ppid _ <"/proc/$pid/stat" && [ "$ppid" = 1 ]; then
			echo "$pid"
			return
		fi
	done
}

while true; do
	{
		read -r up _ </proc/uptime
		echo "T $(date +%s) $up"
		echo "cpu $(head -n 1 /proc/stat)"
		for name in marmotd ipfixprobe; do
			pid=$(main_pid "$name")
			[ -n "$pid" ] || continue
			echo "stat $name $(cat "/proc/$pid/stat")"
			echo "mem $name $(grep -E 'VmRSS|VmHWM' "/proc/$pid/status" | tr -s ' \n\t' ' ')"
		done
		echo "avail $(grep MemAvailable /proc/meminfo)"
		echo "ct $(cat /proc/sys/net/netfilter/nf_conntrack_count) $(cat /proc/sys/net/netfilter/nf_conntrack_max)"
		echo "ctstat $(awk 'NR > 1 { printf "%s %s ", $5, $10 }' /proc/net/stat/nf_conntrack)"
		read -r before _ </proc/uptime
		status=$(ubus call marmot status 2>/dev/null | tr -d '\n\t')
		read -r after _ </proc/uptime
		echo "status $before $after $status"
	} >>"$OUT"
	sleep 1
done
