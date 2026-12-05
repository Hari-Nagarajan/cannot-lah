#!/bin/sh
# Fixed read-only inventory. Print no addresses, boot IDs, credentials or command lines.
set -eu
python3 -B tools/router_ssh.py 'sh -s' <<'REMOTE'
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
v4=$(ip route show)
v6=$(ip -6 route show)
if printf "%s\n" "$v4" "$v6" | grep -q "^default "; then
    echo "Default route present. Verify lab isolation."
    exit 1
fi
date -u +%F
cat /tmp/sysinfo/model /tmp/sysinfo/board_name /etc/glversion /etc/openwrt_version
uname -mr
grep -E '^DISTRIB_(ARCH|RELEASE|TARGET)=' /etc/openwrt_release
grep -E '^(MemAvailable|MemTotal):' /proc/meminfo
df -k /overlay /tmp
for file in /lib/ld-musl-aarch64.so.1 /proc/config.gz /sys/kernel/btf/vmlinux; do
    if test -r "$file"; then echo "$file readable"; else echo "$file unavailable"; fi
done
grep -E ' (cgroup2|tracefs|bpf) ' /proc/mounts
for file in /proc/sys/net/core/bpf_jit_enable /proc/sys/kernel/perf_event_paranoid; do
    printf "%s " "$file"
    cat "$file" || echo unknown
done
for kind in fork exec exit; do
    dir="/sys/kernel/debug/tracing/events/sched/sched_process_$kind"
    printf "%s id=" "$kind"; cat "$dir/id" || echo unknown
    printf "%s tracefs enabled=" "$kind"; cat "$dir/enable" || echo unknown
done
for service in dropbear dnsmasq uhttpd log rpcd; do
    for dir in /sys/fs/cgroup/services/"$service"/*; do
        test -d "$dir" || continue
        ls -id "$dir"
        printf "members="; wc -l < "$dir/cgroup.procs"
    done
done
for flag in flow_offloading flow_offloading_hw; do
    printf "%s " "$flag"
    uci -q get "firewall.@defaults[0].$flag" || echo "unset or unknown"
done
if tables=$(nft list flowtables 2>/dev/null); then
    # nft also emits empty table headers when there are no flowtables.
    if printf "%s\n" "$tables" | grep -Eq '^[[:space:]]*flowtable[[:space:]]'; then
        echo "flowtables listed"
    else
        echo "no flowtable declarations listed"
    fi
else echo "flowtables unknown"; fi
if pidof trace-test >/dev/null; then echo "trace-test still running"; exit 1; fi
for dir in /tmp/cannotlah-trace.*; do
    if test -d "$dir"; then echo "trace directory remains"; exit 1; fi
done
echo "No trace-test process or temporary directory found"
REMOTE
