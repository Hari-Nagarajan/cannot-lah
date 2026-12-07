#!/bin/sh
set -eu
beryl() {
    python3 -B tools/router_ssh.py "$@"
}
hash=$(shasum -a 256 target/trace-test | cut -d ' ' -f 1)
[ "${#hash}" = 64 ]
echo "GL-MT3000 trace-test SHA256 $hash"
rc=0
beryl "expected=$hash;"'
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = "6.6.110 aarch64" ]
v4=$(ip route show)
v6=$(ip -6 route show)
if printf "%s\n" "$v4" "$v6" | grep -q "^default "; then exit 1; fi
query="{\"name\":\"cannotlah-sandbox\"}"
absent(){
    listing=$(ubus call service list "$query") || return 1
    [ "$(echo "$listing" | tr -d " \t\r\n")" = "{}" ]
}
flags(){
    for op in symlinkat linkat connect; do
        [ "$(cat /sys/kernel/debug/tracing/events/syscalls/sys_exit_$op/enable)" = 0 ] || return 1
    done
}
absent
flags
for dir in /tmp/cannotlah-sandbox.*; do [ ! -e "$dir" ] || exit 1; done
if pidof trace-test >/dev/null; then exit 1; fi
umask 077
work=$(mktemp -d /tmp/cannotlah-sandbox.XXXXXX)
registered=no
unregister(){
    listing=$(ubus call service list "$query") || return 1
    echo "$listing" | grep -Fq "$work/trace-test" || return 1
    ubus call service delete "$query" >/dev/null || return 1
    registered=no
    absent
}
cleanup(){
    cd /
    if [ "$registered" = yes ]; then
        unregister || { echo "Inspect test registration before cleanup" >&2; exit 1; }
    fi
    for arm in before filtered after; do
        d="$work/$arm"
        if [ -d "$d" ]; then
            rm -f "$d/sym" "$d/hard" "$d/seed" "$d/counter" "$d/witness"
            rmdir "$d"
        fi
    done
    rm -f "$work/trace-test"
    rmdir "$work"
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM
cd "$work"
cat > trace-test
echo "$expected  trace-test" | sha256sum -c -
chmod 700 trace-test
for arm in before filtered after; do
    echo "arm=$arm"
    mkdir "$arm"
    absent
    config="{\"name\":\"cannotlah-sandbox\",\"instances\":{\"instance1\":{\"command\":[\"/usr/bin/timeout\",\"18\",\"$work/trace-test\",\"sandbox\",\"serve\",\"$arm\"]}}}"
    registered=yes
    ubus call service add "$config" >/dev/null
    timeout 12 ./trace-test sandbox client "$arm"
    unregister
    flags
done
' < target/trace-test || rc=$?
beryl '
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
listing=$(ubus call service list "{\"name\":\"cannotlah-sandbox\"}")
[ "$(echo "$listing" | tr -d " \t\r\n")" = "{}" ]
if pidof trace-test >/dev/null; then exit 1; fi
for dir in /tmp/cannotlah-sandbox.*; do [ ! -e "$dir" ] || exit 1; done
for op in symlinkat linkat connect; do
    [ "$(cat /sys/kernel/debug/tracing/events/syscalls/sys_exit_$op/enable)" = 0 ]
done
echo "Fresh SSH, registration absent, processes and directories gone, trace flags clear"
'
exit "$rc"
