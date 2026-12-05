#!/bin/sh
# Run from the project root on the directly connected lab Mac.
set -eu
case ${1-trace} in
    trace|pilot|batch|forward) mode=${1-trace} ;;
    *) exit 2 ;;
esac
hash=$(shasum -a 256 target/trace-test | cut -d ' ' -f 1)
[ "${#hash}" = 64 ]
echo "GL-MT3000 trace test SHA256 $hash" >&2
bytes=$(wc -c < target/trace-test | tr -d " ")
upload() {
    cat target/trace-test
    case "$mode" in batch|forward) cat ;; esac
}
upload | python3 -B tools/router_ssh.py "bytes=$bytes; expected=$hash; mode=$mode;"'
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name || { echo "Unexpected board"; exit 1; }
[ "$(cat /etc/glversion)" = 4.9.0-op24 ] && [ "$(uname -m)" = aarch64 ] || {
    echo "Unexpected firmware or architecture"; exit 1
}
v4=$(ip route show)
v6=$(ip -6 route show)
if printf "%s\n" "$v4" "$v6" | grep -q "^default "; then
    echo "Default route present. Verify lab isolation."
    exit 1
fi
[ "$(uname -r)" = 6.6.110 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
command -v timeout >/dev/null
flags() {
    for kind in fork exec exit; do cat "/sys/kernel/debug/tracing/events/sched/sched_process_$kind/enable" || return 1; done
}
before=$(flags)
umask 077
work=$(mktemp -d /tmp/cannotlah-trace.XXXXXX)
registered=no
query="{\"name\":\"cannotlah-lab\"}"
absent() {
    services=$(ubus call service list "$query") || return 1
    [ "$(echo "$services" | tr -d " \t\r\n")" = "{}" ]
}
unregister() {
    ubus call service delete "$query" >/dev/null || return 1
    registered=no
    absent
}
cleanup() {
    if test "$registered" = yes; then unregister || echo "Check lab registration" >&2; fi
    rm -f "$work/trace-test" "$work/sink"
    rmdir "$work"
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM
cd "$work"
head -c "$bytes" > trace-test
echo "$expected  trace-test" | sha256sum -c - >/dev/null
chmod 700 trace-test
status=0
if test "$mode" = forward; then
    test "$(echo "$before" | tr -d "0[:space:]")" = ""
    timeout 90 ./trace-test batch forward
elif test "$mode" = batch; then
    test "$(echo "$before" | tr -d "0[:space:]")" = ""
    absent
    mkfifo sink
    echo READY
    timeout 10 ./trace-test sync
    config="{\"name\":\"cannotlah-lab\",\"instances\":{\"instance1\":{\"command\":[\"/usr/bin/timeout\",\"20\",\"$work/trace-test\",\"batch\",\"lab\"]}}}"
    ubus call service add "$config" >/dev/null
    registered=yes
    timeout 22 cat sink
    unregister
    timeout 90 ./trace-test batch main
    echo SYNC
    timeout 10 ./trace-test sync
elif test "$mode" = pilot; then
    test "$(echo "$before" | tr -d "0[:space:]")" = ""
    for round in 1 2 3; do
        arms="off on"
        if test "$round" = 2; then arms="on off"; fi
        for workload in idle paced burst; do
            for arm in $arms; do
                timeout 30 ./trace-test pilot "$workload" "$arm" "$round" || exit 1
            done
        done
    done
else
    timeout 10 ./trace-test || status=$?
fi
cd /
after=$(flags)
[ "$before" = "$after" ] || { echo "Trace flags changed"; exit 1; }
if test "$mode" = trace; then echo "Trace flags unchanged"; fi
exit "$status"
'
