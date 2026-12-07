#!/bin/sh
set -eu
beryl() {
    python3 -B tools/router_ssh.py "$@"
}
hash=$(shasum -a 256 target/jail-test | cut -d ' ' -f 1)
[ "${#hash}" = 64 ]
echo "GL-MT3000 jail-test SHA256 $hash"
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
for dir in /tmp/cannotlah-jail.*; do [ ! -e "$dir" ] || exit 1; done
umask 077
work=$(mktemp -d /tmp/cannotlah-jail.XXXXXX)
cleanup(){
    cd /
    rm -f "$work/jail-test" "$work/cannotlah-canary" "$work/allowed" "$work/error"
    rmdir "$work"
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM
cd "$work"
cat > jail-test
echo "$expected  jail-test" | sha256sum -c -
chmod 700 jail-test
absent(){
    [ ! -e cannotlah-canary ] && [ ! -L cannotlah-canary ]
}
control(){
    absent
    timeout 5 /bin/busybox mkfifo cannotlah-canary
    [ -p cannotlah-canary ]
    rm cannotlah-canary
    absent
    echo "$1 mkfifo succeeded"
}
control before
status=0
marker=$(timeout 5 ./jail-test 2>error) || status=$?
echo "$marker"
cat error
absent
[ "$status" = 1 ]
[ "$marker" = "filter=active regular=allowed fifo=EPERM" ]
[ "$(cat allowed)" = ok ]
grep -F "cannotlah-canary" error | grep -q "Operation not permitted"
echo "filtered mkfifo denied, exit 1, no FIFO"
control after
' < target/jail-test || rc=$?
beryl '
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
if pidof jail-test >/dev/null; then exit 1; fi
for dir in /tmp/cannotlah-jail.*; do [ ! -e "$dir" ] || exit 1; done
echo "Fresh SSH session OK, no test process or directory"
'
exit "$rc"
