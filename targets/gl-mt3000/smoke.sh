#!/bin/sh
# Run from the project root on the directly connected lab Mac.
set -eu
dir=target/aarch64-unknown-linux-musl/release
hash=$(shasum -a 256 "$dir/cannotlah" | cut -d ' ' -f 1)
[ "${#hash}" = 64 ]
local_work=$(mktemp -d)
trap 'rm -f "$local_work/replay.jsonl"; rmdir "$local_work"' EXIT
./bin/cannotlah replay "$local_work/replay.jsonl" < tests/fixtures/events.jsonl
reference=$(shasum -a 256 "$local_work/replay.jsonl" | cut -d ' ' -f 1)
[ "${#reference}" = 64 ]
echo "Testing ARM64 cannotlah SHA256 $hash"
COPYFILE_DISABLE=1 tar -cf - -C "$PWD/$dir" cannotlah -C "$PWD/tests/fixtures" events.jsonl |
python3 -B tools/router_ssh.py "expected=$hash; reference=$reference;"'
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
umask 077
work=$(mktemp -d /tmp/cannotlah.XXXXXX)
trap "rm -f $work/cannotlah $work/events.jsonl $work/replay.jsonl; rmdir $work" EXIT
cd "$work"
tar -xf - cannotlah events.jsonl
echo "$expected  cannotlah" | sha256sum -c -
./cannotlah validate-events < events.jsonl
./cannotlah replay replay.jsonl < events.jsonl
./cannotlah validate-events < replay.jsonl
echo "$reference  replay.jsonl" | sha256sum -c -
status=0
printf "%s\n" "{}" | ./cannotlah validate-events || status=$?
[ "$status" = 1 ] || exit 1
echo "Missing fields rejected"
cd /
'
