#!/bin/bash
# Pipe the authenticated SSH stream directly to the local bounded collector.
set -euo pipefail
umask 077
mkdir -p target
out=$(mktemp -d target/pilot.XXXXXXXX)
echo "Pilot output: $out"
ulimit -f 2048
sh targets/gl-mt3000/trace.sh pilot 2>"$out/session.log" |
    ./bin/cannotlah replay "$out/events.jsonl" >"$out/collector.json" || {
        echo "Incomplete pilot. Inspect $out/session.log and collector.json" >&2
        exit 1
    }
grep '^{' "$out/session.log" >"$out/measurements.jsonl"
./bin/cannotlah profile <"$out/events.jsonl" >"$out/profile.json"
cat "$out/collector.json" "$out/profile.json"
./bin/cannotlah pilot-report "$out/measurements.jsonl" <"$out/events.jsonl" >"$out/results.json"
cat "$out/results.json"
