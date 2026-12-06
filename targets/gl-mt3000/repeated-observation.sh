#!/bin/sh
set -eu
umask 077
out=$(mktemp -d target/repeated-observation.XXXXXXXX)
echo "Measurements in $out"
ulimit -f 4096
target/release/examples/measure_observation "$out"
bin/cannotlah profile <"$out/events.jsonl" >"$out/profile.json"
cat "$out/collector.json" "$out/profile.json"
target/release/examples/score_observation "$out" >"$out/results.json"
echo "Scored $out/results.json"
