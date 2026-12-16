#!/bin/sh
# Fixed 100-request read-only RPC sample on the factory or confined real listener.
set -eu
mode=$1
case "$mode" in factory|confined) ;; *) exit 2;; esac
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
if [ "$mode" = factory ]; then
  master=$(ubus -S call service list '{"name":"nginx"}' | jq -r '.nginx.instances.instance1.pid')
  [ "$(ubus -S call service list '{"name":"nginx"}' | jq -r '.nginx.instances.instance1.running')" = true ]
  [ "$master" != null ]
else
  panel=
  for candidate in /tmp/cannotlah-webpath.*; do
    [ -d "$candidate" ] || continue
    [ -z "$panel" ] || exit 1
    panel=$candidate
  done
  [ -n "$panel" ]
  [ -f "$panel/operational.conf" ]
  master=$(cat "$panel/nginx.pid")
  tr '\000' ' ' < "/proc/$master/cmdline" | grep -Fq "$panel/operational.conf"
fi
workers=$(pgrep -P "$master")
[ -n "$workers" ]
cpu_ticks() {
  for worker in $workers; do awk '{print $14+$15}' "/proc/$worker/stat"; done | awk '{sum+=$1} END {print sum+0}'
}
rss_kib() {
  for worker in $workers; do awk '/^VmRSS:/ {print $2}' "/proc/$worker/status"; done | awk '{sum+=$1} END {print sum+0}'
}
latency=$(mktemp /tmp/cannotlah-webbench.XXXXXX)
trap 'rm -f "$latency"' EXIT
body='{"jsonrpc":"2.0","id":1,"method":"call","params":["","system","get_timezone_list",{}]}'
initial=$(curl -sS --max-time 5 -H 'Content-Type: application/json' --data "$body" http://127.0.0.1/rpc)
printf '%s\n' "$initial" | jq -e '.result != null and .error == null' >/dev/null
before=$(cpu_ticks)
rss=$(rss_kib)
n=0
while [ "$n" -lt 100 ]; do
  result=$(curl -sS --max-time 5 -H 'Content-Type: application/json' --data "$body" -o /dev/null -w '%{http_code} %{time_total}' http://127.0.0.1/rpc)
  code=${result%% *}
  [ "$code" = 200 ]
  printf '%s\n' "${result#* }" >> "$latency"
  n=$((n+1))
done
after=$(cpu_ticks)
[ "$(pgrep -P "$master")" = "$workers" ]
awk -v mode="$mode" -v ticks="$((after-before))" -v rss="$rss" '{sum+=$1; if ($1>max) max=$1} END {printf "%s_real_listener_rpc_100_mean=%.6fs max=%.6fs worker_cpu_ticks=%d worker_rss_total=%dKiB\n",mode,sum/NR,max,ticks,rss}' "$latency"
