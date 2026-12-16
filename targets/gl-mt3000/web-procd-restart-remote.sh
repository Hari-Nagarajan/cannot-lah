#!/bin/sh
# Run only against an already-held, disposable confined web-path trial.
set -eu
work=$1
case "$work" in /tmp/cannotlah-webpath.[A-Za-z0-9]*) ;; *) exit 2;; esac
[ -f "$work/nginx.conf" ] && [ -f "$work/protected.before" ]
name=cannotlah-nginx-trial
query='{"name":"cannotlah-nginx-trial"}'
[ "$(ubus -S call service list "$query" | tr -d ' \t\r\n')" = '{}' ]
old_pid=$(cat "$work/nginx.pid")
tr '\000' ' ' < "/proc/$old_pid/cmdline" | grep -Fq "$work/nginx.conf"
registered=0
cleanup() {
  if [ "$registered" = 1 ]; then ubus -S call service delete "$query" >/dev/null || true; fi
  if [ -f "$work/nginx.pid" ]; then
    pid=$(cat "$work/nginx.pid")
    if [ -r "/proc/$pid/cmdline" ] &&
      tr '\000' ' ' < "/proc/$pid/cmdline" | grep -Fq "$work/nginx.conf"; then
      kill "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$work/procd-response"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

kill "$old_pid"
n=0
while [ -d "/proc/$old_pid" ] && [ "$n" -lt 15 ]; do
  n=$((n+1)); sleep 1
done
[ ! -d "/proc/$old_pid" ] || ! grep -Fq "$work/nginx.conf" "/proc/$old_pid/cmdline"

start_instance() {
  config=$(printf '{"name":"%s","instances":{"instance1":{"command":["/usr/bin/timeout","90","/usr/sbin/nginx","-c","%s/nginx.conf","-g","daemon off;"]}}}' "$name" "$work")
  ubus -S call service add "$config" >/dev/null
  registered=1
  n=0
  until [ -s "$work/nginx.pid" ] &&
    [ "$(cat "$work/nginx.pid")" != "$old_pid" ] &&
    [ -d "/proc/$(cat "$work/nginx.pid")" ]; do
    n=$((n+1)); [ "$n" -lt 12 ]; sleep 1
  done
  master=$(cat "$work/nginx.pid")
  tr '\000' ' ' < "/proc/$master/cmdline" | grep -Fq "$work/nginx.conf"
  [ "$(ubus -S call service list "$query" | jq -r ".\"$name\".instances.instance1.running")" = true ]
}

verify_before_input() {
  round=$1
  count=0
  for worker in $(pgrep -P "$master"); do
    awk '/^Uid:/ {if ($2!=60001 || $3!=60001) exit 1; uid=1}
      /^CapEff:/ {if ($2!="0000000000000000") exit 1; caps=1}
      /^NoNewPrivs:/ {if ($2!=1) exit 1; nnp=1}
      /^Seccomp:/ {if ($2!=2) exit 1; seccomp=1}
      END {if (!uid || !caps || !nnp || !seccomp) exit 1}' "/proc/$worker/status"
    [ "$(readlink "/proc/$worker/ns/mnt")" != "$(readlink /proc/1/ns/mnt)" ]
    [ "$(readlink "/proc/$worker/ns/net")" != "$(readlink /proc/1/ns/net)" ]
    count=$((count+1))
  done
  [ "$count" = 2 ]
  printf 'procd_round_%s_preinput_workers=%s uid=60001 caps=0 nnp=1 seccomp=2 private_mount=yes private_net=yes\n' "$round" "$count"
  code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"call","params":["", "system", "get_timezone_list", {}]}' \
    -o "$work/procd-response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
  [ "$code" = 200 ] && [ "$(wc -c < "$work/procd-response")" = 30914 ]
  code=$(curl -sS --max-time 8 -o "$work/procd-response" -w '%{http_code}' http://127.0.0.1:18086/cannotlah_probe)
  [ "$code" = 200 ] && grep -qx 'cmd_status=-1' "$work/procd-response"
  [ ! -e "$work/canary/cmd.marker" ]
  (cd / && sha256sum -c "$work/protected.before") >/dev/null
  printf 'procd_round_%s_rpc=passed command_standin=denied protected_hashes=matched\n' "$round"
}

start_instance
verify_before_input 1
first_master=$master
ubus -S call service delete "$query" >/dev/null
registered=0
n=0
while [ -d "/proc/$first_master" ] && [ "$n" -lt 15 ]; do
  n=$((n+1)); sleep 1
done
[ ! -d "/proc/$first_master" ] || ! grep -Fq "$work/nginx.conf" "/proc/$first_master/cmdline"
old_pid=$first_master
start_instance
[ "$master" != "$first_master" ]
verify_before_input 2
printf 'procd_registration_restart=passed\n'
