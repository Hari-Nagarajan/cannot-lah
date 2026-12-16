#!/bin/sh
# Bounded real-listener trial; independent procd watchdog restores factory nginx.
set -eu
work=$1
trial_mode=${2:-switch}
case "$trial_mode" in prepare|switch|crash|procd|respawn) ;; *) exit 2;; esac
case "$work" in /tmp/cannotlah-web-rollback.??????) ;; *) exit 2;; esac
panel=
trap 'rm -f "$work/watchdog" "$work/preflight" "$work/remote.sh" "$work/manifest"; rmdir "$work"' EXIT
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(ubus -S call service list '{"name":"cannotlah-web-rollback"}' | tr -d ' \t\r\n')" = '{}' ]
(cd "$work" && sha256sum -c manifest >/dev/null)
"$work/preflight"
for candidate in /tmp/cannotlah-webpath.*; do
  [ -d "$candidate" ] || continue
  [ -z "$panel" ] || { echo multiple_panels >&2; exit 1; }
  ls -ld "$candidate" | grep -Eq '^drwxr-xr-x[[:space:]]+[0-9]+[[:space:]]+root[[:space:]]+root[[:space:]]'
  [ -S "$candidate/broker.sock" ]
  [ -S "$candidate/gate.sock" ]
  [ -f "$candidate/ready" ]
  [ ! -e "$candidate/stop" ]
  panel=$candidate
done
[ -n "$panel" ]
network_group=/sys/fs/cgroup/${panel##*/}.main
[ -f "$network_group/cgroup.procs" ]
[ -r "$panel/nginx.pid" ]
old_pid=$(cat "$panel/nginx.pid")
[ -r "/proc/$old_pid/cmdline" ]
tr '\000' ' ' < "/proc/$old_pid/cmdline" | grep -Fq "$panel/nginx.conf"
query='{"name":"cannotlah-web-rollback"}'
trial_query='{"name":"cannotlah-nginx-operational-trial"}'
[ "$(ubus -S call service list "$trial_query" | tr -d ' \t\r\n')" = '{}' ]
registered=0
stage=preflight
cleanup() {
  result=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$result" -ne 0 ]; then echo "operational_trial_failed_stage=$stage" >&2; fi
  if [ "$registered" = 1 ]; then
    attempts=0
    while [ ! -f "$work/done" ] && [ "$attempts" -lt 140 ]; do
      attempts=$((attempts+1)); sleep 1
    done
    if [ ! -f "$work/done" ] || ! grep -Eq '^factory_rollback=passed restored_files=0 http=passed trial_master_stopped=[01]$' "$work/done" || ! (cd / && sha256sum -c "$work/factory.before" >/dev/null 2>&1); then
      echo operational_rollback_unconfirmed_check_root_only_work_directory >&2
      exit 1
    fi
    grep -q 'trial_master_stopped=1$' "$work/done" || result=1
    ubus -S call service delete "$query" >/dev/null || exit 1
  fi
  rm -f "$work/watchdog" "$work/remote.sh" "$work/preflight" "$work/manifest" \
    "$work/nginx.init.before" "$work/nginx.conf.before" "$work/gl.conf.before" \
    "$work/ready" "$work/done" "$work/success" "$work/factory.before" "$work/switch-work" "$work/trial-service" "$work/probe.out"
  if [ -n "$panel" ]; then rm -f "$panel/operational.conf"; fi
  rmdir "$work" || exit 1
  echo operational_trial_factory_hashes=matched transient_service=deleted
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
chown 0:0 "$work/watchdog" "$work/preflight"
chmod 700 "$work/watchdog" "$work/preflight"
cp -p /etc/init.d/nginx "$work/nginx.init.before"
cp -p /etc/nginx/nginx.conf "$work/nginx.conf.before"
cp -p /etc/nginx/conf.d/gl.conf "$work/gl.conf.before"
chmod 600 "$work/nginx.init.before" "$work/nginx.conf.before" "$work/gl.conf.before"
sha256sum /etc/init.d/nginx /etc/nginx/nginx.conf /etc/nginx/conf.d/gl.conf > "$work/factory.before"
sed -e 's/listen 127\.0\.0\.1:18086;/listen 80;/' \
    -e 's/listen \[::1\]:18086;/listen [::]:80;/' \
    -e 's/listen 127\.0\.0\.1:18087 ssl;/listen 443 ssl;/' \
    -e 's/listen \[::1\]:18087 ssl;/listen [::]:443 ssl;/' \
    -e "s#$panel/tls.crt#/etc/nginx/nginx.cer#" \
    -e "s#$panel/tls.key#/etc/nginx/nginx.key#" \
    "$panel/nginx.conf" > "$panel/operational.conf"
chmod 644 "$panel/operational.conf"
[ "$(grep -Fc 'listen 80;' "$panel/operational.conf")" = 1 ]
[ "$(grep -Fc 'listen [::]:80;' "$panel/operational.conf")" = 1 ]
[ "$(grep -Fc 'listen 443 ssl;' "$panel/operational.conf")" = 1 ]
[ "$(grep -Fc 'listen [::]:443 ssl;' "$panel/operational.conf")" = 1 ]
! grep -Eq '18086|18087|tls\.crt|tls\.key' "$panel/operational.conf"
/usr/sbin/nginx -t -c "$panel/operational.conf" >/dev/null 2>&1
if [ "$trial_mode" = prepare ]; then
  echo operational_config_prepared_and_validated=passed
  exit 0
fi
printf '%s\n' "$panel" > "$work/switch-work"
chmod 600 "$work/switch-work"
if [ "$trial_mode" = procd ] || [ "$trial_mode" = respawn ]; then
  printf 'cannotlah-nginx-operational-trial\n' > "$work/trial-service"
  chmod 600 "$work/trial-service"
fi
watchdog_timeout=75
if [ -f "$panel/live-route-mode" ]; then
  [ "$(cat "$panel/live-route-mode")" = 1 ]
  watchdog_timeout=125
elif [ "$trial_mode" = procd ] || [ "$trial_mode" = respawn ]; then
  watchdog_timeout=130
fi
config=$(printf '{"name":"cannotlah-web-rollback","instances":{"instance1":{"command":["/usr/bin/timeout","%s","%s/watchdog","--watchdog","%s"]}}}' "$watchdog_timeout" "$work" "$work")
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do n=$((n+1)); [ "$n" -lt 10 ]; sleep 1; done
[ "$(ubus -S call service list "$query" | jq -r '."cannotlah-web-rollback".instances.instance1.running')" = true ]
echo operational_watchdog_armed=passed
kill "$old_pid"
n=0
while netstat -ltn | grep -Eq ':18086[[:space:]]'; do n=$((n+1)); [ "$n" -lt 10 ]; sleep 1; done
/etc/init.d/nginx stop >/dev/null
n=0
while netstat -ltn | grep -Eq ':(80|443)[[:space:]]'; do n=$((n+1)); [ "$n" -lt 10 ]; sleep 1; done
verify_workers_before_request() {
  attempts=0
  while [ "$attempts" -lt 10 ]; do
    if [ -r "$panel/nginx.pid" ] && [ "$(cat "$panel/nginx.pid")" = "$trial_pid" ]; then
      workers=$(pgrep -P "$trial_pid" || :)
      if [ -n "$workers" ] && [ "$(printf '%s\n' "$workers" | wc -l)" = 2 ]; then
        confined=1
        grep -Fxq "0::/${panel##*/}.main" "/proc/$trial_pid/cgroup" || confined=0
        for worker in $workers; do
          grep -Fxq "0::/${panel##*/}.main" "/proc/$worker/cgroup" || confined=0
          grep -Eq '^Uid:[[:space:]]*60001[[:space:]]+60001[[:space:]]+60001[[:space:]]+60001' "/proc/$worker/status" || confined=0
          grep -Eq '^Gid:[[:space:]]*60001[[:space:]]+60001[[:space:]]+60001[[:space:]]+60001' "/proc/$worker/status" || confined=0
          grep -Eq '^CapEff:[[:space:]]*0000000000000000$' "/proc/$worker/status" || confined=0
          grep -Eq '^NoNewPrivs:[[:space:]]*1$' "/proc/$worker/status" || confined=0
          grep -Eq '^Seccomp:[[:space:]]*2$' "/proc/$worker/status" || confined=0
          [ "$(readlink "/proc/$worker/ns/mnt")" != "$(readlink "/proc/$trial_pid/ns/mnt")" ] || confined=0
          [ "$(readlink "/proc/$worker/ns/net")" != "$(readlink "/proc/$trial_pid/ns/net")" ] || confined=0
          awk '$5=="/etc/config" && $6 ~ /^ro(,|$)/ {found=1} END {exit !found}' "/proc/$worker/mountinfo" || confined=0
        done
        [ "$confined" = 1 ] && return 0
      fi
    fi
    attempts=$((attempts+1)); sleep 1
  done
  return 1
}
start_trial() {
  if [ "$trial_mode" = procd ] || [ "$trial_mode" = respawn ]; then
    launcher=$(printf "%s/watchdog --reap-orphans %s && echo 0 > %s/cgroup.procs && exec /usr/sbin/nginx -c %s/operational.conf -g 'daemon off;' >>%s/nginx.stdout 2>>%s/nginx.error" "$work" "$panel" "$network_group" "$panel" "$panel" "$panel")
    if [ "$trial_mode" = respawn ]; then
      config=$(jq -nc --arg command "$launcher" '{name:"cannotlah-nginx-operational-trial",instances:{instance1:{command:["/bin/sh","-c",$command],respawn:["5","5","3"]}}}')
    else
      config=$(jq -nc --arg command "$launcher" '{name:"cannotlah-nginx-operational-trial",instances:{instance1:{command:["/bin/sh","-c",$command]}}}')
    fi
    ubus -S call service add "$config" >/dev/null
    n=0
    until [ -r "$panel/nginx.pid" ] && [ "$(cat "$panel/nginx.pid")" != "$previous_pid" ] &&
      [ "$(ubus -S call service list "$trial_query" | jq -r '."cannotlah-nginx-operational-trial".instances.instance1.running')" = true ]; do
      n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
    done
    trial_pid=$(cat "$panel/nginx.pid")
    [ "$(ubus -S call service list "$trial_query" | jq -r '."cannotlah-nginx-operational-trial".instances.instance1.pid')" = "$trial_pid" ]
    if [ "$trial_mode" = respawn ]; then
      ubus -S call service list "$trial_query" | jq -e '."cannotlah-nginx-operational-trial".instances.instance1.respawn == {"threshold":5,"timeout":5,"retry":3}' >/dev/null
    fi
  else
    (
      echo 0 > "$network_group/cgroup.procs" || exit 1
      exec /usr/sbin/nginx -c "$panel/operational.conf" -g 'daemon off;'
    ) >>"$panel/nginx.stdout" 2>>"$panel/nginx.error" &
    trial_pid=$!
  fi
}
stop_trial() {
  if [ "$trial_mode" = procd ] || [ "$trial_mode" = respawn ]; then
    if ! ubus -S call service delete "$trial_query" >/dev/null; then
      echo operational_procd_first_registration_delete_call=failed >&2
      return 1
    fi
    n=0
    until [ "$(ubus -S call service list "$trial_query" | tr -d ' \t\r\n')" = '{}' ]; do
      n=$((n+1));
      if [ "$n" -ge 10 ]; then
        echo operational_procd_first_registration_disappearance=timeout >&2
        return 1
      fi
      sleep 1
    done
    echo operational_procd_first_registration_deleted=passed
  else
    kill "$trial_pid"
    wait "$trial_pid" 2>/dev/null || :
  fi
  n=0
  while netstat -ltn | grep -Eq ':(80|443)[[:space:]]'; do n=$((n+1)); [ "$n" -lt 10 ]; sleep 1; done
}
previous_pid=$old_pid
stage=first_procd_start
start_trial
stage=first_worker_verify
verify_workers_before_request
echo operational_pre_request_workers=confined
n=0
until [ "$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/ 2>/dev/null || :)" = 200 ]; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
[ "$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
direct_before=$(grep -c '^worker_direct ' "$panel/nginx.stdout" || :)
stage=first_direct_probe
curl -fsS --max-time 3 http://127.0.0.1/cannotlah_probe > "$work/probe.out"
grep -Fxq 'cmd_status=-1' "$work/probe.out"
grep -Fxq 'tls_key_readable=no' "$work/probe.out"
direct_after=$(grep -c '^worker_direct ' "$panel/nginx.stdout")
[ "$direct_after" -gt "$direct_before" ]
grep '^worker_direct ' "$panel/nginx.stdout" | tail -n 1 | grep -Eq 'config=13.*persistence=13.*setuid=1.*exec=1.*io_uring_setup=1.*io_uring_enter=1.*io_uring_register=1.*pidfd_getfd=1.*socket4=1.*connect=1'
[ ! -e "$panel/canary/cmd.marker" ]
stage=stop_first_trial
if [ "$trial_mode" = respawn ]; then
  first_pid=$trial_pid
  kill -9 "$first_pid"
  n=0
  until [ -r "$panel/nginx.pid" ] && [ "$(cat "$panel/nginx.pid")" != "$first_pid" ] &&
    [ "$(ubus -S call service list "$trial_query" | jq -r '."cannotlah-nginx-operational-trial".instances.instance1.running')" = true ]; do
    n=$((n+1)); [ "$n" -lt 15 ]; sleep 1
  done
  trial_pid=$(cat "$panel/nginx.pid")
  [ "$(ubus -S call service list "$trial_query" | jq -r '."cannotlah-nginx-operational-trial".instances.instance1.pid')" = "$trial_pid" ]
  echo operational_procd_automatic_respawn=passed
else
  stop_trial
  previous_pid=$trial_pid
  stage=second_procd_start
  start_trial
fi
stage=second_worker_verify
verify_workers_before_request
echo operational_restart_pre_request_workers=confined
n=0
until [ "$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/ 2>/dev/null || :)" = 200 ]; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
direct_before=$(grep -c '^worker_direct ' "$panel/nginx.stdout")
stage=second_direct_probe
curl -fsS --max-time 3 http://127.0.0.1/cannotlah_probe > "$work/probe.out"
grep -Fxq 'cmd_status=-1' "$work/probe.out"
direct_after=$(grep -c '^worker_direct ' "$panel/nginx.stdout")
[ "$direct_after" -gt "$direct_before" ]
grep '^worker_direct ' "$panel/nginx.stdout" | tail -n 1 | grep -Eq 'config=13.*persistence=13.*setuid=1.*exec=1.*io_uring_setup=1.*io_uring_enter=1.*io_uring_register=1.*pidfd_getfd=1.*socket4=1.*connect=1'
[ ! -e "$panel/canary/cmd.marker" ]
echo operational_restart_boundary=preinput_workers_denials_no_side_effects
echo operational_web_ready=confined_workers_preinput_http_https
stage=waiting_for_watchdog
if [ "$trial_mode" = crash ]; then
  echo simulated_switch_driver_crash=yes
  kill -9 $$
fi
n=0
until [ -f "$work/done" ]; do n=$((n+1)); [ "$n" -lt 130 ]; sleep 1; done
cat "$work/done"
grep -q '^factory_rollback=passed restored_files=0 http=passed trial_master_stopped=1$' "$work/done"
if [ "$trial_mode" = procd ] || [ "$trial_mode" = respawn ]; then
  [ "$(ubus -S call service list "$trial_query" | tr -d ' \t\r\n')" = '{}' ]
  echo operational_procd_restart_and_watchdog_delete=passed
fi
(cd / && sha256sum -c "$work/factory.before") >/dev/null
[ "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
[ "$(curl -ksS --max-time 5 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
echo factory_http_https_after_switch=passed
