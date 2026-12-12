set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
for d in /tmp/cannotlah-uhttpd.*; do [ ! -e "$d" ] || exit 1; done
original=$(pidof uhttpd)
[ -n "$original" ]
! netstat -ltn | grep -Eq ':18088[[:space:]]'
! netstat -ltn | grep -Eq ':18089[[:space:]]'
umask 077
work=$(mktemp -d /tmp/cannotlah-uhttpd.XXXXXX)
pid=
cleanup(){
  if [ -n "$pid" ]; then
    for child in $(pgrep -P "$pid" 2>/dev/null || :); do kill -9 "$child" 2>/dev/null || :; done
    kill -9 "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
  fi
  rm -f "$work/filter.so" "$work/manifest" "$work/uhttpd.log" "$work/protected.before" "$work/response" "$work/trial.lat" "$work/normal.lat"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tar -xf - -C "$work"
(cd "$work" && sha256sum -c manifest >/dev/null)
chmod 700 "$work/filter.so"
sha256sum /etc/config/network /etc/config/dhcp /etc/config/system /etc/rc.local /overlay/upper/etc/config/network /overlay/upper/etc/rc.local /etc/dropbear/authorized_keys /etc/init.d/uhttpd > "$work/protected.before"
if [ "${CANNOTLAH_EXTRA_LISTENER:-0}" = 1 ]; then
  LD_PRELOAD="$work/filter.so" /usr/sbin/uhttpd -f -p 127.0.0.1:18088 -p 127.0.0.1:18089 -h /www -I gl_home.html -D > "$work/uhttpd.log" 2>&1 &
  pid=$!
  n=0
  until netstat -ltn | grep -Eq ':18088[[:space:]]'; do n=$((n+1)); [ "$n" -lt 10 ]; sleep 1; done
  code=$(curl -s --max-time 5 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18088/js/langs-label.json || :)
  if wait "$pid"; then status=0; else status=$?; fi
  pid=
  [ "$code" = 000 ]
  [ "$status" = 111 ]
  (cd / && sha256sum -c "$work/protected.before") >/dev/null
  echo 'uhttpd_unexpected_listener_fail_closed=yes no_response=yes side_effects=none'
  exit 0
fi
start_trial(){
  LD_PRELOAD="$work/filter.so" /usr/sbin/uhttpd -f -p 127.0.0.1:18088 -h /www -I gl_home.html -D -x /cgi-bin -u /ubus >> "$work/uhttpd.log" 2>&1 &
  pid=$!
  n=0
  until netstat -ltn | grep -Eq ':18088[[:space:]]'; do
    n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
  done
  grep -Fq "$work/filter.so" "/proc/$pid/maps"
  [ "$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")" = 0 ]
}
check_trial(){
  code=$(curl -sS --max-time 8 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18088/js/langs-label.json)
  printf '%s_static_http=%s bytes=%s\n' "$1" "$code" "$(wc -c < "$work/response")"
  [ "$code" = 200 ]
  [ "$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")" = 60002 ]
  [ "$(awk '/^Gid:/ {print $2}' "/proc/$pid/status")" = 60002 ]
  [ "$(awk '/^CapEff:/ {print $2}' "/proc/$pid/status")" = 0000000000000000 ]
  [ "$(awk '/^NoNewPrivs:/ {print $2}' "/proc/$pid/status")" = 1 ]
  [ "$(awk '/^Seccomp:/ {print $2}' "/proc/$pid/status")" = 2 ]
  [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink "/proc/$original_pid/ns/net")" ]
  [ "$(readlink "/proc/$pid/ns/mnt")" != "$(readlink "/proc/$original_pid/ns/mnt")" ]
  [ ! -e "/proc/$pid/root/var/run/ubus/ubus.sock" ]
}
original_pid=${original%% *}
start_trial
echo 'uhttpd_filter_mapped_before_request=yes'
check_trial first
printf 'uhttpd_ubus_module_preopened_sockets='; grep '^uhttpd_closed_nonlistener_sockets=' "$work/uhttpd.log" | tail -n 1 | cut -d= -f2
printf 'uhttpd_luci_route_http='; curl -sS --max-time 8 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18088/cgi-bin/luci
for probe in setuid execve socket4 socket_unix connect sendmsg io_uring_setup io_uring_enter io_uring_register pidfd_getfd; do
  [ "$(grep -c "^uhttpd_probe_${probe}=-1:1$" "$work/uhttpd.log")" = 1 ]
done
for probe in config_write overlay_write persistence_write keys_write; do
  [ "$(grep -c "^uhttpd_probe_${probe}=-1:13$" "$work/uhttpd.log")" = 1 ]
done
for request in 1 2 3 4 5; do
  code=$(curl -sS --max-time 8 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18088/js/langs-label.json)
  [ "$code" = 200 ]
done
trial_before=$(awk '{print $14+$15}' "/proc/$pid/stat")
normal_before=$(awk '{print $14+$15}' "/proc/$original_pid/stat")
trial_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
normal_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$original_pid/status")
: > "$work/trial.lat"
: > "$work/normal.lat"
for request in $(seq 1 100); do
  curl -sS --max-time 8 -o /dev/null -w '%{time_total}\n' http://127.0.0.1:18088/js/langs-label.json >> "$work/trial.lat"
  curl -sS --max-time 8 -o /dev/null -w '%{time_total}\n' http://127.0.0.1:8080/js/langs-label.json >> "$work/normal.lat"
done
trial_after=$(awk '{print $14+$15}' "/proc/$pid/stat")
normal_after=$(awk '{print $14+$15}' "/proc/$original_pid/stat")
printf 'uhttpd_trial_100_cpu_ticks=%s rss_kib=%s ' "$((trial_after-trial_before))" "$trial_rss"
awk '{sum+=$1} END {printf "mean_latency=%.6fs\n",sum/NR}' "$work/trial.lat"
printf 'uhttpd_factory_100_cpu_ticks=%s rss_kib=%s ' "$((normal_after-normal_before))" "$normal_rss"
awk '{sum+=$1} END {printf "mean_latency=%.6fs\n",sum/NR}' "$work/normal.lat"
kill -9 "$pid"
wait "$pid" 2>/dev/null || :
pid=
! netstat -ltn | grep -Eq ':18088[[:space:]]'
start_trial
check_trial restart
for probe in setuid execve socket4 socket_unix connect sendmsg io_uring_setup io_uring_enter io_uring_register pidfd_getfd; do
  [ "$(grep -c "^uhttpd_probe_${probe}=-1:1$" "$work/uhttpd.log")" = 2 ]
done
(cd / && sha256sum -c "$work/protected.before") >/dev/null
[ -n "$(pidof uhttpd)" ]
[ "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)" = 200 ]
echo 'uhttpd_preinput_boundary=passed direct_probes_denied=yes protected_hashes=matched production_http=200'
