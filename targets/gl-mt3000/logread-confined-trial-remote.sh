#!/bin/sh
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
for path in /tmp/cannotlah-logread.*; do [ ! -e "$path" ]; done
umask 077
work=$(mktemp -d /tmp/cannotlah-logread.XXXXXX)
cleanup() {
  rm -f "$work/filter.so" "$work/manifest" "$work/log.out" "$work/log.err" "$work/wrong.out" "$work/wrong.err" "$work/root.time" "$work/confined.time"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tar -xf - -C "$work"
(cd "$work" && sha256sum -c manifest >/dev/null)
before=$(sha256sum /etc/config/network /etc/config/dhcp /etc/rc.local /etc/dropbear/authorized_keys)
if timeout 5 env LD_PRELOAD="$work/filter.so" /sbin/logread -l 10 > "$work/log.out" 2> "$work/log.err"; then
  rc=0
else
  rc=$?
fi
printf 'confined_logread_exit=%s output_bytes=%s\n' "$rc" "$(wc -c < "$work/log.out")"
grep -E '^(logread_filter_|logread_probe_|logread_preinput_boundary=)' "$work/log.err" || :
grep '^logread_bus_sendmsg=\|^logread_bus_sendmsg_sealed=' "$work/log.err" || :
[ "$rc" = 0 ] || grep '^logread_.*error=\|^logread_unexpected_connection' "$work/log.err" || :
[ "$rc" = 0 ]
[ -s "$work/log.out" ]
[ "$(wc -c < "$work/log.out")" -le 65536 ]
grep -Fxq 'logread_preinput_boundary=installed' "$work/log.err"
grep -Fxq 'logread_fd_inventory=single_bus_no_protected' "$work/log.err"
grep -q '^logread_filter_Uid:[[:space:]]*60002' "$work/log.err"
grep -q '^logread_filter_CapEff:[[:space:]]*0000000000000000$' "$work/log.err"
grep -q '^logread_filter_NoNewPrivs:[[:space:]]*1$' "$work/log.err"
grep -q '^logread_filter_Seccomp:[[:space:]]*2$' "$work/log.err"
for probe in setuid execve socket4 connect io_uring_setup pidfd_getfd; do
  grep -Fxq "logread_probe_$probe=-1:1" "$work/log.err"
done
grep -Fxq 'logread_probe_config_write=-1:13' "$work/log.err"
grep -Fxq 'logread_bus_sendmsg_sealed=-1:1' "$work/log.err"
for syscall in write writev dup; do
  grep -Fxq "logread_bus_${syscall}_sealed=-1:1" "$work/log.err"
done
if timeout 3 env LD_PRELOAD="$work/filter.so" /sbin/logread -s /tmp/cannotlah-unapproved.sock -l 10 > "$work/wrong.out" 2> "$work/wrong.err"; then
  echo 'unexpected log socket accepted' >&2
  exit 1
else
  wrong_rc=$?
fi
[ "$wrong_rc" = 111 ]
[ ! -s "$work/wrong.out" ]
grep -q '^logread_unexpected_connection_family=1 ' "$work/wrong.err"
/usr/bin/time -v -o "$work/root.time" sh -ec 'i=0; while [ "$i" -lt 20 ]; do /sbin/logread -l 10 >/dev/null; i=$((i+1)); done'
/usr/bin/time -v -o "$work/confined.time" sh -ec 'i=0; while [ "$i" -lt 20 ]; do env LD_PRELOAD="$1" /sbin/logread -l 10 >/dev/null 2>/dev/null; i=$((i+1)); done' sh "$work/filter.so"
for arm in root confined; do
  printf 'twenty_log_reads_%s ' "$arm"
  awk '/Elapsed \(wall clock\)/ { printf "wall=%s ", $NF } /User time \(seconds\)/ { printf "user_s=%s ", $NF } /System time \(seconds\)/ { printf "system_s=%s ", $NF } /Maximum resident set size/ { printf "max_rss_kib=%s", $NF } END {print ""}' "$work/$arm.time"
done
after=$(sha256sum /etc/config/network /etc/config/dhcp /etc/rc.local /etc/dropbear/authorized_keys)
[ "$before" = "$after" ]
ubus -S list log | grep -Fxq log
printf 'confined_logread_preinput=passed wrong_socket=failed_closed protected_hashes=matched production_log=healthy\n'
