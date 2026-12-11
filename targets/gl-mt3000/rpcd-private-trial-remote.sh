#!/bin/sh
# Separate-bus baseline only. This does not confine rpcd.
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
for path in /tmp/cannotlah-rpcd.*; do [ ! -e "$path" ]; done
production_rpcd=$(pidof rpcd)
production_uhttpd=$(pidof uhttpd)
[ -n "$production_rpcd" ] && [ -n "$production_uhttpd" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-rpcd.XXXXXX)
buspid=
rpcpid=
cleanup() {
  if [ -n "$rpcpid" ]; then
    kill "$rpcpid" 2>/dev/null || :
    wait "$rpcpid" 2>/dev/null || :
  fi
  if [ -n "$buspid" ]; then
    kill "$buspid" 2>/dev/null || :
    wait "$buspid" 2>/dev/null || :
  fi
  rm -f "$work/ubus.sock" "$work/ubusd.log" "$work/rpcd.log" "$work/objects"
  rmdir "$work"
  echo private_rpcd_cleanup=passed
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
before=$(sha256sum /etc/config/rpcd /etc/config/network /etc/config/dhcp /etc/shadow /etc/dropbear/authorized_keys)
/sbin/ubusd -s "$work/ubus.sock" > "$work/ubusd.log" 2>&1 &
buspid=$!
n=0
until [ -S "$work/ubus.sock" ]; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
/sbin/rpcd -s "$work/ubus.sock" -t 30 > "$work/rpcd.log" 2>&1 &
rpcpid=$!
n=0
until timeout 3 ubus -s "$work/ubus.sock" list session 2>/dev/null | grep -Fxq session; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
kill -0 "$rpcpid"
timeout 3 ubus -s "$work/ubus.sock" list > "$work/objects"
grep -Fxq session "$work/objects"
ubus list session | grep -Fxq session
kill -0 "$production_rpcd"
kill -0 "$production_uhttpd"
after=$(sha256sum /etc/config/rpcd /etc/config/network /etc/config/dhcp /etc/shadow /etc/dropbear/authorized_keys)
[ "$before" = "$after" ]
printf 'private_rpcd_session=registered objects=%s production_ubus=healthy protected_hashes=matched\n' "$(wc -l < "$work/objects")"
printf 'private_object_names='
tr '\n' ',' < "$work/objects"
printf '\n'
