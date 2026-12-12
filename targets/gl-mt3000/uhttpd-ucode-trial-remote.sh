set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
! netstat -ltn | grep -Eq ':18088[[:space:]]'
umask 077
work=$(mktemp -d /tmp/cannotlah-uhttpd-ucode.XXXXXX)
pid=
cleanup() {
  if [ -n "$pid" ]; then
    kill -9 "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
  fi
  rm -f "$work/filter.so" "$work/uhttpd_ucode.so" "$work/manifest" "$work/uhttpd.log" "$work/protected.before" "$work/response"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tar -xf - -C "$work"
(cd "$work" && sha256sum -c manifest >/dev/null)
sha256sum /etc/config/network /etc/config/dhcp /etc/config/system /etc/rc.local /overlay/upper/etc/config/network /overlay/upper/etc/rc.local /etc/dropbear/authorized_keys > "$work/protected.before"
LD_LIBRARY_PATH="$work" LD_PRELOAD="$work/filter.so" /usr/sbin/uhttpd -f -p 127.0.0.1:18088 -h /www -I gl_home.html -D -u /ubus -o /cgi-bin/luci -O /usr/share/ucode/luci/uhttpd.uc > "$work/uhttpd.log" 2>&1 &
pid=$!
n=0
while ! netstat -ltn | grep -Eq ':18088[[:space:]]'; do
  kill -0 "$pid" 2>/dev/null || break
  n=$((n+1)); [ "$n" -lt 10 ] || break
  sleep 1
done
if ! kill -0 "$pid" 2>/dev/null; then cat "$work/uhttpd.log"; exit 1; fi
code=$(curl -sS --max-time 8 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18088/cgi-bin/luci || :)
printf 'luci_unauth_http=%s bytes=%s\n' "$code" "$(wc -c < "$work/response")"
head -c 1600 "$work/response"; echo
tail -n 60 "$work/uhttpd.log"
printf 'uhttpd_uid=%s seccomp=%s\n' "$(awk '/^Uid:/ { print $2 }' "/proc/$pid/status")" "$(awk '/^Seccomp:/ { print $2 }' "/proc/$pid/status")"
grep -E 'uhttpd_filter_|uhttpd_probe_|plugin|error|Error|failed|Failed|ucode|luci' "$work/uhttpd.log" | tail -n 40 || :
(cd / && sha256sum -c "$work/protected.before") >/dev/null
echo protected_hashes=matched
