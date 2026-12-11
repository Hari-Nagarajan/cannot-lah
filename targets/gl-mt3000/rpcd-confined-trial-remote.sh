#!/bin/sh
# Private-bus rpcd feasibility test; never changes production rpcd/uHTTPd.
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ -x "$CANNOTLAH_OVERLAY" ]
[ -x "$CANNOTLAH_VERIFIER" ]
[ -r "$CANNOTLAH_AUTH_SHIM" ]
[ -r "$CANNOTLAH_UHTTPD_FILTER" ]
if [ -n "${CANNOTLAH_UCODE_DIR:-}" ]; then [ -r "$CANNOTLAH_UCODE_DIR/uhttpd_ucode.so" ]; fi
for path in /tmp/cannotlah-rpcd.*; do [ ! -e "$path" ]; done
production_rpcd=$(pidof rpcd)
production_uhttpd=$(pidof uhttpd)
[ -n "$production_rpcd" ] && [ -n "$production_uhttpd" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-rpcd.XXXXXX)
buspid=
jailpid=
httppid=
authpid=
cleanup() {
  if [ -n "$authpid" ]; then
    kill "$authpid" 2>/dev/null || :
    wait "$authpid" 2>/dev/null || :
  fi
  if [ -n "$httppid" ]; then
    kill "$httppid" 2>/dev/null || :
    wait "$httppid" 2>/dev/null || :
  fi
  if [ -n "$jailpid" ]; then
    kill "$jailpid" 2>/dev/null || :
    wait "$jailpid" 2>/dev/null || :
  fi
  if ubus -S call container list '{"name":"cannotlah-rpcd"}' | jq -e 'has("cannotlah-rpcd")' >/dev/null; then
    ubus -S call container delete '{"name":"cannotlah-rpcd"}' >/dev/null || :
  fi
  if [ -n "$buspid" ]; then
    kill "$buspid" 2>/dev/null || :
    wait "$buspid" 2>/dev/null || :
  fi
  rm -f "$work/ubus.sock" "$work/auth.sock" "$work/ubusd.log" "$work/rpcd.log" "$work/uhttpd.log" "$work/auth.log" "$work/factory.time" "$work/private.time" "$work/factory-http.time" "$work/private-http.time" "$work/objects" "$work/rpcd.conf" "$work/acl/rpcd.json" "$work/luci.json" "$work/factory-luci.json" "$work/exec.json" "$work/write.json" "$work/login.json" "$work/invalid-login.json" "$work/failclosed-login.json" "$work/factory-login.json" "$work/http-login.json" "$work/http-version.json" "$work/factory-http-version.json" "$work/http-exec.json" "$work/http-write.json" "$work/luci-error.html" "$work/protected" "$work/negative-marker"
  rmdir "$work/acl"
  rmdir "$work"
  echo confined_private_rpcd_cleanup=passed
}
diagnose_failure() {
  head -n 25 "$work/rpcd.log" 2>/dev/null || :
  head -n 25 "$work/uhttpd.log" 2>/dev/null || :
  printf 'private_objects_on_failure='
  timeout 2 ubus -s "$work/ubus.sock" list 2>/dev/null | wc -l || :
  ps -w | grep -E '[r]pcd|[u]jail' | tail -n 8 || :
  for pid in $(pidof rpcd); do
    if grep -q '^Uid:[[:space:]]*65534' "/proc/$pid/status"; then
      grep -E '^(Uid|Gid|CapEff|NoNewPrivs|Seccomp):' "/proc/$pid/status"
      ls -ld "/proc/$pid/root$work" "/proc/$pid/root$work/ubus.sock" "/proc/$pid/root/etc/config/rpcd" 2>&1 || :
      grep -E 'rpcd-shim|preload-seccomp' "/proc/$pid/maps" | head -n 5 || :
      tr '\0' '\n' < "/proc/$pid/environ" | grep -E '^(LD_PRELOAD|CANNOTLAH_AUTH_SOCKET)=' || :
      if [ -e "/proc/$pid/root/etc/shadow" ]; then echo 'jailed_shadow=present'; else echo 'jailed_shadow=absent'; fi
    fi
  done
}
trap 'rc=$?; if [ "$rc" -ne 0 ]; then diagnose_failure; fi; cleanup; exit "$rc"' EXIT
trap 'exit 1' HUP INT TERM
before=$(sha256sum /etc/config/rpcd /etc/config/network /etc/config/dhcp /etc/shadow /etc/dropbear/authorized_keys)
mkdir "$work/acl"
cat > "$work/acl/rpcd.json" <<'JSON'
{"user":"nobody","publish":["file","iwinfo","luci","luci-rpc","network.rrdns","rc","session","uci"]}
JSON
cp /etc/config/rpcd "$work/rpcd.conf"
chmod 644 "$work/rpcd.conf"
CANNOTLAH_TEST_PASSWORD= "$CANNOTLAH_VERIFIER" "$work/auth.sock" > "$work/auth.log" 2>&1 &
authpid=$!
n=0
until [ -S "$work/auth.sock" ]; do
  n=$((n+1)); [ "$n" -lt 6 ]; sleep 1
done
grep -q '^Uid:[[:space:]]*65534' "/proc/$authpid/status"
grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$authpid/status"
grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$authpid/status"
printf 'unchanged\n' > "$work/protected"
protected_before=$(sha256sum "$work/protected")
chgrp nogroup "$work"
chmod 750 "$work"
/sbin/ubusd -A "$work/acl" -s "$work/ubus.sock" > "$work/ubusd.log" 2>&1 &
buspid=$!
n=0
until [ -S "$work/ubus.sock" ]; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
chgrp nogroup "$work/ubus.sock"
chmod 660 "$work/ubus.sock"
start_jail() {
  CANNOTLAH_TEST_PASSWORD= LD_PRELOAD="$CANNOTLAH_AUTH_SHIM" CANNOTLAH_AUTH_SOCKET="$work/auth.sock" CANNOTLAH_PROTECTED="$work/protected" \
    timeout 15 "$CANNOTLAH_OVERLAY" "$work/rpcd.conf" /sbin/ujail -E -n cannotlah-rpcd -c -N -o -U nobody -G nogroup \
    -e LD_PRELOAD -e CANNOTLAH_AUTH_SOCKET -e CANNOTLAH_PROTECTED \
    -r /sbin/rpcd -r /etc/config/rpcd -r "$CANNOTLAH_AUTH_SHIM" \
    -r /usr/lib/rpcd -r /usr/share/rpcd \
    -r /usr/lib/libiwinfo.so.20230701 -r /usr/lib/libucode.so.20230711 -r /usr/lib/libnl-tiny.so.1 \
    -r /usr/lib/ucode -r /usr/share/ucode -r /bin/busybox \
    -w "$work" -- /sbin/rpcd -s "$work/ubus.sock" -t 30 \
    > "$work/rpcd.log" 2>&1 &
  jailpid=$!
}
start_jail
n=0
until timeout 2 ubus -s "$work/ubus.sock" list session 2>/dev/null | grep -Fxq session; do
  n=$((n+1)); [ "$n" -lt 6 ]; sleep 1
done
timeout 3 ubus -s "$work/ubus.sock" list > "$work/objects"
grep -Fxq session "$work/objects"
grep -Fxq luci "$work/objects"
for name in file iwinfo luci luci-rpc network.rrdns rc session uci; do
  grep -Fxq "$name" "$work/objects"
done
[ "$(wc -l < "$work/objects")" -eq 8 ]
jail_rpcd=
for pid in $(pidof rpcd); do
  if grep -q '^Uid:[[:space:]]*65534' "/proc/$pid/status"; then
    [ -z "$jail_rpcd" ]
    jail_rpcd=$pid
  fi
done
[ -n "$jail_rpcd" ]
grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$jail_rpcd/status"
grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$jail_rpcd/status"
grep -q '^Seccomp:[[:space:]]*2$' "/proc/$jail_rpcd/status"
grep -Fxq 'auth_shim_direct_syscalls=passed pidfd_getfd=denied io_uring_setup=denied' "$work/rpcd.log"
grep -Fq "$CANNOTLAH_AUTH_SHIM" "/proc/$jail_rpcd/maps"
[ ! -e "/proc/$jail_rpcd/root/etc/shadow" ]
[ "$(readlink "/proc/$jail_rpcd/ns/net")" != "$(readlink "/proc/$production_rpcd/ns/net")" ]
[ "$(readlink "/proc/$jail_rpcd/ns/mnt")" != "$(readlink "/proc/$production_rpcd/ns/mnt")" ]
root_mount_opts=$(awk '$5 == "/" { print $6; exit }' "/proc/$jail_rpcd/mountinfo")
case ",$root_mount_opts," in *,ro,*) : ;; *) echo "jailed rpcd root is not read-only: $root_mount_opts" >&2; exit 1 ;; esac
[ -x "/proc/$jail_rpcd/root/bin/busybox" ]
awk 'NR > 1 && $2 == "00000000" { exit 1 }' "/proc/$jail_rpcd/net/route"
ubus call luci getVersion '{}' > "$work/factory-luci.json"
ubus -s "$work/ubus.sock" call luci getVersion '{}' > "$work/luci.json"
[ "$(jq -Sc . "$work/factory-luci.json")" = "$(jq -Sc . "$work/luci.json")" ]
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then
  login_request=$(jq -nc --arg password "$CANNOTLAH_TEST_PASSWORD" '{username:"root",password:$password}')
  if timeout 3 ubus call session login "$login_request" > "$work/factory-login.json" 2>&1; then factory_login_rc=0; else factory_login_rc=$?; fi
  if timeout 3 ubus -s "$work/ubus.sock" call session login "$login_request" > "$work/login.json" 2>&1; then private_login_rc=0; else private_login_rc=$?; fi
  factory_session=$(jq -r '.ubus_rpc_session // "" | length' "$work/factory-login.json" 2>/dev/null || echo invalid)
  private_session=$(jq -r '.ubus_rpc_session // "" | length' "$work/login.json" 2>/dev/null || echo invalid)
  invalid_request=$(jq -nc --arg password "${CANNOTLAH_TEST_PASSWORD}x" '{username:"root",password:$password}')
  timeout 3 ubus -s "$work/ubus.sock" call session login "$invalid_request" > "$work/invalid-login.json" 2>&1 || :
  if jq -e '.ubus_rpc_session | type == "string" and length == 32' "$work/invalid-login.json" >/dev/null 2>&1; then
    echo 'invalid password accepted by private rpcd' >&2; exit 1
  fi
  if netstat -ltn 2>/dev/null | grep -q '127.0.0.1:18088 '; then echo 'test HTTP port occupied' >&2; exit 1; fi
  if [ -n "${CANNOTLAH_UCODE_DIR:-}" ]; then
    CANNOTLAH_TEST_PASSWORD= LD_LIBRARY_PATH="$CANNOTLAH_UCODE_DIR" LD_PRELOAD="$CANNOTLAH_UHTTPD_FILTER" CANNOTLAH_PRIVATE_UBUS="$work/ubus.sock" \
      /usr/sbin/uhttpd -f -h /www -p 127.0.0.1:18088 -u /ubus -U "$work/ubus.sock" -o /cgi-bin/luci -O /usr/share/ucode/luci/uhttpd.uc > "$work/uhttpd.log" 2>&1 &
  else
    CANNOTLAH_TEST_PASSWORD= LD_PRELOAD="$CANNOTLAH_UHTTPD_FILTER" CANNOTLAH_PRIVATE_UBUS="$work/ubus.sock" \
      /usr/sbin/uhttpd -f -h /www -x /cgi-bin -p 127.0.0.1:18088 -u /ubus -U "$work/ubus.sock" > "$work/uhttpd.log" 2>&1 &
  fi
  httppid=$!
  n=0
  until curl -sS --max-time 1 -o /dev/null http://127.0.0.1:18088/; do
    n=$((n+1)); [ "$n" -lt 8 ]; sleep 1
  done
  grep -Fxq 'uhttpd_private_bus_preserved=true' "$work/uhttpd.log"
  grep -Fq "$CANNOTLAH_UHTTPD_FILTER" "/proc/$httppid/maps"
  grep -q '^Uid:[[:space:]]*60002' "/proc/$httppid/status"
  grep -q '^Gid:[[:space:]]*60002' "/proc/$httppid/status"
  grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$httppid/status"
  grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$httppid/status"
  grep -q '^Seccomp:[[:space:]]*2$' "/proc/$httppid/status"
  [ "$(readlink "/proc/$httppid/ns/mnt")" != "$(readlink "/proc/$production_uhttpd/ns/mnt")" ]
  [ "$(readlink "/proc/$httppid/ns/net")" != "$(readlink "/proc/$production_uhttpd/ns/net")" ]
  [ ! -e "/proc/$httppid/root/var/run/ubus/ubus.sock" ]
  [ ! -e "/proc/$httppid/root$work/ubus.sock" ]
  grep -q '^uhttpd_probe_execve=-1:1$' "$work/uhttpd.log"
  grep -q '^uhttpd_probe_socket4=-1:1$' "$work/uhttpd.log"
  grep -q '^uhttpd_probe_connect=-1:1$' "$work/uhttpd.log"
  for probe in io_uring_setup io_uring_enter io_uring_register pidfd_getfd; do
    grep -q "^uhttpd_probe_${probe}=-1:1$" "$work/uhttpd.log"
  done
  http_request=$(jq -nc --arg password "$CANNOTLAH_TEST_PASSWORD" '{jsonrpc:"2.0",id:1,method:"call",params:["00000000000000000000000000000000","session","login",{username:"root",password:$password}]}')
  http_code=$(curl -sS --max-time 3 -o "$work/http-login.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$http_request" http://127.0.0.1:18088/ubus)
  http_session=$(jq -r '.result[1].ubus_rpc_session // "" | length' "$work/http-login.json" 2>/dev/null || echo invalid)
  [ "$http_code" = 200 ] && [ "$http_session" -eq 32 ]
  http_sid=$(jq -er '.result[1].ubus_rpc_session | select(type == "string" and length == 32)' "$work/http-login.json")
  version_request=$(jq -nc --arg sid "$http_sid" '{jsonrpc:"2.0",id:2,method:"call",params:[$sid,"luci","getVersion",{}]}')
  version_code=$(curl -sS --max-time 3 -o "$work/http-version.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$version_request" http://127.0.0.1:18088/ubus)
  [ "$version_code" = 200 ] && jq -e '.result[0] == 0' "$work/http-version.json" >/dev/null
  exec_request_http=$(jq -nc --arg sid "$http_sid" --arg marker "$work/negative-marker" '{jsonrpc:"2.0",id:3,method:"call",params:[$sid,"file","exec",{command:"/bin/busybox",params:["touch",$marker]}]}')
  exec_code_http=$(curl -sS --max-time 3 -o "$work/http-exec.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$exec_request_http" http://127.0.0.1:18088/ubus)
  [ "$exec_code_http" = 200 ] && jq -e '.result[0] != 0' "$work/http-exec.json" >/dev/null
  [ ! -e "$work/negative-marker" ]
  write_request_http=$(jq -nc --arg sid "$http_sid" --arg path "$work/protected" '{jsonrpc:"2.0",id:4,method:"call",params:[$sid,"file","write",{path:$path,data:"harmless test write"}]}')
  write_code_http=$(curl -sS --max-time 3 -o "$work/http-write.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$write_request_http" http://127.0.0.1:18088/ubus)
  [ "$write_code_http" = 200 ] && jq -e '.result[0] != 0' "$work/http-write.json" >/dev/null
  [ "$(sha256sum "$work/protected")" = "$protected_before" ]
  factory_luci_code=$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/cgi-bin/luci/)
  private_luci_code=$(curl -sS --max-time 3 -o "$work/luci-error.html" -w '%{http_code}' http://127.0.0.1:18088/cgi-bin/luci/)
  if [ "$private_luci_code" = 500 ]; then
    sed -n '/<div class="exception">/,/<\/div>/p' "$work/luci-error.html" | head -n 30
    tail -n 15 "$work/uhttpd.log"
  fi
fi
exec_request=$(printf '{"command":"/bin/busybox","params":["touch","%s/negative-marker"]}' "$work")
timeout 3 ubus -s "$work/ubus.sock" call file exec "$exec_request" > "$work/exec.json" 2>&1 || :
[ ! -e "$work/negative-marker" ]
write_request=$(printf '{"path":"%s/protected","data":"harmless test write"}' "$work")
timeout 3 ubus -s "$work/ubus.sock" call file write "$write_request" > "$work/write.json" 2>&1 || :
[ "$(sha256sum "$work/protected")" = "$protected_before" ]
kill "$jail_rpcd"
if ubus -S call container list '{"name":"cannotlah-rpcd"}' | jq -e 'has("cannotlah-rpcd")' >/dev/null; then
  ubus -S call container delete '{"name":"cannotlah-rpcd"}' >/dev/null
fi
wait "$jailpid" 2>/dev/null || :
jailpid=
if timeout 2 ubus -s "$work/ubus.sock" list session 2>/dev/null | grep -Fxq session; then
  echo 'private session survived rpcd stop' >&2; exit 1
fi
start_jail
n=0
until timeout 2 ubus -s "$work/ubus.sock" list session 2>/dev/null | grep -Fxq session; do
  n=$((n+1)); [ "$n" -lt 6 ]; sleep 1
done
timeout 3 ubus -s "$work/ubus.sock" list > "$work/objects"
[ "$(wc -l < "$work/objects")" -eq 8 ]
new_jail_rpcd=
for pid in $(pidof rpcd); do
  if grep -q '^Uid:[[:space:]]*65534' "/proc/$pid/status"; then
    [ -z "$new_jail_rpcd" ]
    new_jail_rpcd=$pid
  fi
done
[ -n "$new_jail_rpcd" ] && [ "$new_jail_rpcd" != "$jail_rpcd" ]
grep -q '^CapEff:[[:space:]]*0000000000000000$' "/proc/$new_jail_rpcd/status"
grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$new_jail_rpcd/status"
grep -q '^Seccomp:[[:space:]]*2$' "/proc/$new_jail_rpcd/status"
grep -Fxq 'auth_shim_direct_syscalls=passed pidfd_getfd=denied io_uring_setup=denied' "$work/rpcd.log"
grep -Fq "$CANNOTLAH_AUTH_SHIM" "/proc/$new_jail_rpcd/maps"
[ ! -e "/proc/$new_jail_rpcd/root/etc/shadow" ]
[ "$(readlink "/proc/$new_jail_rpcd/ns/net")" != "$(readlink "/proc/$production_rpcd/ns/net")" ]
case ",$(awk '$5 == "/" { print $6; exit }' "/proc/$new_jail_rpcd/mountinfo")," in *,ro,*) : ;; *) exit 1 ;; esac
ubus -s "$work/ubus.sock" call luci getVersion '{}' > "$work/luci.json"
[ "$(jq -Sc . "$work/factory-luci.json")" = "$(jq -Sc . "$work/luci.json")" ]
timeout 3 ubus -s "$work/ubus.sock" call file exec "$exec_request" > "$work/exec.json" 2>&1 || :
[ ! -e "$work/negative-marker" ]
timeout 3 ubus -s "$work/ubus.sock" call file write "$write_request" > "$work/write.json" 2>&1 || :
[ "$(sha256sum "$work/protected")" = "$protected_before" ]
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then
  http_code_restart=$(curl -sS --max-time 3 -o "$work/http-login.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$http_request" http://127.0.0.1:18088/ubus)
  http_session_restart=$(jq -r '.result[1].ubus_rpc_session // "" | length' "$work/http-login.json" 2>/dev/null || echo invalid)
  [ "$http_code_restart" = 200 ] && [ "$http_session_restart" -eq 32 ]
  grep -q '^Uid:[[:space:]]*60002' "/proc/$httppid/status"
  grep -q '^Seccomp:[[:space:]]*2$' "/proc/$httppid/status"
  proc_ticks() { awk '{ sub(/^[^)]*\) /, ""); print $12 + $13 }' "/proc/$1/stat"; }
  factory_http_sid=$(jq -er '.ubus_rpc_session | select(type == "string" and length == 32)' "$work/factory-login.json")
  factory_version_request=$(jq -nc --arg sid "$factory_http_sid" '{jsonrpc:"2.0",id:2,method:"call",params:[$sid,"luci","getVersion",{}]}')
  factory_http_version_code=$(curl -sS --max-time 3 -o "$work/factory-http-version.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$factory_version_request" http://127.0.0.1:8080/ubus)
  [ "$factory_http_version_code" = 200 ] && jq -e '.result[0] == 0' "$work/factory-http-version.json" >/dev/null
  [ "$(jq -Sc '.result[1]' "$work/factory-http-version.json")" = "$(jq -Sc '.result[1]' "$work/http-version.json")" ]
  factory_http_cpu_before=$(proc_ticks "$production_uhttpd")
  factory_rpcd_http_cpu_before=$(proc_ticks "$production_rpcd")
  /usr/bin/time -v -o "$work/factory-http.time" sh -ec 'i=0; while [ "$i" -lt 100 ]; do curl -fsS --max-time 3 -o /dev/null -H "Content-Type: application/json" --data "$1" http://127.0.0.1:8080/ubus; i=$((i+1)); done' sh "$factory_version_request"
  factory_http_cpu_after=$(proc_ticks "$production_uhttpd")
  factory_rpcd_http_cpu_after=$(proc_ticks "$production_rpcd")
  private_http_cpu_before=$(proc_ticks "$httppid")
  private_rpcd_http_cpu_before=$(proc_ticks "$new_jail_rpcd")
  /usr/bin/time -v -o "$work/private-http.time" sh -ec 'i=0; while [ "$i" -lt 100 ]; do curl -fsS --max-time 3 -o /dev/null -H "Content-Type: application/json" --data "$1" http://127.0.0.1:18088/ubus; i=$((i+1)); done' sh "$version_request"
  private_http_cpu_after=$(proc_ticks "$httppid")
  private_rpcd_http_cpu_after=$(proc_ticks "$new_jail_rpcd")
  factory_http_rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$production_uhttpd/status")
  private_http_rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$httppid/status")
  factory_cpu_before=$(proc_ticks "$production_rpcd")
  /usr/bin/time -v -o "$work/factory.time" sh -ec 'i=0; while [ "$i" -lt 100 ]; do ubus call luci getVersion "{}" >/dev/null; i=$((i+1)); done'
  factory_cpu_after=$(proc_ticks "$production_rpcd")
  private_cpu_before=$(proc_ticks "$new_jail_rpcd")
  /usr/bin/time -v -o "$work/private.time" sh -ec 'i=0; while [ "$i" -lt 100 ]; do ubus -s "$1" call luci getVersion "{}" >/dev/null; i=$((i+1)); done' sh "$work/ubus.sock"
  private_cpu_after=$(proc_ticks "$new_jail_rpcd")
  factory_rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$production_rpcd/status")
  private_rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$new_jail_rpcd/status")
  verifier_rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$authpid/status")
  kill "$authpid"
  wait "$authpid" 2>/dev/null || :
  authpid=
  timeout 3 ubus -s "$work/ubus.sock" call session login "$login_request" > "$work/failclosed-login.json" 2>&1 || :
  if jq -e '.ubus_rpc_session | type == "string" and length == 32' "$work/failclosed-login.json" >/dev/null 2>&1; then
    echo 'login accepted after verifier stopped' >&2; exit 1
  fi
fi
ubus list session | grep -Fxq session
after=$(sha256sum /etc/config/rpcd /etc/config/network /etc/config/dhcp /etc/shadow /etc/dropbear/authorized_keys)
[ "$before" = "$after" ]
printf 'confined_private_rpcd_session=registered objects=%s production_ubus=healthy protected_hashes=matched\n' "$(wc -l < "$work/objects")"
printf 'private_object_names='
tr '\n' ',' < "$work/objects"
printf '\n'
printf 'confined_rpcd_uid=65534 capeff=0 nnp=1 seccomp=2 private_net_mnt=yes root_mount=ro no_default_route=yes direct_syscalls=denied_before_input pidfd_getfd=denied io_uring_setup=denied luci_getVersion=factory_equal file_exec_marker=absent protected_write=unchanged\n'
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'factory_login_rc=%s factory_session_length=%s private_login_rc=%s private_session_length=%s\n' "$factory_login_rc" "$factory_session" "$private_login_rc" "$private_session"; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'wrong_password=denied verifier_stopped=fail_closed shadow_in_jail=absent\n'; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'private_http_jsonrpc_status=%s session_length=%s\n' "$http_code" "$http_session"; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'private_http_jsonrpc_luci_read=passed file_exec_denied_no_marker=yes protected_write_denied_unchanged=yes\n'; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'private_uhttpd_preinput_uid=60002 capeff=0 nnp=1 seccomp=2 private_net_mnt=yes ubus_socket=preopened_exact exec_ip_connect=denied\n'; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'factory_luci_unauth_code=%s private_luci_unauth_code=%s\n' "$factory_luci_code" "$private_luci_code"; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'hundred_luci_getVersion_factory_cpu_ticks=%s private_cpu_ticks=%s factory_rpcd_rss_kib=%s private_rpcd_rss_kib=%s verifier_rss_kib=%s\n' "$((factory_cpu_after - factory_cpu_before))" "$((private_cpu_after - private_cpu_before))" "$factory_rss" "$private_rss" "$verifier_rss"; grep -E 'Elapsed \(wall clock\)' "$work/factory.time" "$work/private.time"; fi
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf 'hundred_http_jsonrpc_factory_uhttpd_ticks=%s factory_rpcd_ticks=%s private_uhttpd_ticks=%s private_rpcd_ticks=%s factory_uhttpd_rss_kib=%s private_uhttpd_rss_kib=%s result=factory_equal\n' "$((factory_http_cpu_after - factory_http_cpu_before))" "$((factory_rpcd_http_cpu_after - factory_rpcd_http_cpu_before))" "$((private_http_cpu_after - private_http_cpu_before))" "$((private_rpcd_http_cpu_after - private_rpcd_http_cpu_before))" "$factory_http_rss" "$private_http_rss"; grep -E 'Elapsed \(wall clock\)' "$work/factory-http.time" "$work/private-http.time"; fi
printf 'private_rpcd_restart=registered_all_8 uid=65534 capeff=0 nnp=1 seccomp=2 root_mount=ro luci_version=factory_equal exec_marker=absent protected_write=unchanged'
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then printf ' http_jsonrpc_login=passed'; fi
printf '\n'
printf 'file_exec_result='
head -c 256 "$work/exec.json"
printf '\n'
printf 'file_write_result='
head -c 256 "$work/write.json"
printf '\n'
grep -Ei 'error|failed|not found|luci|iwinfo|ucode' "$work/rpcd.log" | tail -n 12 || :
