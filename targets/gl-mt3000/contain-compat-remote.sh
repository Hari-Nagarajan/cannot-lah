set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
for d in /tmp/cannotlah-compat.*; do [ ! -e "$d" ] || exit 1; done
original=$(pidof uhttpd)
[ -n "$original" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-compat.XXXXXX)
webpid=
cleanup(){
  if [ -n "$webpid" ]; then kill "$webpid" 2>/dev/null || true; wait "$webpid" 2>/dev/null || true; fi
  rm -f "$work/www/cgi-bin/glc" "$work/www/index.html" "$work/policy.json" "$work/body" "$work/error"
  for mode in seccomp uid net mount netmount strict; do rm -f "$work/$mode.err"; done
  rmdir "$work/www/cgi-bin" "$work/www" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$work/www/cgi-bin"
chmod 755 "$work" "$work/www" "$work/www/cgi-bin"
printf 'ok\n' > "$work/www/index.html"
chmod 644 "$work/www/index.html"
cat > "$work/policy.json" <<'JSON'
{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["execve","execveat"],"action":"SCMP_ACT_ERRNO"}]}
JSON
chmod 644 "$work/policy.json"
if netstat -ltn 2>/dev/null | grep -q '127.0.0.1:18085 '; then exit 1; fi
/usr/sbin/uhttpd -f -h "$work/www" -x /cgi-bin -p 127.0.0.1:18085 2>"$work/error" &
webpid=$!
n=0
until curl -fsS --max-time 1 http://127.0.0.1:18085/index.html >/dev/null; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
for mode in direct seccomp uid net mount netmount strict; do
  imports='-e GATEWAY_INTERFACE -e REMOTE_HOST -e REMOTE_ADDR -e QUERY_STRING -e HTTP_USER_AGENT -e DOCUMENT_ROOT -e REMOTE_PORT -e HTTP_ACCEPT -e SCRIPT_FILENAME -e HTTP_HOST -e REQUEST_URI -e SERVER_SOFTWARE -e PATH -e SERVER_PROTOCOL -e REDIRECT_STATUS -e REQUEST_METHOD -e SERVER_ADDR -e SERVER_PORT -e SCRIPT_NAME -e SERVER_NAME -e CONTENT_LENGTH -e CONTENT_TYPE -e HTTP_COOKIE -e HTTP_AUTHORIZATION -e HTTPS'
  case "$mode" in
    direct) command='/www/cgi-bin/glc' ;;
    seccomp) command="/sbin/ujail -E -n cannotlah-compat-seccomp -c $imports -S $work/policy.json -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
    uid) command="/sbin/ujail -E -n cannotlah-compat-uid -c $imports -U nobody -G nogroup -S $work/policy.json -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
    net) command="/sbin/ujail -E -n cannotlah-compat-net -c $imports -N -S $work/policy.json -r /www/cgi-bin/glc -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
    mount) command="/sbin/ujail -E -n cannotlah-compat-mount -c $imports -o -S $work/policy.json -r /www/cgi-bin/glc -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
    netmount) command="/sbin/ujail -E -n cannotlah-compat-netmount -c $imports -N -o -S $work/policy.json -r /www/cgi-bin/glc -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
    strict) command="/sbin/ujail -E -n cannotlah-compat-strict -c $imports -N -o -U nobody -G nogroup -S $work/policy.json -r /www/cgi-bin/glc -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc" ;;
  esac
  if [ "$mode" = direct ]; then
    printf '#!/bin/sh\nenv | cut -d= -f1 >&2\nexec /www/cgi-bin/glc\n' > "$work/www/cgi-bin/glc"
  else
    printf '#!/bin/sh\nexec %s\n' "$command" > "$work/www/cgi-bin/glc"
  fi
  chmod 755 "$work/www/cgi-bin/glc"
  set -- $(curl -sS --max-time 6 -o "$work/body" -w '%{http_code} %{time_total}' http://127.0.0.1:18085/cgi-bin/glc)
  printf '%s_http=%s seconds=%s bytes=%s\n' "$mode" "$1" "$2" "$(wc -c < "$work/body")"
done
cat "$work/error" >&2
[ "$(pidof uhttpd | tr ' ' '\n' | grep -v "^$webpid$" | sort)" = "$(printf '%s\n' "$original" | tr ' ' '\n' | sort)" ]
