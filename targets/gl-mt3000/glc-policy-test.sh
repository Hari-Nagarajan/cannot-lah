#!/bin/sh
set -eu
python3 -B tools/router_ssh.py 'sh -s' <<'REMOTE'
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = "6.6.110 aarch64" ]
original=$(pidof uhttpd)
[ -n "$original" ]
for dir in /tmp/cannotlah-glc.*; do [ ! -e "$dir" ] || exit 1; done
umask 077
work=$(mktemp -d /tmp/cannotlah-glc.XXXXXX)
webpid=
cleanup(){
  if [ -n "$webpid" ]; then kill "$webpid" 2>/dev/null || true; wait "$webpid" 2>/dev/null || true; fi
  rm -f "$work/www/cgi-bin/glc" "$work/www/index.html" "$work/policy.json" "$work/body" "$work/error"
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
if netstat -ltn 2>/dev/null | grep -q '127.0.0.1:18081 '; then exit 1; fi
for arm in control filtered; do
  if [ "$arm" = control ]; then
    printf '#!/bin/sh\nexec /www/cgi-bin/glc\n' > "$work/www/cgi-bin/glc"
  else
    printf '#!/bin/sh\nSECCOMP_FILE="%s/policy.json" LD_PRELOAD=/lib/libpreload-seccomp.so exec /www/cgi-bin/glc\n' "$work" > "$work/www/cgi-bin/glc"
  fi
  chmod 755 "$work/www/cgi-bin/glc"
  /usr/sbin/uhttpd -f -h "$work/www" -x /cgi-bin -p 127.0.0.1:18081 2>"$work/error" &
  webpid=$!
  n=0
  until curl -sS --max-time 1 -o /dev/null http://127.0.0.1:18081/index.html; do
    n=$((n+1)); [ "$n" -lt 8 ]; sleep 1
  done
  code=$(curl -sS --max-time 3 -o "$work/body" -w '%{http_code}' http://127.0.0.1:18081/cgi-bin/glc)
  printf '%s status=%s bytes=%s digest=%s\n' "$arm" "$code" "$(wc -c <"$work/body")" "$(sha256sum "$work/body" | cut -d' ' -f1)"
  kill "$webpid"; wait "$webpid" 2>/dev/null || true; webpid=
done
[ "$(pidof uhttpd | tr ' ' '\n' | sort)" = "$(printf '%s\n' "$original" | tr ' ' '\n' | sort)" ]
echo 'Production uhttpd unchanged'
REMOTE
