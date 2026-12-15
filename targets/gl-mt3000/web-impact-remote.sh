set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = "6.6.110 aarch64" ]
for d in /tmp/cannotlah-web.*; do [ ! -e "$d" ] || exit 1; done
original=$(pidof uhttpd)
[ -n "$original" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-web.XXXXXX)
webpid=
cleanup(){
  if [ -n "$webpid" ]; then kill "$webpid" 2>/dev/null || true; wait "$webpid" 2>/dev/null || true; fi
  cat "$work/error" >&2
  rm -f "$work/www/cgi-bin/canary" "$work/www/index.html" "$work/marker" "$work/error" "$work/web-impact-cgi"
  rmdir "$work/www/cgi-bin" "$work/www" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$work/www/cgi-bin"
chmod 755 "$work" "$work/www" "$work/www/cgi-bin"
printf 'ordinary page\n' > "$work/www/index.html"
chmod 644 "$work/www/index.html"
head -c "$bytes" > "$work/web-impact-cgi"
echo "$expected  $work/web-impact-cgi" | sha256sum -c - >/dev/null
cp "$work/web-impact-cgi" "$work/www/cgi-bin/canary"
chmod 755 "$work/www/cgi-bin/canary"
if netstat -ltn 2>/dev/null | grep -q '127.0.0.1:18080 '; then exit 1; fi
CANNOTLAH_TEST_DIR="$work" /usr/sbin/uhttpd -f -h "$work/www" -x /cgi-bin -p 127.0.0.1:18080 2>"$work/error" &
webpid=$!
n=0
until curl -fsS --max-time 1 http://127.0.0.1:18080/index.html >/dev/null; do
  n=$((n+1)); [ "$n" -lt 20 ]; sleep 1
done
static=$(curl -fsS --max-time 2 http://127.0.0.1:18080/index.html)
test "$static" = 'ordinary page'
control=$(curl -fsS --max-time 2 "http://127.0.0.1:18080/cgi-bin/canary?control")
printf '%s\n' "$control"
printf '%s\n' "$control" | grep -qx uid=0
printf '%s\n' "$control" | grep -qx outcome=executed
[ -e "$work/marker" ]
rm "$work/marker"
filtered=$(curl -fsS --max-time 2 "http://127.0.0.1:18080/cgi-bin/canary?filtered")
printf '%s\n' "$filtered"
printf '%s\n' "$filtered" | grep -qx uid=0
printf '%s\n' "$filtered" | grep -qx outcome=denied
[ ! -e "$work/marker" ]
[ "$(pidof uhttpd | tr ' ' '\n' | grep -v "^$webpid$" | sort)" = "$(printf '%s\n' "$original" | tr ' ' '\n' | sort)" ]
echo 'Disposable static page, root CGI control and filtered denial passed; production uhttpd PID unchanged'
