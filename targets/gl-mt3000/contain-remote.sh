set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
for d in /tmp/cannotlah-contain.*; do [ ! -e "$d" ] || exit 1; done
original=$(pidof uhttpd)
[ -n "$original" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-contain.XXXXXX)
webpid=
cleanup(){
  if [ -n "$webpid" ]; then kill "$webpid" 2>/dev/null || true; wait "$webpid" 2>/dev/null || true; fi
  cat "$work/error" >&2 2>/dev/null || true
  rm -f "$work/www/cgi-bin/canary" "$work/www/cgi-bin/glc" "$work/www/index.html" \
    "$work/protected" "$work/probe" "$work/policy.json" "$work/body" "$work/error" \
    "$work/jail-cost" "$work/direct.time" "$work/jail.time"
  rmdir "$work/www/cgi-bin" "$work/www" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$work/www/cgi-bin"
chmod 755 "$work" "$work/www" "$work/www/cgi-bin"
printf 'ordinary page\n' > "$work/www/index.html"
chmod 644 "$work/www/index.html"
printf 'unchanged\n' > "$work/protected"
chmod 644 "$work/protected"
head -c "$bytes" > "$work/probe"
echo "$expected  $work/probe" | sha256sum -c - >/dev/null
chmod 755 "$work/probe"
cat > "$work/policy.json" <<'JSON'
{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["execve","execveat","setuid","setreuid","setresuid","setfsuid","setgid","setregid","setresgid","setfsgid","capset","unshare","setns","mount","umount2","pivot_root","ptrace","bpf","init_module","finit_module","delete_module","reboot","kexec_load","open_by_handle_at"],"action":"SCMP_ACT_ERRNO"}]}
JSON
chmod 644 "$work/policy.json"
imports='-e GATEWAY_INTERFACE -e REMOTE_HOST -e REMOTE_ADDR -e QUERY_STRING -e HTTP_USER_AGENT -e DOCUMENT_ROOT -e REMOTE_PORT -e HTTP_ACCEPT -e SCRIPT_FILENAME -e HTTP_HOST -e REQUEST_URI -e SERVER_SOFTWARE -e PATH -e SERVER_PROTOCOL -e REDIRECT_STATUS -e REQUEST_METHOD -e SERVER_ADDR -e SERVER_PORT -e SCRIPT_NAME -e SERVER_NAME -e CONTENT_LENGTH -e CONTENT_TYPE -e HTTP_COOKIE -e HTTP_AUTHORIZATION -e HTTPS'
cat > "$work/www/cgi-bin/canary" <<EOF
#!/bin/sh
exec /sbin/ujail -E -n cannotlah-contain-probe -c $imports -N -o -U nobody -G nogroup -S "$work/policy.json" -r "$work/probe" -r "$work/protected" -r /bin/busybox -r /lib/libpreload-seccomp.so -- "$work/probe" "$work/protected"
EOF
cat > "$work/www/cgi-bin/glc" <<EOF
#!/bin/sh
exec /www/cgi-bin/glc
EOF
chmod 755 "$work/www/cgi-bin/canary" "$work/www/cgi-bin/glc"
if netstat -ltn 2>/dev/null | grep -q '127.0.0.1:18084 '; then exit 1; fi
/usr/sbin/uhttpd -f -h "$work/www" -x /cgi-bin -p 127.0.0.1:18084 2>"$work/error" &
webpid=$!
n=0
until curl -fsS --max-time 1 http://127.0.0.1:18084/index.html >/dev/null; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
[ "$(curl -fsS --max-time 2 http://127.0.0.1:18084/index.html)" = 'ordinary page' ]
code=$(curl -sS --max-time 6 -o "$work/body" -w '%{http_code}' 'http://127.0.0.1:18084/cgi-bin/canary?fixed')
echo "probe_http=$code"
cat "$work/body"
[ "$code" = 200 ]
grep -qx 'uid=65534' "$work/body"
grep -qx 'nnp=1' "$work/body"
grep -qx 'seccomp=2' "$work/body"
grep -qx 'setuid=1' "$work/body"
grep -qx 'unshare=1' "$work/body"
grep -qx 'exec=1' "$work/body"
for operation in file config connect sendto; do
  grep -E "^$operation=[1-9][0-9]*$" "$work/body" >/dev/null
done
[ "$(cat "$work/protected")" = unchanged ]
code=$(curl -sS --max-time 6 -o "$work/body" -w '%{http_code}' 'http://127.0.0.1:18084/cgi-bin/glc')
echo "glc_control_http=$code bytes=$(wc -c < "$work/body")"
[ "$code" = 403 ]
cat > "$work/www/cgi-bin/glc" <<EOF
#!/bin/sh
exec /sbin/ujail -E -n cannotlah-contain-glc -c $imports -N -o -U nobody -G nogroup -S "$work/policy.json" -r /www/cgi-bin/glc -r /lib/libpreload-seccomp.so -- /www/cgi-bin/glc
EOF
chmod 755 "$work/www/cgi-bin/glc"
code=$(curl -sS --max-time 6 -o "$work/body" -w '%{http_code}' 'http://127.0.0.1:18084/cgi-bin/glc')
echo "glc_contained_http=$code bytes=$(wc -c < "$work/body")"
cat > "$work/jail-cost" <<EOF
#!/bin/sh
exec /sbin/ujail -E -n cannotlah-contain-cost -c -N -o -U nobody -G nogroup -S "$work/policy.json" -r "$work/probe" -r "$work/protected" -r /lib/libpreload-seccomp.so -- "$work/probe" "$work/protected" cost
EOF
chmod 700 "$work/jail-cost"
/usr/bin/time -v -o "$work/direct.time" sh -ec 'i=0; while [ "$i" -lt 20 ]; do "$1" "$2" cost >/dev/null; i=$((i+1)); done' sh "$work/probe" "$work/protected"
/usr/bin/time -v -o "$work/jail.time" sh -ec 'i=0; while [ "$i" -lt 20 ]; do "$1" >/dev/null 2>&1; i=$((i+1)); done' sh "$work/jail-cost"
echo 'direct_20_startups:'
grep -E 'User time|System time|Elapsed|Maximum resident' "$work/direct.time"
echo 'jail_20_startups:'
grep -E 'User time|System time|Elapsed|Maximum resident' "$work/jail.time"
[ "$code" = 403 ]
[ "$(cat "$work/protected")" = unchanged ]
[ "$(pidof uhttpd | tr ' ' '\n' | grep -v "^$webpid$" | sort)" = "$(printf '%s\n' "$original" | tr ' ' '\n' | sort)" ]
echo 'Unauthenticated CGI compatibility and disposable probe passed; production uhttpd PID unchanged'
