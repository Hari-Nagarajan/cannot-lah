#!/bin/sh
# Deliberately let the independent watchdog restore a harmless factory config comment.
set -eu
work=$1
trial_mode=${2:-restore}
case "$trial_mode" in dry-run|dry-run-fail|restore) ;; *) exit 2 ;; esac
case "$work" in /tmp/cannotlah-web-rollback.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;; *) exit 2 ;; esac
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(ubus -S call service list '{"name":"cannotlah-web-rollback"}' | tr -d ' \t\r\n')" = '{}' ]
[ "$(sha256sum /etc/init.d/nginx | cut -d ' ' -f 1)" = 4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340 ]
[ "$(sha256sum /etc/nginx/nginx.conf | cut -d ' ' -f 1)" = 4f17c842a4d181f68b761c0aec453dd564a554f3603a5e245ea10a05a2786a1d ]
[ "$(sha256sum /etc/nginx/conf.d/gl.conf | cut -d ' ' -f 1)" = d1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615 ]
(cd "$work" && sha256sum -c manifest >/dev/null)
chown 0:0 "$work/watchdog"
chmod 700 "$work/watchdog"
cp -p /etc/init.d/nginx "$work/nginx.init.before"
cp -p /etc/nginx/nginx.conf "$work/nginx.conf.before"
cp -p /etc/nginx/conf.d/gl.conf "$work/gl.conf.before"
chmod 600 "$work/nginx.init.before" "$work/nginx.conf.before" "$work/gl.conf.before"
query='{"name":"cannotlah-web-rollback"}'
registered=0
cleanup() {
  result=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$registered" = 1 ]; then
    attempts=0
    while [ ! -f "$work/done" ] && [ "$attempts" -lt 35 ]; do
      attempts=$((attempts+1)); sleep 1
    done
    if [ ! -f "$work/done" ] || ! (cd / && sha256sum -c "$work/factory.before" >/dev/null 2>&1); then
      echo 'watchdog_recovery_unconfirmed=check_root_only_work_directory' >&2
      exit 1
    fi
    ubus -S call service delete "$query" >/dev/null || exit 1
  fi
  rm -f "$work/watchdog" "$work/remote.sh" "$work/manifest" "$work/nginx.init.before" "$work/nginx.conf.before" "$work/gl.conf.before" "$work/ready" "$work/done" "$work/success" "$work/factory.before"
  rmdir "$work" || exit 1
  printf 'factory_hashes=matched transient_service=deleted\n'
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
http_ready() {
  n=0
  while [ "$n" -lt 12 ]; do
    code=$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/ 2>/dev/null || true)
    [ "$code" = 200 ] && return 0
    n=$((n+1)); sleep 1
  done
  return 1
}
config=$(printf '{"name":"cannotlah-web-rollback","instances":{"instance1":{"command":["/usr/bin/timeout","35","%s/watchdog","--watchdog","%s"]}}}' "$work" "$work")
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do
  n=$((n+1)); [ "$n" -lt 10 ] || { echo watchdog_not_armed >&2; exit 1; }
  sleep 1
done
[ "$(ubus -S call service list "$query" | jq -r '."cannotlah-web-rollback".instances.instance1.running')" = true ]
printf 'watchdog_armed=passed\n'

if [ "$trial_mode" = dry-run ] || [ "$trial_mode" = dry-run-fail ]; then
  : > "$work/success"
  [ "$trial_mode" != dry-run-fail ] || exit 47
else
  # The only production edit is a comment after the last config directive.
  printf '\n# cannotlah rollback rehearsal\n' >> /etc/nginx/nginx.conf
  /usr/sbin/nginx -t -c /etc/nginx/nginx.conf >/dev/null 2>&1
  /etc/init.d/nginx restart >/dev/null
  http_ready
  printf 'commented_factory_restart=passed\n'
fi

# No success marker: the procd watchdog must restore exact bytes and restart.
n=0
until [ -f "$work/done" ]; do
  n=$((n+1)); [ "$n" -lt 30 ] || { echo watchdog_did_not_restore >&2; exit 1; }
  sleep 1
done
cat "$work/done"
(cd / && sha256sum -c "$work/factory.before") >/dev/null
[ "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
[ "$(curl -ksS --max-time 5 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
printf 'factory_http=200 factory_https=200\n'
