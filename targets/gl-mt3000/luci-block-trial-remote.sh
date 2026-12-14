#!/bin/sh
set -eu
work=$1
case "$work" in /tmp/cannotlah-luci-off.??????) ;; *) exit 2;; esac
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(ubus -S call service list '{"name":"cannotlah-luci-restore"}' | tr -d ' \t\r\n')" = '{}' ]
ubus -S call service list '{"name":"uhttpd"}' | jq -e '.uhttpd.instances.instance1.running == true' >/dev/null
for port in 8080 8443; do netstat -ltn | grep -Eq ":$port[[:space:]]"; done
[ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
registered=0
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ ! -f "$work/done" ]; then /etc/init.d/uhttpd start >/dev/null 2>&1 || :; fi
  if [ "$registered" = 1 ]; then ubus -S call service delete '{"name":"cannotlah-luci-restore"}' >/dev/null || :; fi
  rm -f "$work/restore" "$work/manifest" "$work/remote.sh" "$work/ready" "$work/done"
  rmdir "$work" || :
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
config=$(printf '{"name":"cannotlah-luci-restore","instances":{"instance1":{"command":["/usr/bin/timeout","65","%s/restore","--watchdog","%s"]}}}' "$work" "$work")
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do n=$((n+1)); [ "$n" -lt 8 ]; sleep 1; done
echo luci_restore_watchdog=armed
/etc/init.d/uhttpd stop >/dev/null
n=0
while netstat -ltn | grep -Eq ':(8080|8443)[[:space:]]'; do n=$((n+1)); [ "$n" -lt 8 ]; sleep 1; done
[ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
[ "$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
nslookup example.com 127.0.0.1 >/dev/null
ip -4 route show default | grep -q 'dev sta1'
echo luci_unreachable_ports=8080,8443 main_panel_http_https_dns_route=passed
if [ "${CANNOTLAH_LUCI_CRASH:-0}" = 1 ]; then
  echo luci_driver_forced_crash=yes
  kill -9 $$
fi
n=0
until [ -f "$work/done" ]; do n=$((n+1)); [ "$n" -lt 60 ]; sleep 1; done
cat "$work/done"
ubus -S call service list '{"name":"uhttpd"}' | jq -e '.uhttpd.instances.instance1.running == true' >/dev/null
[ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/js/langs-label.json)" = 200 ]
echo luci_factory_http=restored
