#!/bin/sh
# Install one reversible boot policy: factory uHTTPd does not start.
set -eu
work=$1
case "$work" in /tmp/cannotlah-luci-off.??????) ;; *) exit 2;; esac
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ ! -e /etc/cannotlah-luci-off ]
echo 'f87e3c58bf1eb78a6eb52643ef974ba6f2eddbfa103b5acb333bb77d53c534b9  /etc/init.d/uhttpd' | sha256sum -c - >/dev/null
[ "$(readlink /etc/rc.d/S50uhttpd)" = ../init.d/uhttpd ]
/etc/init.d/uhttpd enabled
ubus -S call service list '{"name":"uhttpd"}' | jq -e '.uhttpd.instances.instance1.running == true' >/dev/null
ubus -S call service list '{"name":"nginx"}' | jq -e '.nginx.instances.instance1.running == true' >/dev/null
[ "$(ubus -S call service list '{"name":"cannotlah-luci-restore"}' | tr -d ' \t\r\n')" = '{}' ]
for port in 8080 8443; do netstat -ltn | grep -Eq ":$port[[:space:]]"; done
sha256sum /etc/config/uhttpd /etc/config/dhcp /etc/config/oui-httpd > "$work/config.before"
registered=0
committed=0
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ "$committed" != 1 ]; then
    /etc/init.d/uhttpd enable >/dev/null 2>&1 || :
    /etc/init.d/uhttpd start >/dev/null 2>&1 || :
    rm -f /etc/cannotlah-luci-off
  fi
  if [ "$registered" = 1 ]; then ubus -S call service delete '{"name":"cannotlah-luci-restore"}' >/dev/null || :; fi
  rm -f "$work/restore" "$work/remote.sh" "$work/manifest" "$work/ready" "$work/done" "$work/commit" "$work/config.before"
  rmdir "$work" || :
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
config=$(printf '{"name":"cannotlah-luci-restore","instances":{"instance1":{"command":["/usr/bin/timeout","80","%s/restore","--deploy-watchdog","%s"]}}}' "$work" "$work")
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do n=$((n+1)); [ "$n" -lt 8 ]; sleep 1; done
/etc/init.d/uhttpd disable >/dev/null
/etc/init.d/uhttpd stop >/dev/null
n=0
while netstat -ltn | grep -Eq ':(8080|8443)[[:space:]]'; do n=$((n+1)); [ "$n" -lt 8 ]; sleep 1; done
[ ! -e /etc/rc.d/S50uhttpd ]
if /etc/init.d/uhttpd enabled; then exit 1; fi
[ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
[ "$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
echo "luci_boot_block_pending=$work"
if [ "${CANNOTLAH_DEPLOY_CRASH:-0}" = 1 ]; then
  echo luci_deploy_driver_forced_crash=yes
  kill -9 $$
fi
n=0
until [ -f "$work/done" ]; do n=$((n+1)); [ "$n" -lt 75 ]; sleep 1; done
if grep -Fxq 'uhttpd_boot_block=committed' "$work/done"; then
  [ "$(cat /etc/cannotlah-luci-off)" = cannotlah-luci-off-v1 ]
  [ ! -e /etc/rc.d/S50uhttpd ]
  ! netstat -ltn | grep -Eq ':(8080|8443)[[:space:]]'
  (cd / && sha256sum -c "$work/config.before") >/dev/null
  committed=1
  echo luci_boot_block=committed main_panel=healthy config_hashes=matched
else
  cat "$work/done"
  exit 1
fi
