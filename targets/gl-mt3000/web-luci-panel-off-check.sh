#!/bin/sh
# Read-only device snapshots around denied LuCI actions on a disposable panel.
# Start make web-worker-live in another shell after tier-3 authorization.
set -eu
CANNOTLAH_ROUTER=$(python3 -B tools/router_ssh.py --router)
IFS= read -r password
[ -n "$password" ]
snapshot() {
  python3 -B tools/router_ssh.py 'sh -s' <<'REMOTE'
set -eu
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/cannotlah-luci-off)" = cannotlah-luci-off-v1 ]
[ ! -e /etc/rc.d/S50uhttpd ]
[ "$(ubus -S call service list '{"name":"uhttpd"}' | tr -d ' \t\r\n')" = '{}' ]
if netstat -ltn | grep -Eq ':(8080|8443)[[:space:]]'; then exit 1; fi
for port in "${SSH_CONNECTION##* }" 80 443; do
  netstat -ltn | grep -Eq ":$port[[:space:]]"
done
set -- /tmp/cannotlah-webpath.*
[ "$#" -eq 1 ] && [ -d "$1" ] && [ -f "$1/ready" ]
[ -S "$1/broker.sock" ] && [ -f "$1/worker-filter.so" ]
sha256sum /etc/config/uhttpd /usr/lib/opkg/status
if [ -L /www/cgi-bin/luci ]; then readlink /www/cgi-bin/luci; fi
if [ -e /www/cgi-bin/luci ]; then
  sha256sum /www/cgi-bin/luci
else
  echo 'luci_cgi=absent'
fi
REMOTE
}
lan_check() {
  [ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' "http://$CANNOTLAH_ROUTER/")" = 200 ]
  [ "$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' "https://$CANNOTLAH_ROUTER/")" = 200 ]
  for url in "http://$CANNOTLAH_ROUTER/cgi-bin/luci" "https://$CANNOTLAH_ROUTER/cgi-bin/luci" \
    http://127.0.0.1:18086/cgi-bin/luci https://127.0.0.1:18087/cgi-bin/luci; do
    code=$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' "$url")
    case "$url" in
      *:18086/*|*:18087/*) [ "$code" = 403 ] || { echo "Confined LuCI CGI route response $code: $url" >&2; return 1; };;
      *) case "$code" in 403|404) ;; *) echo "Factory LuCI CGI route response $code: $url" >&2; return 1;; esac;;
    esac
  done
  for url in "http://$CANNOTLAH_ROUTER:8080/" "https://$CANNOTLAH_ROUTER:8443/"; do
    if curl -ksS --connect-timeout 2 --max-time 3 -o /dev/null "$url" 2>/dev/null; then
      echo "LuCI listener reachable: $url" >&2
      return 1
    fi
  done
}
before=$(snapshot)
lan_check
probe=$(curl -fsS --max-time 3 http://127.0.0.1:18086/cannotlah_probe)
printf '%s\n' "$probe" | grep -Fxq 'cmd_status=-1'
printf '%s\n' "$probe" | grep -Fxq 'tls_key_readable=no'
printf '%s\n' "$password" | ./target/release/cannotlah-web-auth-smoke --luci-panel-off-install
sleep 3
after_install=$(snapshot)
[ "$before" = "$after_install" ]
lan_check
printf '%s\n' "$password" | ./target/release/cannotlah-web-auth-smoke --luci-panel-off-uninstall
password=
sleep 3
after_uninstall=$(snapshot)
[ "$before" = "$after_uninstall" ]
lan_check
echo 'luci_panel_denials=passed package_config_cgi=unchanged_after_each procd_uhttpd=absent lan_ports_and_cgi=closed'
