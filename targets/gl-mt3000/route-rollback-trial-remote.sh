#!/bin/sh
set -eu
work=$1
trial_mode=${2:-restore}
case "$trial_mode" in dry-run|dry-run-fail|restore|restore-fail|restore-crash|live-enable|live-enable-crash|hold-for-web) ;; *) exit 2 ;; esac
case "$work" in /tmp/cannotlah-route-rollback.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;; *) exit 2 ;; esac
query='{"name":"cannotlah-route-rollback"}'
registered=0
web_work=
cleanup() {
  result=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$registered" = 1 ]; then
    attempts=0
    while [ ! -f "$work/done" ] && [ "$attempts" -lt 110 ]; do
      attempts=$((attempts + 1)); sleep 1
    done
    if [ ! -f "$work/done" ] || ! (cd / && sha256sum -c "$work/factory.before" >/dev/null 2>&1); then
      echo routing_watchdog_recovery_unconfirmed_check_root_only_work_directory >&2
      exit 1
    fi
    if [ "$trial_mode" = restore ] || [ "$trial_mode" = restore-fail ]; then
      grep -q '^routing_rollback=passed restored_files=1 active_before=0 wan_ori_before=0 http_dns_route=passed$' "$work/done" || exit 1
      [ "$result" = 0 ] || cat "$work/done"
    fi
    if [ "$trial_mode" = live-enable ]; then
      grep -Eq '^routing_rollback=passed restored_files=([1-9]|1[0-2]) active_before=1 wan_ori_before=1 http_dns_route=passed$' "$work/done" || exit 1
      [ "$result" = 0 ] || cat "$work/done"
    fi
    if [ "$trial_mode" = hold-for-web ]; then
      if grep -Eq '^routing_rollback=passed restored_files=([1-9]|1[0-2]) active_before=1 wan_ori_before=1 http_dns_route=passed$' "$work/done"; then
        [ "$result" = 0 ] || cat "$work/done"
      elif grep -q '^routing_rollback=passed restored_files=0 active_before=0 wan_ori_before=0 http_dns_route=passed$' "$work/done"; then
        echo routing_web_request_not_observed >&2
        result=1
      else
        exit 1
      fi
    fi
    ubus -S call service delete "$query" >/dev/null || exit 1
  fi
  if [ -n "$web_work" ] && [ -f "$web_work/live-route-watchdog" ] && [ "$(cat "$web_work/live-route-watchdog")" = "$work" ]; then
    rm -f "$web_work/live-route-watchdog"
  fi
  rm -f "$work/watchdog" "$work/remote.sh" "$work/manifest" "$work/factory.before" \
    "$work/edgerouter.before" "$work/network.before" "$work/dhcp.before" \
    "$work/firewall.before" "$work/parental.before" "$work/parental-v2.before" \
    "$work/ready" "$work/done" "$work/success" "$work/web-wait"
  rmdir "$work" || exit 1
  echo routing_factory_hashes=matched transient_service=deleted
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uci -q get edgerouter.global.enabled)" = 0 ]
[ -z "$(uci -q get network.wan_ori)" ]
[ "$(ubus -S call service list "$query" | tr -d ' \t\r\n')" = '{}' ]
[ ! -e /usr/share/nftables.d/chain-pre/forward/02-edg.nft ]
[ ! -e /usr/share/nftables.d/chain-pre/input/02-edg.nft ]
(cd "$work" && sha256sum -c manifest >/dev/null)
chown 0:0 "$work/watchdog"
chmod 700 "$work/watchdog"
cp -p /etc/config/edgerouter "$work/edgerouter.before"
cp -p /etc/config/network "$work/network.before"
cp -p /etc/config/dhcp "$work/dhcp.before"
cp -p /etc/config/firewall "$work/firewall.before"
cp -p /etc/config/parental_control "$work/parental.before"
cp -p /etc/config/parental_control_v2 "$work/parental-v2.before"
chmod 600 "$work"/*.before
sha256sum /etc/config/edgerouter /etc/config/network /etc/config/dhcp \
  /etc/config/firewall /etc/config/parental_control \
  /etc/config/parental_control_v2 > "$work/factory.before"
if [ "$trial_mode" = hold-for-web ]; then
  for candidate in /tmp/cannotlah-webpath.*; do
    [ -d "$candidate" ] || continue
    [ -z "$web_work" ] || { echo multiple_web_trials >&2; exit 1; }
    ls -ld "$candidate" | grep -Eq '^drwxr-xr-x[[:space:]]+[0-9]+[[:space:]]+root[[:space:]]+root[[:space:]]'
    [ "$(cat "$candidate/live-route-mode")" = 1 ]
    [ -S "$candidate/broker.sock" ]
    web_work=$candidate
  done
  [ -n "$web_work" ]
  : > "$work/web-wait"
fi
config=$(printf '{"name":"cannotlah-route-rollback","instances":{"instance1":{"command":["/usr/bin/timeout","100","%s/watchdog","--watchdog","%s"]}}}' "$work" "$work")
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do
  n=$((n + 1)); [ "$n" -lt 10 ] || { echo routing_watchdog_not_armed >&2; exit 1; }
  sleep 1
done
[ "$(ubus -S call service list "$query" | jq -r '."cannotlah-route-rollback".instances.instance1.running')" = true ]
echo routing_watchdog_armed=passed
if [ "$trial_mode" = hold-for-web ]; then
  printf '%s\n' "$work" > "$web_work/live-route-watchdog"
  chmod 600 "$web_work/live-route-watchdog"
  echo routing_web_watchdog_ready=passed
fi
if [ "$trial_mode" = dry-run ] || [ "$trial_mode" = dry-run-fail ]; then
  : > "$work/success"
  [ "$trial_mode" != dry-run-fail ] || exit 47
elif [ "$trial_mode" = hold-for-web ]; then
  :
elif [ "$trial_mode" = live-enable ] || [ "$trial_mode" = live-enable-crash ]; then
  # Fixed stand-in subnet. The independent watchdog is already armed.
  /sbin/uci -q set edgerouter.global.enabled=1
  /sbin/uci -q set edgerouter.wandhcp.ignore=1
  /sbin/uci -q set edgerouter.wandhcp.ip=192.168.99.2
  /sbin/uci -q set edgerouter.wandhcp.netmask=255.255.255.0
  /sbin/uci -q set edgerouter.wandhcp.gateway=192.168.99.1
  /sbin/uci -q set edgerouter.wandhcp.start=2
  /sbin/uci -q set edgerouter.wandhcp.end=254
  /sbin/uci -q delete edgerouter.wandhcp.dns 2>/dev/null || :
  /sbin/uci -q add_list edgerouter.wandhcp.dns=192.168.99.1
  /sbin/uci -q add_list edgerouter.wandhcp.dns=1.1.1.1
  /sbin/uci -q commit edgerouter
  echo fixed_live_route_committed=yes
  /etc/init.d/edgerouter restart >/dev/null 2>&1
  echo fixed_live_route_restart=passed
  if [ "$trial_mode" = live-enable-crash ]; then
    echo simulated_driver_crash_after_live_change=yes
    kill -9 $$
  fi
else
  printf '\n# cannotlah routing rollback rehearsal\n' >> /etc/config/edgerouter
  /etc/init.d/edgerouter restart >/dev/null 2>&1
  echo commented_routing_restart=passed
  if [ "$trial_mode" = restore-crash ]; then
    echo simulated_driver_crash_after_change=yes
    kill -9 $$
  fi
  [ "$trial_mode" != restore-fail ] || exit 47
fi
n=0
until [ -f "$work/done" ]; do
  n=$((n + 1)); [ "$n" -lt 105 ] || { echo routing_watchdog_did_not_finish >&2; exit 1; }
  sleep 1
done
cat "$work/done"
if [ "$trial_mode" = live-enable ] || [ "$trial_mode" = hold-for-web ]; then
  grep -Eq '^routing_rollback=passed restored_files=([1-9]|1[0-2]) active_before=1 wan_ori_before=1 http_dns_route=passed$' "$work/done"
fi
(cd / && sha256sum -c "$work/factory.before") >/dev/null
[ "$(uci -q get edgerouter.global.enabled)" = 0 ]
[ -z "$(uci -q get network.wan_ori)" ]
[ "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
[ "$(curl -ksS --max-time 5 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
nslookup example.com 127.0.0.1 >/dev/null
ip -4 route show default | grep -q 'dev sta1'
echo routing_factory_http_https_dns_route=passed
