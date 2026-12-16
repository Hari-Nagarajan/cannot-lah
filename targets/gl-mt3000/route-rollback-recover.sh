#!/bin/sh
set -eu
recovery_mode=${1:-comment}
case "$recovery_mode" in comment|enabled) ;; *) exit 2;; esac
if [ "$recovery_mode" = enabled ]; then expected_active=1; else expected_active=0; fi
python3 -B tools/router_ssh.py '
    set -eu
    expected_active='"$expected_active"'
    work=
    for candidate in /tmp/cannotlah-route-rollback.*; do
      [ -d "$candidate" ] || continue
      [ -z "$work" ] || { echo multiple_route_trials >&2; exit 1; }
      work=$candidate
    done
    [ -n "$work" ]
    suffix=${work#/tmp/cannotlah-route-rollback.}
    [ "${#suffix}" = 6 ]
    case "$suffix" in *[!a-zA-Z0-9]*) exit 1;; esac
    [ "$(find "$work" -maxdepth 0 -user root -print)" = "$work" ]
    n=0
    while [ ! -f "$work/done" ] && [ "$n" -lt 110 ]; do
      n=$((n + 1)); sleep 1
    done
    [ -f "$work/done" ]
    if [ "$expected_active" = 0 ]; then
      grep -q "^routing_rollback=passed restored_files=1 active_before=0 wan_ori_before=0 http_dns_route=passed$" "$work/done"
    else
      grep -Eq "^routing_rollback=passed restored_files=([1-9]|1[0-2]) active_before=1 wan_ori_before=1 http_dns_route=passed$" "$work/done"
    fi
    (cd / && sha256sum -c "$work/factory.before") >/dev/null
    [ "$(uci -q get edgerouter.global.enabled)" = 0 ]
    [ -z "$(uci -q get network.wan_ori)" ]
    [ ! -e /usr/share/nftables.d/chain-pre/forward/02-edg.nft ]
    [ ! -e /usr/share/nftables.d/chain-pre/input/02-edg.nft ]
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
    [ "$(curl -sk --max-time 3 -o /dev/null -w "%{http_code}" https://127.0.0.1/)" = 200 ]
    nslookup example.com 127.0.0.1 >/dev/null
    ip -4 route show default | grep -q "dev sta1"
    query="{\"name\":\"cannotlah-route-rollback\"}"
    ubus -S call service delete "$query" >/dev/null
    rm -f "$work/watchdog" "$work/remote.sh" "$work/manifest" "$work/factory.before" \
      "$work/edgerouter.before" "$work/network.before" "$work/dhcp.before" \
      "$work/firewall.before" "$work/parental.before" "$work/parental-v2.before" \
      "$work/ready" "$work/done" "$work/success" "$work/web-wait"
    rmdir "$work"
    echo watchdog_restore=passed active_before="$expected_active" trial_cleanup=passed factory_health=passed
  '
