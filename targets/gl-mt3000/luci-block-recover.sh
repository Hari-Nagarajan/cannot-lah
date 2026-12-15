#!/bin/sh
set -eu
python3 -B tools/router_ssh.py '
    set -eu
    work=
    for candidate in /tmp/cannotlah-luci-off.*; do
      [ -d "$candidate" ] || continue
      [ -z "$work" ] || exit 1
      work=$candidate
    done
    [ -n "$work" ]
    n=0
    until [ -f "$work/done" ]; do n=$((n+1)); [ "$n" -lt 65 ]; sleep 1; done
    grep -Fxq "uhttpd_restore=passed ports=8080,8443" "$work/done"
    ubus -S call service list "{\"name\":\"uhttpd\"}" | jq -e ".uhttpd.instances.instance1.running == true" >/dev/null
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/js/langs-label.json)" = 200 ]
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
    nslookup example.com 127.0.0.1 >/dev/null
    ubus -S call service delete "{\"name\":\"cannotlah-luci-restore\"}" >/dev/null
    rm -f "$work/restore" "$work/manifest" "$work/remote.sh" "$work/ready" "$work/done"
    rmdir "$work"
    echo luci_crash_recovery=passed factory_uhttpd_and_panel=healthy cleanup=passed
  '
