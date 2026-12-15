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
    until [ -f "$work/done" ]; do n=$((n+1)); [ "$n" -lt 78 ]; sleep 1; done
    grep -Fxq uhttpd_boot_block=rolled_back "$work/done"
    [ ! -e /etc/cannotlah-luci-off ]
    [ "$(readlink /etc/rc.d/S50uhttpd)" = ../init.d/uhttpd ]
    ubus -S call service list "{\"name\":\"uhttpd\"}" | jq -e ".uhttpd.instances.instance1.running == true" >/dev/null
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/js/langs-label.json)" = 200 ]
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
    ubus -S call service delete "{\"name\":\"cannotlah-luci-restore\"}" >/dev/null
    rm -f "$work/restore" "$work/remote.sh" "$work/manifest" "$work/ready" "$work/done" "$work/commit" "$work/config.before"
    rmdir "$work"
    echo luci_boot_block_crash_rollback=passed factory_uhttpd=restored cleanup=passed
  '
