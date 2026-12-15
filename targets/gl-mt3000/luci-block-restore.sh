#!/bin/sh
set -eu
python3 -B tools/router_ssh.py '
    set -eu
    [ "$(cat /etc/cannotlah-luci-off)" = cannotlah-luci-off-v1 ]
    /etc/init.d/uhttpd enable >/dev/null
    /etc/init.d/uhttpd start >/dev/null
    n=0
    until netstat -ltn | grep -Eq ":8080[[:space:]]" && netstat -ltn | grep -Eq ":8443[[:space:]]"; do n=$((n+1)); [ "$n" -lt 12 ]; sleep 1; done
    [ "$(readlink /etc/rc.d/S50uhttpd)" = ../init.d/uhttpd ]
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/js/langs-label.json)" = 200 ]
    rm -f /etc/cannotlah-luci-off
    echo luci_boot_policy=restored factory_uhttpd=running
  '
