#!/bin/sh
set -eu
transfer=target/edgerouter-status-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-edgerouter-status-trial "$transfer/probe"
(cd "$transfer" && shasum -a 256 probe > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" probe manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-route-status.XXXXXX)
      chmod 700 "$work"
      cleanup() { rm -f "$work/probe" "$work/manifest" "$work/protected.before"; rmdir "$work"; }
      trap cleanup EXIT
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null)
      chown 0:0 "$work/probe"
      chmod 700 "$work/probe"
      [ ! -e /tmp/drop-in-dhcp-info ]
      sha256sum /etc/config/network /overlay/upper/etc/config/network \
        /etc/config/edgerouter /overlay/upper/etc/config/edgerouter \
        /etc/config/dhcp /etc/config/glconfig /etc/rc.local \
        /etc/dropbear/authorized_keys > "$work/protected.before"
      timeout 10 "$work/probe" --standins
      timeout 10 "$work/probe" --network-test
      timeout 12 "$work/probe" --probe
      timeout 12 "$work/probe" --standin-offer | jq -e ".detected == 2 and .valid == true and .ip == \"192.168.99.20\" and .gateway == \"192.168.99.1\" and .dns == [\"192.168.99.1\", \"1.1.1.1\"]" >/dev/null
      echo route_status_synthetic_offer=matched wrong_source_port=ignored
      (cd / && sha256sum -c "$work/protected.before") >/dev/null
      [ ! -e /tmp/drop-in-dhcp-info ]
      [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
      nslookup example.com 127.0.0.1 >/dev/null
      ip -4 route show default
      echo route_status_protected_hashes=matched host_dhcp_temp_absent=yes
    '
