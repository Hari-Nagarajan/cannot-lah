#!/bin/sh
# Fixed vendor metadata only. No image request, flash, or service change.
set -eu
transfer=target/metadata-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-firmware-metadata-trial "$transfer/probe"
cp target/metadata-filter.so "$transfer/metadata-filter.so"
(cd "$transfer" && shasum -a 256 probe metadata-filter.so > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" probe metadata-filter.so manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-metadata-bin.XXXXXX)
      cleanup() {
        rm -f "$work/probe" "$work/metadata-filter.so" "$work/manifest" "$work/protected.before"
        rmdir "$work"
      }
      trap cleanup EXIT
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null)
      chown 0:0 "$work/probe" "$work/metadata-filter.so"
      chmod 700 "$work/probe"
      chmod 500 "$work/metadata-filter.so"
      [ ! -e /tmp/firmware.img ]
      sha256sum /etc/config/network /etc/config/dhcp /etc/config/system /etc/config/wireless \
        /etc/config/gl-black_white_list /etc/config/gl-dns-v2 /etc/config/upgrade \
        /etc/config/gl_ddns /etc/config/oui-httpd /etc/config/kmwan /etc/rc.local \
        /overlay/upper/etc/config/network /overlay/upper/etc/rc.local \
        /etc/dropbear/authorized_keys /overlay/upper/etc/dropbear/authorized_keys \
        /etc/init.d/nginx > "$work/protected.before"
      timeout 25 "$work/probe" --standins
      timeout 25 "$work/probe"
      (cd / && sha256sum -c "$work/protected.before") >/dev/null
      [ ! -e /tmp/firmware.img ]
      echo "metadata_protected_hashes=matched host_image_absent=yes"
    '
