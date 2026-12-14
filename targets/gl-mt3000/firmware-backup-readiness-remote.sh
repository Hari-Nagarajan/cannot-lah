#!/bin/sh
# Nonflashing factory backup-path check for the pinned MT3000 firmware.
set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
printf '%s\n' \
  '6069c1e95baa5553be6618706fb34411c3939c90576fd566b6c1b47e1b87e94d  /sbin/sysupgrade' \
  'be7dece5bb9e349cd5a13c12b81cd2e3b6563397723a99ea4eb1b5fabc5af2fb  /lib/upgrade/platform.sh' |
  sha256sum -c - >/dev/null
for path in /tmp/sysupgrade.conffiles /tmp/sysupgrade.tgz /tmp/sysupgrade.img; do
  [ ! -e "$path" ]
done
for path in /tmp/cannotlah-firmware-backup.*; do
  [ ! -e "$path" ]
done
umask 077
work=$(mktemp -d /tmp/cannotlah-firmware-backup.XXXXXX)
chmod 700 "$work"
cleanup() {
  rm -f "$work/manifest" "$work/backup.tgz" "$work/list"
  rmdir "$work"
  echo firmware_backup_trial_cleanup=passed
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
protected='/etc/config/network /etc/config/dhcp /etc/config/wireless /etc/config/oui-httpd /etc/shadow /etc/dropbear/authorized_keys /etc/rc.local'
before=$(sha256sum $protected)
/sbin/sysupgrade -k -l > "$work/manifest"
timeout 30 /sbin/sysupgrade -k -b "$work/backup.tgz" >/dev/null
ls -l "$work/backup.tgz" | grep -Eq '^-rw-------[[:space:]]'
size=$(wc -c < "$work/backup.tgz")
[ "$size" -gt 0 ] && [ "$size" -le 16777216 ]
tar -tzf "$work/backup.tgz" > "$work/list"
for path in \
  /etc/config/network /etc/config/dhcp /etc/config/wireless \
  /etc/config/oui-httpd /etc/shadow /etc/dropbear/authorized_keys \
  /etc/rc.local /etc/backup/installed_packages.txt; do
  grep -Fxq "$path" "$work/manifest"
  grep -Fxq "${path#/}" "$work/list"
done
for path in \
  /etc/config/network /etc/config/dhcp /etc/config/wireless \
  /etc/config/oui-httpd /etc/shadow /etc/dropbear/authorized_keys \
  /etc/rc.local; do
  tar -xOzf "$work/backup.tgz" "${path#/}" | cmp - "$path"
done
for path in /tmp/sysupgrade.conffiles /tmp/sysupgrade.tgz /tmp/sysupgrade.img; do
  [ ! -e "$path" ]
done
after=$(sha256sum $protected)
[ "$before" = "$after" ]
printf 'factory_backup_readiness=passed manifest_entries=%s archive_bytes=%s critical_members=8 content_matches=7 protected_hashes=matched flash_not_entered=yes\n' \
  "$(wc -l < "$work/manifest")" "$size"
