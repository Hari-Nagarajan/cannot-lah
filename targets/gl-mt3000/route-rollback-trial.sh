#!/bin/sh
set -eu
trial_mode=${1:-restore}
case "$trial_mode" in dry-run|dry-run-fail|restore|restore-fail|restore-crash|live-enable|live-enable-crash|hold-for-web) ;; *) exit 2 ;; esac
transfer=target/route-rollback-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-route-rollback-trial "$transfer/watchdog"
cp targets/gl-mt3000/route-rollback-trial-remote.sh "$transfer/remote.sh"
(cd "$transfer" && shasum -a 256 watchdog remote.sh > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" watchdog remote.sh manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-route-rollback.XXXXXX)
      chmod 700 "$work"
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null)
      sh "$work/remote.sh" "$work" '"$trial_mode"'
    '
