#!/bin/sh
set -eu
trial_mode=${1:-switch}
case "$trial_mode" in prepare|switch|crash|procd|respawn) ;; *) exit 2;; esac
transfer=target/web-operational-switch-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-web-rollback-trial "$transfer/watchdog"
cp target/aarch64-unknown-linux-musl/release/cannotlah-web-preflight "$transfer/preflight"
cp targets/gl-mt3000/web-operational-switch-remote.sh "$transfer/remote.sh"
(cd "$transfer" && shasum -a 256 watchdog preflight remote.sh > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" watchdog preflight remote.sh manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-web-rollback.XXXXXX)
      chmod 700 "$work"
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null)
      sh "$work/remote.sh" "$work" '"$trial_mode"'
    '
