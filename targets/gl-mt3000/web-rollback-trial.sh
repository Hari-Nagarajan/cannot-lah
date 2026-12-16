#!/bin/sh
set -eu
trial_mode=${1:-restore}
case "$trial_mode" in dry-run|dry-run-fail|restore) ;; *) exit 2 ;; esac
transfer=target/web-rollback-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-web-rollback-trial "$transfer/watchdog"
cp targets/gl-mt3000/web-rollback-trial-remote.sh "$transfer/remote.sh"
(cd "$transfer" && shasum -a 256 watchdog remote.sh > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" watchdog remote.sh manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-web-rollback.XXXXXX)
      chmod 700 "$work"
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null)
      sha256sum /etc/init.d/nginx /etc/nginx/nginx.conf /etc/nginx/conf.d/gl.conf > "$work/factory.before"
      sh "$work/remote.sh" "$work" '"$trial_mode"'
    '
