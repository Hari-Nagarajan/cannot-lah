#!/bin/sh
set -eu
transfer=target/luci-block-deploy-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-luci-restore "$transfer/restore"
cp targets/gl-mt3000/luci-block-deploy-remote.sh "$transfer/remote.sh"
(cd "$transfer" && shasum -a 256 restore remote.sh > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" restore remote.sh manifest | \
  python3 -B tools/router_ssh.py 'set -eu; work=$(mktemp -d /tmp/cannotlah-luci-off.XXXXXX); chmod 700 "$work"; tar -xf - -C "$work"; (cd "$work" && sha256sum -c manifest >/dev/null); CANNOTLAH_DEPLOY_CRASH=1 sh "$work/remote.sh" "$work"'
