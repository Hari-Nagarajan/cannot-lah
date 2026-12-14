#!/bin/sh
set -eu
mode=${1:-normal}
[ "$mode" = normal ] || [ "$mode" = crash ]
mkdir -p target/luci-block-transfer
cp target/aarch64-unknown-linux-musl/release/cannotlah-luci-restore target/luci-block-transfer/restore
cp targets/gl-mt3000/luci-block-trial-remote.sh target/luci-block-transfer/remote.sh
(cd target/luci-block-transfer && shasum -a 256 restore remote.sh > manifest)
COPYFILE_DISABLE=1 tar -cf - -C target/luci-block-transfer restore remote.sh manifest | \
  python3 -B tools/router_ssh.py "CANNOTLAH_LUCI_CRASH=$([ "$mode" = crash ] && echo 1 || echo 0); export CANNOTLAH_LUCI_CRASH; set -eu; work=\$(mktemp -d /tmp/cannotlah-luci-off.XXXXXX); chmod 700 \"\$work\"; tar -xf - -C \"\$work\"; (cd \"\$work\" && sha256sum -c manifest >/dev/null); sh \"\$work/remote.sh\" \"\$work\""
