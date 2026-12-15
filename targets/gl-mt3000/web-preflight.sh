#!/bin/sh
# Read-only gate for the exact factory web-service build; no service switch.
set -eu
transfer=target/web-preflight-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-web-preflight "$transfer/preflight"
(cd "$transfer" && shasum -a 256 preflight > manifest)
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" preflight manifest | \
  python3 -B tools/router_ssh.py '
      set -eu
      work=$(mktemp -d /tmp/cannotlah-preflight.XXXXXX)
      cleanup() { rm -f "$work/preflight" "$work/manifest"; rmdir "$work"; }
      trap cleanup EXIT
      tar -xf - -C "$work"
      (cd "$work" && sha256sum -c manifest >/dev/null && ./preflight)
    '
