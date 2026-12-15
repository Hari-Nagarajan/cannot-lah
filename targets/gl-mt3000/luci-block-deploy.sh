#!/bin/sh
set -eu
[ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]
transfer=target/luci-block-deploy-transfer
mkdir -p "$transfer"
cp target/aarch64-unknown-linux-musl/release/cannotlah-luci-restore "$transfer/restore"
cp targets/gl-mt3000/luci-block-deploy-remote.sh "$transfer/remote.sh"
(cd "$transfer" && shasum -a 256 restore remote.sh > manifest)
log=$(mktemp /tmp/cannotlah-luci-deploy.XXXXXX)
cleanup() { rm -f "$log"; }
trap cleanup EXIT
COPYFILE_DISABLE=1 tar -cf - -C "$transfer" restore remote.sh manifest | \
  python3 -B tools/router_ssh.py 'set -eu; work=$(mktemp -d /tmp/cannotlah-luci-off.XXXXXX); chmod 700 "$work"; tar -xf - -C "$work"; (cd "$work" && sha256sum -c manifest >/dev/null); sh "$work/remote.sh" "$work"' > "$log" 2>&1 &
driver=$!
n=0
until grep -q '^luci_boot_block_pending=' "$log"; do
  if ! kill -0 "$driver" 2>/dev/null; then cat "$log"; wait "$driver"; exit 1; fi
  n=$((n+1)); [ "$n" -lt 15 ] || { cat "$log"; exit 1; }
  sleep 1
done
work=$(sed -n 's/^luci_boot_block_pending=//p' "$log" | tail -n 1)
case "$work" in /tmp/cannotlah-luci-off.??????) ;; *) exit 1;; esac
printf '%s\n' "$CANNOTLAH_TEST_PASSWORD" | ./target/release/cannotlah-web-auth-smoke --operational-home-readonly
printf '%s\n' "$CANNOTLAH_TEST_PASSWORD" | ./target/release/cannotlah-web-auth-smoke --operational-lang
printf '%s\n' "$CANNOTLAH_TEST_PASSWORD" | ./target/release/cannotlah-web-auth-smoke --operational-dns
python3 -B tools/router_ssh.py "set -eu; [ -d '$work' ]; [ ! -e /etc/cannotlah-luci-off ]; printf 'cannotlah-luci-off-v1\\n' > /etc/cannotlah-luci-off; chmod 600 /etc/cannotlah-luci-off; printf 'yes\\n' > '$work/commit'; chmod 600 '$work/commit'"
wait "$driver"
cat "$log"
