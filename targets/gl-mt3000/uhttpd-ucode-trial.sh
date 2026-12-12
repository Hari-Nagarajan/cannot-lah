#!/bin/sh
set -eu
printf '%s  %s\n' 58e8b4f3fc029be081d63aa49d928e08b7c60ee7fbe36640e9c7474eded9cec3 target/uhttpd-mod-ucode-r4/uhttpd_ucode.so | shasum -a 256 -c - >/dev/null
mkdir -p target/uhttpd-ucode-transfer
cp target/libcannotlah_uhttpd_filter.so target/uhttpd-ucode-transfer/filter.so
cp target/uhttpd-mod-ucode-r4/uhttpd_ucode.so target/uhttpd-ucode-transfer/uhttpd_ucode.so
(cd target/uhttpd-ucode-transfer && shasum -a 256 filter.so uhttpd_ucode.so > manifest)
COPYFILE_DISABLE=1 tar -cf - -C target/uhttpd-ucode-transfer filter.so uhttpd_ucode.so manifest | python3 -B tools/router_ssh.py "$(cat targets/gl-mt3000/uhttpd-ucode-trial-remote.sh)"
