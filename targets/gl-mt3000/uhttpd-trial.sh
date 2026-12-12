#!/bin/sh
set -eu
mode=${1:-normal}
[ "$mode" = normal ] || [ "$mode" = fail ]
mkdir -p target/uhttpd-trial-transfer
cp target/libcannotlah_uhttpd_filter.so target/uhttpd-trial-transfer/filter.so
(cd target/uhttpd-trial-transfer && shasum -a 256 filter.so > manifest)
extra=0
if [ "$mode" = fail ]; then extra=1; fi
COPYFILE_DISABLE=1 tar -cf - -C target/uhttpd-trial-transfer filter.so manifest | python3 -B tools/router_ssh.py "CANNOTLAH_EXTRA_LISTENER=$extra; $(cat targets/gl-mt3000/uhttpd-trial-remote.sh)"
