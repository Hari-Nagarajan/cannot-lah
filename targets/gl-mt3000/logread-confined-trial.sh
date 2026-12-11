#!/bin/sh
set -eu
mkdir -p target/logread-trial-transfer
cp target/libcannotlah_logread_filter.so target/logread-trial-transfer/filter.so
(cd target/logread-trial-transfer && shasum -a 256 filter.so > manifest)
COPYFILE_DISABLE=1 tar -cf - -C target/logread-trial-transfer filter.so manifest | python3 -B tools/router_ssh.py \
  "$(cat targets/gl-mt3000/logread-confined-trial-remote.sh)"
