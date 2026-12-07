#!/bin/sh
set -eu
hash=$(shasum -a 256 target/contain-probe | cut -d ' ' -f1)
bytes=$(wc -c < target/contain-probe | tr -d ' ')
cat target/contain-probe | python3 -B tools/router_ssh.py "bytes=$bytes; expected=$hash; $(cat targets/gl-mt3000/contain-remote.sh)"
