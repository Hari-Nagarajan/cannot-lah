#!/bin/sh
set -eu
hash=$(shasum -a 256 target/proxy-boundary | cut -d ' ' -f1)
bytes=$(wc -c < target/proxy-boundary | tr -d ' ')
cat target/proxy-boundary | python3 -B tools/router_ssh.py "bytes=$bytes; expected=$hash; $(cat targets/gl-mt3000/proxy-boundary-remote.sh)"
