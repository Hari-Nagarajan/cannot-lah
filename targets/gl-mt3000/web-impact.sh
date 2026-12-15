#!/bin/sh
set -eu
hash=$(shasum -a 256 target/web-impact-cgi | cut -d " " -f1)
bytes=$(wc -c < target/web-impact-cgi | tr -d " ")
cat target/web-impact-cgi | python3 -B tools/router_ssh.py "bytes=$bytes; expected=$hash; $(cat targets/gl-mt3000/web-impact-remote.sh)"
