#!/bin/sh
set -eu
mode=${1:-factory}
case "$mode" in factory|confined) ;; *) exit 2;; esac
python3 -B tools/router_ssh.py "sh -s '$mode'" < targets/gl-mt3000/web-operational-bench-remote.sh
