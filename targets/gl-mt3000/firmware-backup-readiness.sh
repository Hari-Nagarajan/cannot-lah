#!/bin/sh
set -eu
python3 -B tools/router_ssh.py 'sh -s' \
  < targets/gl-mt3000/firmware-backup-readiness-remote.sh
