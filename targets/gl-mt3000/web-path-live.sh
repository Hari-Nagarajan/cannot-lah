#!/bin/sh
set -eu
exec python3 -B -m tools.panel_trial path-live "$@"
