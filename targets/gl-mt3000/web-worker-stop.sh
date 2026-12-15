#!/bin/sh
set -eu
python3 -B tools/router_ssh.py '
    set -eu
    work=
    for candidate in /tmp/cannotlah-webpath.*; do
      [ -d "$candidate" ] || continue
      [ -z "$work" ] || { echo multiple_trials >&2; exit 1; }
      work=$candidate
    done
    [ -n "$work" ]
    suffix=${work#/tmp/cannotlah-webpath.}
    [ "${#suffix}" = 6 ]
    case "$suffix" in *[!a-zA-Z0-9]*) exit 1;; esac
    [ "$(find "$work" -maxdepth 0 -user root -print)" = "$work" ]
    [ -f "$work/protected.before" ]
    : > "$work/stop"
    n=0
    while [ -e "$work" ] && [ "$n" -lt 30 ]; do
      sleep 1
      n=$((n + 1))
    done
    [ ! -e "$work" ]
    [ ! -e "/sys/fs/cgroup/${work##*/}" ]
    [ ! -e "/sys/fs/cgroup/${work##*/}.main" ]
    for cg in /sys/fs/cgroup/"${work##*/}".*; do [ ! -e "$cg" ]; done
    [ -z "$(find /tmp -maxdepth 1 -type d -name "cannotlah-transfer.*" -print)" ]
    ! netstat -ltn | grep -Eq ":18086[[:space:]]|:18087[[:space:]]"
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
    [ "$(curl -sk --max-time 3 -o /dev/null -w "%{http_code}" https://127.0.0.1/)" = 200 ]
    nslookup example.com 127.0.0.1 >/dev/null
    echo graceful_trial_cleanup=passed factory_web_dns=passed
  '
