#!/bin/sh
# Verify and clean an independent procd rollback after the SSH switch driver dies.
set -eu
python3 -B tools/router_ssh.py '
    set -eu
    work=
    for candidate in /tmp/cannotlah-web-rollback.*; do
      [ -d "$candidate" ] || continue
      [ -z "$work" ] || { echo multiple_rollback_trials >&2; exit 1; }
      work=$candidate
    done
    [ -n "$work" ]
    suffix=${work#/tmp/cannotlah-web-rollback.}
    [ "${#suffix}" = 6 ]
    case "$suffix" in *[!a-zA-Z0-9]*) exit 1;; esac
    ls -ld "$work" | grep -Eq "^drwx------[[:space:]]+[0-9]+[[:space:]]+root[[:space:]]+root[[:space:]]"
    [ -f "$work/switch-work" ]
    n=0
    while [ ! -f "$work/done" ] && [ "$n" -lt 140 ]; do
      n=$((n+1)); sleep 1
    done
    [ -f "$work/done" ]
    grep -q "^factory_rollback=passed restored_files=0 http=passed trial_master_stopped=1$" "$work/done"
    [ "$(ubus -S call service list "{\"name\":\"cannotlah-nginx-operational-trial\"}" | tr -d " \t\r\n")" = "{}" ]
    (cd / && sha256sum -c "$work/factory.before") >/dev/null
    [ "$(ubus -S call service list "{\"name\":\"nginx\"}" | jq -r ".nginx.instances.instance1.running")" = true ]
    [ "$(ubus -S call service list "{\"name\":\"nginx\"}" | jq -c ".nginx.instances.instance1.command")" = "[\"/usr/sbin/nginx\",\"-c\",\"/etc/nginx/nginx.conf\",\"-g\",\"daemon off;\"]" ]
    [ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
    [ "$(curl -sk --max-time 3 -o /dev/null -w "%{http_code}" https://127.0.0.1/)" = 200 ]
    nslookup example.com 127.0.0.1 >/dev/null
    ip -4 route show default | grep -q "dev sta1"
    ubus -S call service delete "{\"name\":\"cannotlah-web-rollback\"}" >/dev/null
    rm -f "$work/watchdog" "$work/remote.sh" "$work/preflight" "$work/manifest" \
      "$work/nginx.init.before" "$work/nginx.conf.before" "$work/gl.conf.before" \
      "$work/ready" "$work/done" "$work/success" "$work/factory.before" "$work/switch-work" "$work/trial-service" "$work/probe.out"
    rmdir "$work"
    echo independent_switch_watchdog_recovery=passed factory_hash_http_https_dns_route=passed cleanup=passed
  '
