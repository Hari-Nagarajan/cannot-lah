#!/bin/sh
# Independent procd trial watchdog: remove only files created under an absent parent.
set -eu
[ "$#" -eq 1 ] || exit 2
work=$1
case "$work" in /tmp/cannotlah-web-boot.*) suffix=${work#/tmp/cannotlah-web-boot.} ;; *) exit 2 ;; esac
case "$suffix" in ??????) ;; *) exit 2 ;; esac
case "$suffix" in *[!A-Za-z0-9]*) exit 2 ;; esac
shape() { LC_ALL=C ls -ldn "$1" | awk 'NR==1 {print $1 ":" $3 ":" $4}'; }
[ ! -L "$work" ] && [ "$(shape "$work")" = drwx------:0:0 ]
[ "$(cat "$work/armed")" = factory-parent-absent-v1 ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory_pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
factory_service() {
    printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null || return 1
    ubus -S call service list '{"name":"nginx"}' |
        jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
}
recover() {
    factory_service || return 1
    runtime="/tmp/cannotlah-webpath.$suffix"
    if [ -e "$runtime" ] || [ -L "$runtime" ]; then
        [ ! -L "$runtime" ] && [ "$(shape "$runtime")" = drwxr-xr-x:0:0 ] || return 1
        rm -rf "$runtime" || return 1
    fi
    root=/usr/lib/cannotlah
    if [ -e "$root" ] || [ -L "$root" ]; then
        [ ! -L "$root" ] && [ "$(shape "$root")" = drwxr-xr-x:0:0 ] || return 1
        for entry in "$root"/* "$root"/.[!.]* "$root"/..?*; do
            [ -e "$entry" ] || [ -L "$entry" ] || continue
            case "$entry" in
                "$root"/web-boot-v1|"$root"/factory-nginx.init|"$root"/rollback-nginx.sh|"$root"/.prepare.*) ;;
                *) echo "unexpected prerequisite path: $entry" >&2; return 1 ;;
            esac
        done
        rm -rf "$root" || return 1
    fi
    factory_service || return 1
    [ ! -e "$root" ] && [ ! -L "$root" ] && [ ! -e "$runtime" ] && [ ! -L "$runtime" ]
}
finish() {
    trap - HUP INT TERM
    if recover; then
        printf 'prerequisites=removed factory_nginx=running\n' > "$work/done"
    else
        printf 'prerequisites=cleanup_failed\n' > "$work/done"
        exit 1
    fi
}
factory_service
printf 'watchdog=ready\n' > "$work/ready"
trap 'finish; exit 1' HUP INT TERM
n=0
while [ "$n" -lt 55 ]; do
    [ ! -e "$work/cleanup-now" ] || break
    n=$((n+1))
    sleep 1
done
finish
