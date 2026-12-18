#!/bin/sh
# Independent procd watchdog for an actual nginx init switch on the test router.
set -eu
[ "$#" -eq 1 ] || exit 2
work=$1
case "$work" in /tmp/cannotlah-web-boot.*) suffix=${work#/tmp/cannotlah-web-boot.} ;; *) exit 2 ;; esac
case "$suffix" in ??????) ;; *) exit 2 ;; esac
case "$suffix" in *[!A-Za-z0-9]*) exit 2 ;; esac
shape() { LC_ALL=C ls -ldn "$1" | awk 'NR==1 {print $1 ":" $3 ":" $4}'; }
[ ! -L "$work" ] && [ "$(shape "$work")" = drwx------:0:0 ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory_pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
install=/usr/lib/cannotlah/web-boot-v1
factory_service() {
    printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null 2>&1 || return 1
    ubus -S call service list '{"name":"nginx"}' |
        jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
}
restore() {
    if ! factory_service; then
        backup=/usr/lib/cannotlah/factory-nginx.init
        [ -f "$backup" ] && [ ! -L "$backup" ] || return 1
        printf '%s  %s\n' "$factory_pin" "$backup" | sha256sum -c - >/dev/null || return 1
        if ! printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null 2>&1; then
            /bin/sh /usr/lib/cannotlah/rollback-nginx.sh || return 1
        else
            /etc/init.d/nginx stop || :
            /etc/init.d/nginx start || return 1
        fi
    fi
    if [ -x "$install/boot-runner" ]; then
        "$install/boot-runner" --reap-orphans "$install" || return 1
    fi
    n=0
    until factory_service &&
          [ "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1/ 2>/dev/null || :)" = 200 ] &&
          [ "$(curl -ksS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/ 2>/dev/null || :)" = 200 ]; do
        n=$((n+1)); [ "$n" -lt 12 ] || return 1
        sleep 1
    done
    sleep 2
    factory_service || return 1
    if [ -x "$install/boot-runner" ]; then
        "$install/boot-runner" --reap-orphans "$install" || return 1
    fi
    printf 'factory_nginx=restored http=200 https=200\n' > "$work/done"
}
finish() {
    trap - HUP INT TERM
    if ! restore; then
        printf 'factory_nginx=restore_failed\n' > "$work/done"
        exit 1
    fi
}
factory_service
printf 'watchdog=ready\n' > "$work/ready"
trap 'finish; exit 1' HUP INT TERM
n=0
while [ "$n" -lt 300 ]; do
    if [ -f "$work/commit" ]; then
        [ "$(cat "$work/commit")" = 'operator-verified-boot-switch-v1' ] || exit 1
        printf 'confined_nginx=committed\n' > "$work/done"
        exit 0
    fi
    [ ! -e "$work/rollback-now" ] || break
    n=$((n+1))
    sleep 1
done
finish
