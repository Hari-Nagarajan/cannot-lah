#!/bin/sh
# Bounded prerequisite install rehearsal; factory nginx must remain active.
set -eu
[ "$#" -eq 6 ] || exit 2
work=$1
archive_pin=$2
manifest_pin=$3
installer_pin=$4
watchdog_pin=$5
mode=$6
case "$mode" in normal|crash|prepare|prepare-crash) ;; *) exit 2 ;; esac
case "$work" in /tmp/cannotlah-web-boot.*) suffix=${work#/tmp/cannotlah-web-boot.} ;; *) exit 2 ;; esac
case "$suffix" in ??????) ;; *) exit 2 ;; esac
case "$suffix" in *[!A-Za-z0-9]*) exit 2 ;; esac
for digest in "$archive_pin" "$manifest_pin" "$installer_pin" "$watchdog_pin"; do
    [ "${#digest}" -eq 64 ] || exit 2
    case "$digest" in *[!0123456789abcdef]*) exit 2 ;; esac
done
[ "$(id -u)" = 0 ]
shape() { LC_ALL=C ls -ldn "$1" | awk 'NR==1 {print $1 ":" $3 ":" $4}'; }
[ ! -L "$work" ] && [ "$(shape "$work")" = drwx------:0:0 ]
[ ! -e /usr/lib/cannotlah ] && [ ! -L /usr/lib/cannotlah ]
[ ! -e "$work/armed" ] && [ ! -e "$work/ready" ] && [ ! -e "$work/done" ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory_pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null
query='{"name":"cannotlah-web-boot-prereq-watch"}'
[ "$(ubus -S call service list "$query" | tr -d ' \t\r\n')" = '{}' ]
for pair in "prerequisites.tar:$archive_pin" "install-prerequisites.sh:$installer_pin" "watchdog.sh:$watchdog_pin"; do
    file=${pair%%:*}
    pin=${pair#*:}
    [ -f "$work/$file" ] && [ ! -L "$work/$file" ]
    printf '%s  %s\n' "$pin" "$work/$file" | sha256sum -c - >/dev/null
done
registered=0
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$registered" = 1 ]; then
        : > "$work/cleanup-now"
        n=0
        while [ ! -f "$work/done" ] && [ "$n" -lt 70 ]; do n=$((n+1)); sleep 1; done
        if [ ! -f "$work/done" ] || ! grep -qx 'prerequisites=removed factory_nginx=running' "$work/done"; then
            echo prerequisite_watchdog_cleanup_unconfirmed >&2
            exit 1
        fi
        ubus -S call service delete "$query" >/dev/null || exit 1
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
printf 'factory-parent-absent-v1\n' > "$work/armed"
config=$(jq -nc --arg watchdog "$work/watchdog.sh" --arg path "$work" \
    '{name:"cannotlah-web-boot-prereq-watch",instances:{instance1:{command:["/usr/bin/timeout","100","/bin/sh",$watchdog,$path]}}}')
ubus -S call service add "$config" >/dev/null
registered=1
n=0
until [ -f "$work/ready" ]; do n=$((n+1)); [ "$n" -lt 8 ]; sleep 1; done
[ "$(cat "$work/ready")" = watchdog=ready ]
timeout -k 2 30 /bin/sh "$work/install-prerequisites.sh" "$work" "$archive_pin" "$manifest_pin"
"/usr/lib/cannotlah/web-boot-v1/boot-verify" /usr/lib/cannotlah/web-boot-v1 "$manifest_pin" >/dev/null
printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null
echo prerequisite_trial_install=verified
if [ "$mode" = prepare ] || [ "$mode" = prepare-crash ]; then
    runtime="/tmp/cannotlah-webpath.$suffix"
    [ ! -e "$runtime" ] && [ ! -L "$runtime" ]
    /usr/lib/cannotlah/web-boot-v1/boot-prepare \
        /usr/lib/cannotlah/web-boot-v1 "$manifest_pin" "$runtime"
    factory_port=$(uci -q get 'dropbear.@dropbear[0].Port')
    projected_port=$(uci -c "$runtime/config" -q get 'dropbear.@dropbear[0].Port')
    [ "$projected_port" = "$factory_port" ]
    /usr/sbin/nginx -t -c "$runtime/nginx.conf" >/dev/null 2>&1
    echo prerequisite_trial_runtime=prepared ssh_port=matched nginx_config=valid
fi
if [ "$mode" = crash ] || [ "$mode" = prepare-crash ]; then
    echo prerequisite_trial_driver_forced_crash=yes
    kill -9 $$
fi
cleanup
