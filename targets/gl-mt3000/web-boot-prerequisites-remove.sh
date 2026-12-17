#!/bin/sh
# Remove only the verified prerequisite package while factory nginx is active.
set -eu
[ "$#" -eq 1 ] || { echo 'usage: web-boot-prerequisites-remove.sh MANIFEST_SHA256' >&2; exit 2; }
manifest_pin=$1
[ "${#manifest_pin}" -eq 64 ] || exit 2
case "$manifest_pin" in *[!0123456789abcdef]*) exit 2 ;; esac
[ "$(id -u)" = 0 ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory_pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null
ubus -S call service list '{"name":"nginx"}' |
    jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
root=/usr/lib/cannotlah
[ -d "$root/web-boot-v1" ] && [ ! -L "$root/web-boot-v1" ]
[ -f "$root/factory-nginx.init" ] && [ ! -L "$root/factory-nginx.init" ]
[ -f "$root/rollback-nginx.sh" ] && [ ! -L "$root/rollback-nginx.sh" ]
printf '%s  %s\n' "$factory_pin" "$root/factory-nginx.init" | sha256sum -c - >/dev/null
"$root/web-boot-v1/boot-verify" "$root/web-boot-v1" "$manifest_pin" >/dev/null
rm -f "$root/factory-nginx.init" "$root/rollback-nginx.sh"
rm -rf "$root/web-boot-v1"
rmdir "$root" 2>/dev/null || :
printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null
ubus -S call service list '{"name":"nginx"}' |
    jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
echo 'boot_prerequisites_removed=verified factory_nginx=running'
