#!/bin/sh
# Manual SSH recovery candidate. Never invoked automatically by boot or procd.
set -eu
[ "$(id -u)" = 0 ]
factory=/usr/lib/cannotlah/factory-nginx.init
pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
[ -f "$factory" ] && [ ! -L "$factory" ]
printf '%s  %s\n' "$pin" "$factory" | sha256sum -c - >/dev/null
umask 077
temporary="/etc/init.d/.nginx.cannotlah-restore.$$"
trap 'rm -f "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
cp "$factory" "$temporary"
chmod 755 "$temporary"
printf '%s  %s\n' "$pin" "$temporary" | sha256sum -c - >/dev/null
mv -f "$temporary" /etc/init.d/nginx
trap - EXIT HUP INT TERM
/etc/init.d/nginx stop
/etc/init.d/nginx start
echo 'factory_nginx_init_restored=hash_verified service_restarted'
