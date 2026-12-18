#!/bin/sh
# Independent boot-time rollback for one reviewed GL-MT3000 nginx init trial.
set -eu
[ "$#" -eq 1 ] || exit 2
candidate=$1
[ "${#candidate}" -eq 64 ] || exit 2
case "$candidate" in *[!0123456789abcdef]*) exit 2 ;; esac
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
backup=/usr/lib/cannotlah/factory-nginx.init
printf '%s  %s\n' "$factory" "$backup" | sha256sum -c - >/dev/null
printf 'boot_recovery=armed\n' > /tmp/cannotlah-boot-recovery.ready
sleep 180
actual=$(sha256sum /etc/init.d/nginx | cut -d ' ' -f1)
if [ "$actual" = "$factory" ]; then
    printf 'boot_recovery=factory_already_restored\n' > /tmp/cannotlah-boot-recovery.done
    exit 0
fi
[ "$actual" = "$candidate" ] || exit 1
/bin/sh /usr/lib/cannotlah/rollback-nginx.sh
printf '%s  %s\n' "$factory" /etc/init.d/nginx | sha256sum -c - >/dev/null
ubus -S call service list '{"name":"nginx"}' |
    jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
printf 'boot_recovery=factory_restored\n' > /tmp/cannotlah-boot-recovery.done
