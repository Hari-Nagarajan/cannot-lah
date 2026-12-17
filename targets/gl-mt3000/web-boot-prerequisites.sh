#!/bin/sh
# Install only the pinned boot prerequisites. Never changes nginx's init or listener.
set -eu
[ "$#" -eq 3 ] || { echo 'usage: web-boot-prerequisites.sh STAGE_DIR ARCHIVE_SHA256 MANIFEST_SHA256' >&2; exit 2; }
work=$1
archive_pin=$2
manifest_pin=$3
case "$work" in /tmp/cannotlah-web-boot.*) suffix=${work#/tmp/cannotlah-web-boot.} ;; *) exit 2 ;; esac
case "$suffix" in ??????) ;; *) exit 2 ;; esac
case "$suffix" in *[!A-Za-z0-9]*) exit 2 ;; esac
for digest in "$archive_pin" "$manifest_pin"; do
    [ "${#digest}" -eq 64 ] || exit 2
    case "$digest" in *[!0123456789abcdef]*) exit 2 ;; esac
done
[ "$(id -u)" = 0 ]
directory_shape() { LC_ALL=C ls -ldn "$1" | awk 'NR==1 {print $1 ":" $3 ":" $4}'; }
[ ! -L "$work" ] && [ "$(directory_shape "$work")" = 'drwx------:0:0' ]
[ -f "$work/prerequisites.tar" ] && [ ! -L "$work/prerequisites.tar" ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
factory_pin=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
printf '%s  %s\n' "$factory_pin" /etc/init.d/nginx | sha256sum -c - >/dev/null
printf '%s  %s\n' "$archive_pin" "$work/prerequisites.tar" | sha256sum -c - >/dev/null
root=/usr/lib/cannotlah
[ ! -L "$root" ]
if [ -e "$root" ]; then
    [ "$(directory_shape "$root")" = 'drwxr-xr-x:0:0' ]
else
    mkdir -m 755 "$root"
fi
for name in web-boot-v1 factory-nginx.init rollback-nginx.sh; do
    [ ! -e "$root/$name" ] && [ ! -L "$root/$name" ]
done
scratch="$root/.prepare.$$"
mkdir -m 700 "$scratch"
cleanup() { rm -rf "$scratch"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tar -tf "$work/prerequisites.tar" > "$scratch/names"
while IFS= read -r name; do
    case "$name" in
        usr/lib/cannotlah/|usr/lib/cannotlah/web-boot-v1/|usr/lib/cannotlah/factory-nginx.init|usr/lib/cannotlah/rollback-nginx.sh) ;;
        usr/lib/cannotlah/web-boot-v1/*)
            leaf=${name#usr/lib/cannotlah/web-boot-v1/}
            case "$leaf" in ''|.*|*..*|*[!A-Za-z0-9._-]*) echo "unexpected artifact name: $name" >&2; exit 1 ;; esac ;;
        *) echo "unexpected archive path: $name" >&2; exit 1 ;;
    esac
done < "$scratch/names"
[ "$(wc -l < "$scratch/names" | tr -d ' ')" = 36 ]
mkdir -m 700 "$scratch/unpack"
tar -xf "$work/prerequisites.tar" -C "$scratch/unpack"
source_dir="$scratch/unpack/usr/lib/cannotlah"
[ -d "$source_dir/web-boot-v1" ] && [ ! -L "$source_dir/web-boot-v1" ]
for name in factory-nginx.init rollback-nginx.sh; do
    [ -f "$source_dir/$name" ] && [ ! -L "$source_dir/$name" ]
done
printf '%s  %s\n' "$factory_pin" "$source_dir/factory-nginx.init" | sha256sum -c - >/dev/null
printf '%s  %s\n' "$manifest_pin" "$source_dir/web-boot-v1/manifest.json" | sha256sum -c - >/dev/null
mv "$source_dir/web-boot-v1" "$root/web-boot-v1"
mv "$source_dir/factory-nginx.init" "$root/factory-nginx.init"
mv "$source_dir/rollback-nginx.sh" "$root/rollback-nginx.sh"
"$root/web-boot-v1/boot-verify" "$root/web-boot-v1" "$manifest_pin"
printf '%s  %s\n' "$factory_pin" "$root/factory-nginx.init" | sha256sum -c - >/dev/null
printf 'boot_prerequisites_installed=verified nginx_init=unchanged\n'
