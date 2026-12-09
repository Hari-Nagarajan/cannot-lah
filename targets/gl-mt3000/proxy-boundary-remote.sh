set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
for d in /tmp/cannotlah-proxy.*; do [ ! -e "$d" ] || exit 1; done
umask 077
work=$(mktemp -d /tmp/cannotlah-proxy.XXXXXX)
cleanup(){ rm -f "$work/probe" "$work/root-marker" "$work/nobody-marker"; rmdir "$work"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
head -c "$bytes" > "$work/probe"
echo "$expected  $work/probe" | sha256sum -c - >/dev/null
chmod 700 "$work/probe"
"$work/probe" "$work/root-marker" root
[ -f "$work/root-marker" ]
rm -f "$work/root-marker"
"$work/probe" "$work/nobody-marker" nobody
if [ -e "$work/nobody-marker" ]; then
  echo 'nonroot_proxy_command=executed'
else
  echo 'nonroot_proxy_command=not_observed'
fi
