set -eu
for d in /tmp/cannotlah-webpath.* /tmp/cannotlah-transfer.* /tmp/resolv.conf-cannotlah-webpath.d /var/containers/ubus-cannotlah-webpath; do [ ! -e "$d" ]; done
for p in /proc/[0-9]*; do
  command_line=$(tr "\000" " " 2>/dev/null < "$p/cmdline" || :)
  case "$command_line" in
    /tmp/cannotlah-webpath.*/glc\ *|/sbin/ujail\ -E\ -n\ cannotlah-webpath\ *|/tmp/cannotlah-webpath.*/fcgi-gate\ *|/tmp/cannotlah-webpath.*/firmware-stage\ *|/sbin/ubusd\ -s\ /var/containers/ubus-cannotlah-webpath/*) exit 1;;
  esac
done
[ -n "$(pidof nginx)" ] && [ -n "$(pidof fcgiwrap)" ]
for port in 18086 18087; do
  if netstat -ltn | grep -Eq ":$port[[:space:]]"; then exit 1; fi
done
ubus -S call container list "{\"name\":\"cannotlah-webpath\"}" | jq -e "has(\"cannotlah-webpath\") | not" >/dev/null
[ "$(curl -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1/)" = 200 ]
ubus -S list gl-session >/dev/null
