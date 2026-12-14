set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
for d in /tmp/cannotlah-fwverify.*; do [ ! -e "$d" ] || exit 1; done
umask 077
work=$(mktemp -d /tmp/cannotlah-fwverify.XXXXXX)
cleanup(){
  rm -f "$work/firmware.img" "$work/firmware.sig" "$work/firmware.meta" "$work/policy.json" "$work/fwtool.out" "$work/tar.out" "$work/meta.out" "$work/hash.out" "$work/factory-test.out" "$work/protected.before"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
chmod 755 "$work"
mode=${CANNOTLAH_VERIFY_MODE:-standin}
source_mode=$mode
factory_test=0
keep_test=0
case "$mode" in
  factory-test) mode=signed; factory_test=1;;
  factory-test-keep) mode=signed; factory_test=1; keep_test=1;;
  staged-factory-test) mode=staged; factory_test=1;;
  staged-factory-keep-test) mode=staged; factory_test=1; keep_test=1;;
esac
if [ "$mode" = staged ]; then
  if [ -n "${CANNOTLAH_STAGE_WORK:-}" ]; then
    set -- "$CANNOTLAH_STAGE_WORK"
  else
    set -- /tmp/cannotlah-webpath.*
  fi
  [ "$#" = 1 ] && [ -d "$1" ]
  case "$1" in /tmp/cannotlah-webpath.??????) ;; *) exit 1;; esac
  staged="$1/firmware.img"
  [ -f "$staged" ] && [ ! -L "$staged" ]
  set -- $(ls -ldn "$staged")
  [ "$1:$3:$4" = '-rw-------:0:0' ]
  cp "$staged" "$work/firmware.img"
elif [ "$mode" = signed ] || [ "$mode" = tamper ]; then
  head -c 75607989 > "$work/firmware.img"
else
  [ "$mode" = standin ]
  printf 'CANNOTLAH-HARMLESS-FIRMWARE-VALIDATION-STANDIN\n' > "$work/firmware.img"
fi
chown nobody:nogroup "$work/firmware.img"
chmod 600 "$work/firmware.img"
if [ "$mode" = staged ] || [ "$mode" = signed ] || [ "$mode" = tamper ]; then
  set -- $(ls -ln "$work/firmware.img")
  [ "$5" = 75607989 ]
fi
: > "$work/firmware.sig"
chown nobody:nogroup "$work/firmware.sig"
chmod 600 "$work/firmware.sig"
cat > "$work/policy.json" <<'JSON'
{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["execve","execveat","setuid","setreuid","setresuid","setfsuid","setgid","setregid","setresgid","setfsgid","capset","unshare","setns","mount","umount2","pivot_root","ptrace","bpf","init_module","finit_module","delete_module","reboot","kexec_load","open_by_handle_at","socket","socketpair","connect","sendto","sendmsg"],"action":"SCMP_ACT_ERRNO"}]}
JSON
chmod 644 "$work/policy.json"
sha256sum /etc/config/network /etc/config/dhcp /etc/config/system /etc/config/upgrade /etc/rc.local /overlay/upper/etc/config/network /etc/dropbear/authorized_keys > "$work/protected.before"
if [ "$mode" = staged ] || [ "$mode" = signed ] || [ "$mode" = tamper ]; then
  if ! timeout 30 /sbin/ujail -E -n cannotlah-hash -c -o -U nobody -G nogroup -S "$work/policy.json" \
    -r /bin/busybox -r /lib/libpreload-seccomp.so -r "$work/policy.json" -r "$work/firmware.img" \
    -- /bin/busybox sha256sum "$work/firmware.img" > "$work/hash.out" 2>&1; then
    tail -n 12 "$work/hash.out" >&2
    exit 1
  fi
  grep -Fqx "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750  $work/firmware.img" "$work/hash.out"
fi
if timeout 45 /sbin/ujail -E -n cannotlah-tar -c -o -U nobody -G nogroup -S "$work/policy.json" \
  -r /bin/busybox -r /lib/libpreload-seccomp.so -r "$work/policy.json" -r "$work/firmware.img" \
  -- /bin/busybox tar xOf "$work/firmware.img" >/dev/null 2>"$work/tar.out"; then
  tar_ok=1
else
  tar_ok=0
fi
if [ "$mode" = standin ]; then
  [ "$tar_ok" = 0 ] || { echo 'invalid stand-in passed archive check' >&2; exit 1; }
else
  [ "$tar_ok" = 1 ] || { tail -n 12 "$work/tar.out" >&2; exit 1; }
fi
if timeout 30 /sbin/ujail -E -n cannotlah-fwverify -c -o -U nobody -G nogroup -S "$work/policy.json" \
  -r /usr/bin/fwtool -r /lib/libpreload-seccomp.so -r "$work/policy.json" -w "$work/firmware.img" -w "$work/firmware.sig" \
  -- /usr/bin/fwtool -t -s "$work/firmware.sig" "$work/firmware.img" > "$work/fwtool.out" 2>&1; then
  fwtool_ok=1
else
  fwtool_ok=0
fi
if grep -Eq 'failed to load|jail: .*exited with exit: 255|jail: .*exited with exit: 127' "$work/fwtool.out"; then
  tail -n 12 "$work/fwtool.out" >&2
  exit 1
fi
if [ "$mode" = signed ] || [ "$mode" = tamper ] || [ "$mode" = staged ]; then
  if [ "$fwtool_ok" != 1 ] || [ ! -s "$work/firmware.sig" ]; then
    tail -n 12 "$work/fwtool.out" >&2
    exit 1
  fi
  if [ "$mode" = tamper ]; then
    before=$(sha256sum "$work/firmware.img" | cut -d ' ' -f1)
    printf '\377' | dd of="$work/firmware.img" bs=1 seek=4096 conv=notrunc 2>/dev/null
    after=$(sha256sum "$work/firmware.img" | cut -d ' ' -f1)
    [ "$before" != "$after" ]
  fi
  if timeout 30 /sbin/ujail -E -n cannotlah-usign -c -o -U nobody -G nogroup -S "$work/policy.json" \
    -r /usr/bin/usign -r /lib/libpreload-seccomp.so -r "$work/policy.json" -r /etc/key-build.pub -r "$work/firmware.img" -r "$work/firmware.sig" \
    -- /usr/bin/usign -V -p /etc/key-build.pub -x "$work/firmware.sig" -m "$work/firmware.img" -q > "$work/fwtool.out" 2>&1; then
    usign_ok=1
  else
    usign_ok=0
  fi
  if [ "$mode" = signed ] || [ "$mode" = staged ]; then
    [ "$usign_ok" = 1 ] || { tail -n 12 "$work/fwtool.out" >&2; exit 1; }
    : > "$work/firmware.meta"
    chown nobody:nogroup "$work/firmware.meta"
    chmod 600 "$work/firmware.meta"
    if ! timeout 30 /sbin/ujail -E -n cannotlah-metadata -c -o -U nobody -G nogroup -S "$work/policy.json" \
      -r /usr/bin/fwtool -r /lib/libpreload-seccomp.so -r "$work/policy.json" -r "$work/firmware.img" -w "$work/firmware.meta" \
      -- /usr/bin/fwtool -i "$work/firmware.meta" "$work/firmware.img" > "$work/meta.out" 2>&1; then
      tail -n 12 "$work/meta.out" >&2
      exit 1
    fi
    set -- $(ls -ln "$work/firmware.meta")
    [ "$5" -le 16384 ]
    board=$(cat /tmp/sysinfo/board_name)
    device_compat=$(uci -q get system.@system[0].compat_version || true)
    [ -n "$device_compat" ] || device_compat=1.0
    if ! timeout 15 /sbin/ujail -E -n cannotlah-metadata-json -c -o -U nobody -G nogroup -S "$work/policy.json" \
      -r /usr/bin/jq -r /lib/libpreload-seccomp.so -r "$work/policy.json" -r "$work/firmware.meta" \
      -- /usr/bin/jq -e --arg board "$board" --arg compat "$device_compat" \
      '.compat_version == $compat and (.supported_devices | index($board)) != null
       and .version.board == "glinet_gl-mt3000"
       and .version.release == "4.9.0-op24"
       and .version.firmware_type == "beta1"' \
      "$work/firmware.meta" >/dev/null 2>"$work/meta.out"; then
      tail -n 12 "$work/meta.out" >&2
      exit 1
    fi
    echo "manufacturer_image_checksum=matched jailed_tar_archive=valid jailed_fwtool_signature=extracted jailed_usign=verified board_compatibility=matched source=$source_mode"
    if [ "$factory_test" = 1 ]; then
      printf '%s\n' \
        '6069c1e95baa5553be6618706fb34411c3939c90576fd566b6c1b47e1b87e94d  /sbin/sysupgrade' \
        '3aa49b4fd448efd7ff19cfc91cc419488d32efec59efee5bf3da39367fe40c91  /usr/libexec/validate_firmware_image' \
        'be7dece5bb9e349cd5a13c12b81cd2e3b6563397723a99ea4eb1b5fabc5af2fb  /lib/upgrade/platform.sh' \
        | sha256sum -c - >/dev/null
      [ ! -e /tmp/sysupgrade.img ]
      [ ! -e /tmp/sysupgrade.conffiles ]
      [ ! -e /tmp/sysupgrade.tgz ]
      if [ "$keep_test" = 1 ]; then
        set -- -T -k "$work/firmware.img"
        choice=keep
      else
        set -- -T -n "$work/firmware.img"
        choice=discard
      fi
      if ! timeout 60 /sbin/sysupgrade "$@" > "$work/factory-test.out" 2>&1; then
        tail -n 15 "$work/factory-test.out" >&2
        exit 1
      fi
      [ ! -e /tmp/sysupgrade.img ]
      [ ! -e /tmp/sysupgrade.conffiles ]
      [ ! -e /tmp/sysupgrade.tgz ]
      (cd / && sha256sum -c "$work/protected.before") >/dev/null
      [ "$(uci -q get edgerouter.global.enabled)" = 0 ]
      (
      if [ -n "${CANNOTLAH_STAGE_WORK:-}" ]; then
        echo 0 > "/sys/fs/cgroup/${CANNOTLAH_STAGE_WORK##*/}.health/cgroup.procs" || exit 1
      fi
      [ "$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
      nslookup example.com 127.0.0.1 >/dev/null
      )
      echo "factory_sysupgrade_test=passed flash_not_entered=yes protected_hashes=matched http_dns=passed factory_sysupgrade_option=$choice"
    fi
  else
    [ "$usign_ok" = 0 ]
    grep -q '^jail: exec-ing /usr/bin/usign$' "$work/fwtool.out"
    grep -Eq '^jail: jail \([0-9]+\) exited with exit: 1$' "$work/fwtool.out"
    echo 'manufacturer_image_checksum=matched jailed_fwtool_signature=extracted tampered_image_rejected=yes'
  fi
else
  [ "$fwtool_ok" = 0 ]
  [ ! -s "$work/firmware.sig" ]
  grep -q '^jail: exec-ing /usr/bin/fwtool$' "$work/fwtool.out"
  grep -q '^Data not found$' "$work/fwtool.out"
  grep -Eq '^jail: jail \([0-9]+\) exited with exit: 1$' "$work/fwtool.out"
  echo 'jailed_tar_invalid_archive=rejected jailed_fwtool_invalid_image=rejected signature_file=empty'
fi
(cd / && sha256sum -c "$work/protected.before") >/dev/null
[ ! -e /tmp/firmware.img ]
echo 'protected_hashes=matched host_upgrade_path_absent=yes'
