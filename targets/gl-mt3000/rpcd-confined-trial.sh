#!/bin/sh
set -eu
overlay="/tmp/cannotlah-rpcd-overlay-$$"
verifier="/tmp/cannotlah-rpcd-verifier-$$"
shim="/tmp/cannotlah-rpcd-shim-$$.so"
uhttpd_filter="/tmp/cannotlah-rpcd-uhttpd-filter-$$.so"
ucode_dir="/tmp/cannotlah-rpcd-ucode-$$"
ucode_env=
remote_env=
if [ -n "${CANNOTLAH_TEST_PASSWORD:-}" ]; then
  case "$CANNOTLAH_TEST_PASSWORD" in
    *[!A-Za-z0-9\!]* ) echo 'unsupported test password characters' >&2; exit 1 ;;
  esac
  remote_env="CANNOTLAH_TEST_PASSWORD='$CANNOTLAH_TEST_PASSWORD' "
fi
cleanup() {
  python3 -B tools/router_ssh.py "rm -f $overlay $verifier $shim $uhttpd_filter $ucode_dir/uhttpd_ucode.so; rmdir $ucode_dir 2>/dev/null || :" >/dev/null
}
trap cleanup EXIT
cat target/rpcd-config-overlay | python3 -B tools/router_ssh.py "umask 077; cat > $overlay; chmod 700 $overlay"
cat target/rpcd-auth-verifier | python3 -B tools/router_ssh.py "umask 077; cat > $verifier; chmod 700 $verifier"
cat target/rpcd-auth-shim.so | python3 -B tools/router_ssh.py "umask 077; cat > $shim; chmod 644 $shim"
cat target/libcannotlah_uhttpd_filter.so | python3 -B tools/router_ssh.py "umask 077; cat > $uhttpd_filter; chmod 644 $uhttpd_filter"
if [ "${CANNOTLAH_TRIAL_UCODE:-0}" = 1 ]; then
  printf '%s  %s\n' 58e8b4f3fc029be081d63aa49d928e08b7c60ee7fbe36640e9c7474eded9cec3 target/uhttpd-mod-ucode-r4/uhttpd_ucode.so | shasum -a 256 -c - >/dev/null
  cat target/uhttpd-mod-ucode-r4/uhttpd_ucode.so | python3 -B tools/router_ssh.py "umask 077; mkdir $ucode_dir; cat > $ucode_dir/uhttpd_ucode.so; chmod 644 $ucode_dir/uhttpd_ucode.so"
  ucode_env="CANNOTLAH_UCODE_DIR=$ucode_dir "
fi
python3 -B tools/router_ssh.py "${remote_env}${ucode_env}CANNOTLAH_OVERLAY=$overlay CANNOTLAH_VERIFIER=$verifier CANNOTLAH_AUTH_SHIM=$shim CANNOTLAH_UHTTPD_FILTER=$uhttpd_filter sh -s" \
  < targets/gl-mt3000/rpcd-confined-trial-remote.sh
