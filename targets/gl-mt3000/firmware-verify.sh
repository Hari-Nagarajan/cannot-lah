#!/bin/sh
set -eu
mode=${1:-standin}
[ "$mode" = standin ] || [ "$mode" = signed ] || [ "$mode" = tamper ] || [ "$mode" = staged ] || [ "$mode" = factory-test ] || [ "$mode" = factory-test-keep ]
if [ "$mode" = signed ] || [ "$mode" = tamper ] || [ "$mode" = factory-test ] || [ "$mode" = factory-test-keep ]; then
  image=target/firmware-mt3000-op24-beta1.bin
  [ "$(wc -c < "$image" | tr -d ' ')" = 75607989 ]
  echo "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750  $image" | shasum -a 256 -c - >/dev/null
  cat "$image" | python3 -B tools/router_ssh.py "CANNOTLAH_VERIFY_MODE=$mode; $(cat targets/gl-mt3000/firmware-verify-remote.sh)"
elif [ "$mode" = staged ]; then
  python3 -B tools/router_ssh.py "CANNOTLAH_VERIFY_MODE=staged; $(cat targets/gl-mt3000/firmware-verify-remote.sh)"
else
  python3 -B tools/router_ssh.py 'sh -s' < targets/gl-mt3000/firmware-verify-remote.sh
fi
