set -eu
. "$transfer_dir/inventory.sh"
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
[ -d /sys/kernel/debug/ppe0 ]
for d in /tmp/cannotlah-webpath.*; do [ ! -e "$d" ] || exit 1; done
ubus -S call container list '{"name":"cannotlah-webpath"}' | jq -e 'has("cannotlah-webpath") | not' >/dev/null
original_nginx=$(pidof nginx)
original_fcgi=$(pidof fcgiwrap)
[ -n "$original_nginx" ] && [ -n "$original_fcgi" ]
umask 077
work=$(mktemp -d /tmp/cannotlah-webpath.XXXXXX)
live_lang_mode=
network_group=
helper_group=
run_helper(){
  if [ -n "$helper_group" ]; then
    echo 0 > "$helper_group.local/cgroup.procs" || exit 1
  fi
  exec "$@"
}
start_helper(){
  "$transfer_dir/network-policy" --check-helper "$work" "$1"
  case "$1" in
    broker)
      CANNOTLAH_BOARD="${live_board:-0}" CANNOTLAH_BOARD_WRITE="${board_write:-0}" CANNOTLAH_PREFLIGHT="${preflight:-0}" CANNOTLAH_MALWARE="${malware_trial:-0}" CANNOTLAH_CATEGORY="${category_trial:-0}" CANNOTLAH_INACTIVE_VPN="${inactive_vpn:-none}" CANNOTLAH_LIVE_LED="${live_led:-0}" CANNOTLAH_LIVE_LANG="${live_lang:-0}" CANNOTLAH_LIVE_DNS="${live_dns:-0}" CANNOTLAH_LIVE_ROUTE="${live_route:-0}" run_helper "$work/broker" "$work/broker.sock" "$broker_uid" >>"$work/broker.log" 2>&1 &
      brokerpid=$! ;;
    stage)
      run_helper "$work/firmware-stage" "$work/stage.sock" >>"$work/stage.log" 2>&1 &
      stagepid=$! ;;
    gate)
      CANNOTLAH_TEST_STALL="${2:-0}" run_helper "$work/fcgi-gate" "$work/gate.sock" >>"$work/gate.log" 2>&1 &
      gatepid=$! ;;
    *) return 1 ;;
  esac
  "$transfer_dir/network-policy" --wait-helper "$work" "$1" "$!"
}
stop_helper(){
  case "$1" in
    broker) child_pid=$brokerpid ;;
    stage) child_pid=$stagepid ;;
    gate) child_pid=$gatepid ;;
    *) return 1 ;;
  esac
  [ -n "$child_pid" ] || return 0
  case "$1:$2" in
    stage:cleanup) kill_trial_tree "$child_pid" ;;
    gate:cleanup) kill -9 "$child_pid" 2>/dev/null || true ;;
    *:cleanup) kill "$child_pid" 2>/dev/null || true ;;
    *:restart) kill "$child_pid" ;;
  esac
  wait "$child_pid" 2>/dev/null || true
  case "$1" in
    broker) brokerpid= ;;
    stage) stagepid= ;;
    gate) gatepid= ;;
  esac
  rm -f "$work/$1.sock"
}
check_helpers(){
  for helper_pid in "$brokerpid" "$gatepid" "$stagepid"; do
    grep -Fxq "0::/${work##*/}.local" "/proc/$helper_pid/cgroup"
  done
  for log in broker stage gate; do grep -qx factory_bus_hidden=yes "$work/$log.log"; done
  grep -qx mediator_cross_role_denied=yes "$work/broker.log"
  for pair in Session:60005 Status:60006 Stage:60007 Operations:0; do
    role=${pair%:*}
    uid=${pair#*:}
    log=broker
    if [ "$role" = Stage ]; then log=stage; fi
    mpid=$(sed -n "s/^mediator_ready=$role pid=//p" "$work/$log.log" | tail -1)
    [ -n "$mpid" ]
    grep -Fxq "0::/${work##*/}.local" "/proc/$mpid/cgroup"
    [ "$(awk '/^Uid:/ {print $2}' /proc/$mpid/status)" = "$uid" ]
    if [ "$uid" != 0 ]; then
      grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$mpid/status"
      grep -Eq '^CapEff:[[:space:]]+0000000000000002$' "/proc/$mpid/status"
      [ -S "/proc/$mpid/root/proxy" ]
      [ ! -e "/proc/$mpid/root/var/run/ubus/ubus.sock" ]
    fi
  done
  private_pid=$(sed -n 's/^private_bus_ready=//p' "$work/gate.log" | tail -1)
  [ -n "$private_pid" ]
  grep -Fxq "0::/${work##*/}.local" "/proc/$private_pid/cgroup"
  [ "$(awk '/^Uid:/ {print $2}' "/proc/$private_pid/status")" = 60008 ]
  private_sock=/proc/$gatepid/root/tmp/run/ubus/ubus.sock
  [ -S "$private_sock" ]
  [ "$(ls -ln "$private_sock" | awk '{print $3}')" = 60008 ]
  private_objects=$(ubus -s "$private_sock" list)
  if echo "$private_objects" | grep -Eq '^(gl-session|network|system|service)([.]|$)'; then exit 1; fi
  echo mediator_roles=verified direct_bus=hidden private_bus=isolated
  echo helpers_network=local_verified
}
switch_group=
nginxpid=
fcgipid=
brokerpid=
gatepid=
stagepid=
kill_trial_tree(){
  for trial_child in $(pgrep -P "$1" 2>/dev/null || :); do kill_trial_tree "$trial_child"; done
  kill -9 "$1" 2>/dev/null || true
}
led=/sys/class/leds/white:system
led_watch=
led_running(){
  led_pid=$(ubus -S call service list '{"name":"gl_led"}' | jq -er '.gl_led.instances.gl_led | select(.running==true) | .pid')
  [ "$led_pid" = "$(pidof gl_led)" ]
  grep -Eq '^State:[[:space:]]+[RSD]' "/proc/$led_pid/status"
}
restore_led(){
  ubus call service signal '{"name":"gl_led","instance":"gl_led","signal":18}' >/dev/null
  (
    flock -x 9
    rm -f "$work/led.armed"
    printf '1\n' > "$led/brightness"
    [ "$(cat "$led/brightness")" = 1 ]
  ) 9<"$work/led.lock"
}
start_led(){
  led_running
  [ "$(cat "$led/brightness")" = 1 ]
  [ "$(cat "$led/max_brightness")" = 1 ]
  grep -Fq '[none]' "$led/trigger"
  : > "$work/led.lock"
  seconds=12
  if [ "$hold" = 1 ]; then seconds=315; fi
  setsid sh -eu -c '
    trap "" HUP
    work=$1
    left=$2
    led=$3
    umask 077
    exec 9<"$work/led.lock"
    resume(){
      ubus call service signal "{\"name\":\"gl_led\",\"instance\":\"gl_led\",\"signal\":18}" >/dev/null
    }
    trap resume EXIT
    ubus call service signal "{\"name\":\"gl_led\",\"instance\":\"gl_led\",\"signal\":19}" >/dev/null
    : > "$work/led.armed"
    while [ "$left" -gt 0 ] && [ ! -e "$work/led.stop" ]; do
      sleep 1
      left=$((left-1))
    done
    flock -x 9
    rm -f "$work/led.armed"
    echo 1 > "$led/brightness"
    [ "$(cat "$led/brightness")" = 1 ]
    resume
    trap - EXIT
    : > "$work/led.restored"
  ' led-watch "$work" "$seconds" "$led" </dev/null >/dev/null 2>&1 &
  led_watch=$!
  sleep 1
  [ -f "$work/led.armed" ]
  kill -0 "$led_watch"
  grep -Eq '^State:[[:space:]]+T' "/proc/$led_pid/status"
  curl -fsS --max-time 3 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":6,"method":"call","params":["0123456789abcdef","led","set_config",{"led_enable":false}]}' -o "$work/response" http://127.0.0.1:18086/rpc
  jq -e '.error.code == -32000' "$work/response" >/dev/null
  grep -Fxq 'decision=denied:cannotlah.live_led' "$work/broker.log"
  [ "$(cat "$led/brightness")" = 1 ]
  echo live_led_forged_session=denied_no_write
  (cd "$work" && ./broker --trial-led-off)
  [ "$(cat "$led/brightness")" = 0 ]
  echo live_led_change=verified
  if [ "$hold" = 0 ]; then
    for sample in 1 2 3 4 5; do
      sleep 1
      [ "$(cat "$led/brightness")" = 0 ]
    done
    echo live_led_held=verified
  fi
}
finish_led(){
  if [ "$hold" = 1 ]; then : > "$work/led.stop"; fi
  wait "$led_watch"
  [ -f "$work/led.restored" ] && [ ! -e "$work/led.armed" ] || exit 1
  [ "$(cat "$led/brightness")" = 1 ]
  echo live_led_restored=yes
  sleep 1
  led_running
  echo live_led_service=running
}
cleanup(){
  if [ -n "$led_watch" ]; then
    : > "$work/led.stop"
    wait "$led_watch" 2>/dev/null || true
    if [ ! -e "$work/led.restored" ]; then restore_led; fi
    rm -f "$work/led.lock" "$work/led.stop" "$work/led.restored"
  fi
  if [ -n "$nginxpid" ]; then
    if [ -r "/proc/$nginxpid/cmdline" ] &&
      tr '\000' ' ' < "/proc/$nginxpid/cmdline" | grep -Fq "$work/nginx.conf"; then
      kill "$nginxpid" 2>/dev/null || true
    fi
    wait "$nginxpid" 2>/dev/null || true
  fi
  for p in $(pidof nginx 2>/dev/null || :); do
    if tr '\000' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -Fq "$work/nginx.conf"; then
      kill "$p" 2>/dev/null || true
    fi
  done
  if [ -n "$fcgipid" ]; then kill "$fcgipid" 2>/dev/null || true; wait "$fcgipid" 2>/dev/null || true; fi
  for role in broker gate stage; do stop_helper "$role" cleanup; done
  if [ "${live_lang:-0}" = 1 ] && [ -f "$work/live-oui-httpd.before" ]; then
    if ! cmp -s "$work/live-oui-httpd.before" /etc/config/oui-httpd; then
      cp "$work/live-oui-httpd.before" /etc/config/oui-httpd
      chmod "$live_lang_mode" /etc/config/oui-httpd
    fi
    cmp -s "$work/live-oui-httpd.before" /etc/config/oui-httpd
    echo 'live_language_exact_file_rollback=passed'
  fi
  if [ "${live_dns:-0}" = 1 ] && [ -f "$work/live-dhcp.before" ]; then
    if ! cmp -s "$work/live-dhcp.before" /etc/config/dhcp; then
      cp "$work/live-dhcp.before" /etc/config/dhcp
      chmod 600 /etc/config/dhcp
      /etc/init.d/dnsmasq restart >/dev/null 2>&1
    fi
    cmp -s "$work/live-dhcp.before" /etc/config/dhcp
    echo 'live_dns_exact_file_rollback=passed'
  fi
  # A failed request may leave ujail supervisors after their gate exits.
  # Match only this disposable launcher's path or its unique ujail name.
  for proc in /proc/[0-9]*; do
    [ -r "$proc/cmdline" ] || continue
    command_line=$(tr '\000' ' ' < "$proc/cmdline" 2>/dev/null || :)
    case "$command_line" in
      "$work/glc "*|'/sbin/ujail -E -n cannotlah-webpath '*)
        kill_trial_tree "${proc##*/}";;
    esac
  done
  if ubus -S call container list '{"name":"cannotlah-webpath"}' | jq -e 'has("cannotlah-webpath")' >/dev/null; then
    ubus -S call container delete '{"name":"cannotlah-webpath"}' >/dev/null || true
  fi
  for p in $(pidof fcgiwrap 2>/dev/null || :); do
    if tr '\000' ' ' < "/proc/$p/cmdline" | grep -Fq "$work/fcgi.sock"; then kill "$p" 2>/dev/null || true; fi
  done
  remove_trial_files
  rm -f "$work/uci-delta/tor" "$work/uci-delta/adguardhome" "$work/uci-delta/tailscale" "$work/uci-delta/repeater"
  rm -f "$work/uci-delta/sip_alg" "$work/uci-delta/fullconenat"
  rm -f "$work/malware.used"
  rm -f "$work/parent.pending" "$work/parent.progress" "$work/uci-delta/parental_control_v2"
  rm -f "$work/local.pending" "$work/local.progress" "$work/uci-delta/ovpnserver" "$work/uci-delta/wireguard_server"
  rm -f "$work/deny.progress" "$work/forward.progress" "$work/pending-rule-stage" "$work/uci-delta/firewall" "$work/uci-delta/port_forward"
  rm -f "$work/created-ovpn" "$work/created-wg" "$work/uci-delta/wireguard" "$work/uci-delta/ovpnclient"
  rm -f "$work/support.json" "$work/uci-delta/gl_dpi_qos" "$work/uci-delta/sqm" "$work/uci-delta/gl_dpi_flow_statistics" "$work/uci-delta/glfan" "$work/board.json" "$work/uci-delta/switch-button" "$work/uci-delta/gl_timer" "$work/uci-delta/glconfig"
  rm -f "$work/glc" "$work/broker.sock" "$work/broker.log" "$work/live-oui-httpd.before" "$work/live-dhcp.before" "$work/live-route-mode" "$work/live-route-watchdog" "$work/gate.sock" "$work/gate.log" "$work/gate.lat" "$work/gate.allowed.lat" "$work/gate.allowed.metrics" "$work/native.direct.lat" "$work/native.config.direct.lat" "$work/operational.conf" "$work/ddns.confined" "$work/ddns.production" "$work/ddns.production.raw" "$work/ddns-config.direct" "$work/ddns-config.strict" "$work/ui.check_initialized.temp" "$work/ui.check_initialized.production" "$work/ui.get_lang.temp" "$work/ui.get_lang.production" "$work/invoked" "$work/metrics" "$work/direct.lat" "$work/strict.lat" "$work/rpc.lat" "$work/policy.json" "$work/socket-probe.out" "$work/nginx.conf" "$work/nginx.pid" \
    "$work/stage.sock" "$work/stage.log" "$work/firmware.img" "$work/firmware.img.pending" "$work/firmware.ready" \
    "$work/nginx.error" "$work/nginx.stdout" "$work/fcgi.error" "$work/fcgi.sock" "$work/default-ssid" "$work/gl-eth-ports.json" \
    "$work/body" "$work/response" "$work/direct.err" "$work/strict.err" "$work/check.out" "$work/check.err" "$work/stop" "$work/ready" "$work/protected.before" "$work/logread.standin" "$work/tls.crt" "$work/tls.key"
  rm -f "$work/canary/cmd.marker"
  rmdir "$work/canary" 2>/dev/null || true
  rm -f "$work/lua/oui/rpc.guarded" "$work/lua/oui-access.lua" "$work/lua/oui-rpc.lua" "$work/lua/oui/ubus.lua" "$work/lua/oui/rpc.lua" "$work/lua/oui/utils.lua" "$work/lua/download-limited.lua" "$work/lua/upload-limited.lua" "$work/lua/worker-init.lua" "$work/lua/worker-probe.lua" "$work/config/oui-httpd" "$work/config/dropbear" "$work/uci-delta/oui-httpd" "$work/uci-delta/dhcp" "$work/uci-delta/edgerouter" "$work/uci-delta/upgrade"
  rm -f "$work/config/system" "$work/config/network" "$work/config/dhcp" "$work/config/kmwan" "$work/config/uhttpd" "$work/config/wireless" "$work/config/gl-black_white_list" "$work/config/gl-dns-v2" "$work/config/upgrade" "$work/config/gl_dpi" "$work/config/edgerouter" "$work/config/glconfig"
  for optional_config in adguardhome tor parental_control_v2 parental_control tailscale zerotier mptun; do
    rm -f "$work/config/$optional_config"
  done
  rmdir "$work/lua/oui" "$work/lua" "$work/config" "$work/uci-delta" "$work/uci-override" 2>/dev/null || true
  if [ -n "$helper_group" ]; then
    for cg in "$helper_group.local" "$helper_group.health" "$helper_group".call.*; do
      [ ! -d "$cg" ] || rmdir "$cg"
    done
    echo helper_groups_removed=yes
  fi
  if [ -n "$switch_group" ]; then
    rmdir "$switch_group"
  fi
  if [ -n "$network_group" ]; then
    rmdir "$network_group"
    [ ! -e "$network_group" ]
    echo 'network_cgroup_removed=yes'
  fi
  rmdir "$work"
}
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ "${confined:-0}" = 1 ]; then tail -n 15 "$work/nginx.stdout" "$work/broker.log" 2>/dev/null || true; grep -E "gate_preinput|gate_launcher|gate_broker_error|gate_broker_io|jail:" "$work/gate.log" 2>/dev/null | tail -n 40 || true; grep -E "worker probe load failed|worker-probe.lua" "$work/nginx.error" 2>/dev/null | tail -n 8 || true; fi; cleanup' EXIT
trap 'exit 1' HUP INT TERM
if [ "${live_lang:-0}" = 1 ]; then
  ls -l /etc/config/oui-httpd | grep -Eq '^-rw-------[[:space:]]+1[[:space:]]+root[[:space:]]+root[[:space:]]'
  live_lang_mode=600
  cp /etc/config/oui-httpd "$work/live-oui-httpd.before"
  chmod 600 "$work/live-oui-httpd.before"
fi
if [ "${live_dns:-0}" = 1 ]; then
  ls -l /etc/config/dhcp | grep -Eq '^-rw-------[[:space:]]+1[[:space:]]+root[[:space:]]+root[[:space:]]'
  [ "$(uci -q get gl-dns-v2.@dns[0].mode)" = auto ]
  cp /etc/config/dhcp "$work/live-dhcp.before"
  chmod 600 "$work/live-dhcp.before"
fi
if [ "${live_route:-0}" = 1 ]; then
  [ "$(uci -q get edgerouter.global.enabled)" = 0 ]
  [ -z "$(uci -q get network.wan_ori)" ]
  printf '1\n' > "$work/live-route-mode"
  chmod 600 "$work/live-route-mode"
fi
install_trial_file launcher
chmod 700 "$work/launcher"
if [ "${worker_user:-root}" = nobody ]; then
  if [ "${live_board:-0}" = 1 ]; then
    if [ "${hold:-0}" = 1 ]; then
      install_trial_file board-check.html
      if [ "${preflight:-0}" = 1 ]; then
        sed -i 's/const preflight = false/const preflight = true/' "$work/board-check.html"
        grep -Fq 'const preflight = true' "$work/board-check.html"
      fi
      if [ "${malware_trial:-0}" = 1 ]; then
        sed -i 's/const malwareTrial = false/const malwareTrial = true/' "$work/board-check.html"
        grep -Fq 'const malwareTrial = true' "$work/board-check.html"
      fi
      chmod 644 "$work/board-check.html"
    fi
    check_trial_file board-read.lua "$transfer_dir/board-read.lua"
    if [ -e /etc/backup/installed_packages.txt ] || [ -L /etc/backup/installed_packages.txt ]; then
      [ ! -L /etc/backup ] && [ ! -L /etc/backup/installed_packages.txt ]
      ls -ld /etc/backup | grep -Eq '^drwxr-xr-x[[:space:]]+[0-9]+[[:space:]]+root[[:space:]]+root[[:space:]]'
      ls -l /etc/backup/installed_packages.txt | grep -Eq '^-rw-r--r--[[:space:]]+1[[:space:]]+root[[:space:]]+root[[:space:]]'
    fi
    set -- /var/opkg-lists/*
    [ ! -e "$1" ]
    (umask 077; /usr/bin/lua "$transfer_dir/board-read.lua" installed-only > "$work/board.json")
    (umask 077; /usr/bin/lua "$transfer_dir/board-read.lua" support > "$work/support.json")
    jq -e '.wifi.wifi | length == 6' "$work/support.json" >/dev/null
    jq -e 'length == 17' "$work/board.json" >/dev/null
    echo board_snapshot=17
  fi
  install_trial_file broker
  chmod 700 "$work/broker"
  install_trial_file broker-probe
  chmod 700 "$work/broker-probe"
fi
cat > "$work/policy.json" <<'JSON'
{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["execve","execveat","setuid","setreuid","setresuid","setfsuid","setgid","setregid","setresgid","setfsgid","capset","unshare","setns","mount","umount2","pivot_root","ptrace","bpf","init_module","finit_module","delete_module","reboot","kexec_load","open_by_handle_at","socket","socketpair","connect","sendto","sendmsg"],"action":"SCMP_ACT_ERRNO"}]}
JSON
chmod 644 "$work/policy.json"
worker_user=${worker_user:-root}
[ "$worker_user" = root ] || [ "$worker_user" = nobody ]
worker_group=root
[ "$worker_user" = root ] || worker_group=nogroup
TZ=$(cat /etc/TZ)
[ "${#TZ}" -le 64 ]
export TZ
broker_uid=65534
if [ "${confined:-0}" = 1 ]; then broker_uid=60001; fi
nginx_user=$worker_user
nginx_group=$worker_group
if [ "${confined:-0}" = 1 ]; then nginx_user=root; nginx_group=root; fi
access_file=/usr/share/gl-ngx/oui-access.lua
rpc_file=/usr/share/gl-ngx/oui-rpc.lua
if [ "$worker_user" = nobody ]; then
  chmod 755 "$work"
  mkdir -m 755 -p "$work/lua/oui"
  chmod 755 "$work/lua" "$work/lua/oui"
  mkdir -m 755 "$work/config"
  mkdir -m 700 "$work/uci-delta" "$work/uci-override"
  cp /etc/config/oui-httpd "$work/config/oui-httpd"
  cp /etc/config/kmwan "$work/config/kmwan"
  cp /etc/config/system "$work/config/system"
  cp /etc/config/network "$work/config/network"
  cp /etc/config/dhcp "$work/config/dhcp"
  cp /etc/config/edgerouter "$work/config/edgerouter"
  cp /etc/config/glconfig "$work/config/glconfig"
  cp /etc/config/gl-black_white_list "$work/config/gl-black_white_list"
  cp /etc/config/gl-dns-v2 "$work/config/gl-dns-v2"
  ssh_port=$(uci -q get 'dropbear.@dropbear[0].Port')
  case "$ssh_port" in ''|*[!0-9]*) exit 2 ;; esac
  [ "${#ssh_port}" -le 5 ] && [ "$ssh_port" -ge 1 ] && [ "$ssh_port" -le 65535 ]
  printf "config dropbear\n\toption Port '%s'\n" "$ssh_port" > "$work/config/dropbear"
  [ "$(uci -q get uhttpd.main.listen_http)" = '0.0.0.0:8080' ]
  [ "$(uci -q get uhttpd.main.listen_https)" = '0.0.0.0:8443' ]
  printf "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:8080'\n\tlist listen_https '0.0.0.0:8443'\n" > "$work/config/uhttpd"
  cp /etc/config/upgrade "$work/config/upgrade"
  cp /etc/config/gl_dpi "$work/config/gl_dpi"
  for optional_config in adguardhome tor parental_control_v2 parental_control tailscale zerotier mptun; do
    awk '$1=="config" {print; next} $1=="option" && ($2=="enable" || $2=="enabled") {print}' "/etc/config/$optional_config" > "$work/config/$optional_config"
    [ "$(wc -c < "$work/config/$optional_config")" -le 4096 ]
    chmod 644 "$work/config/$optional_config"
  done
  sed -E '/^[[:space:]]*option[[:space:]]+key[[:space:]]/d' /etc/config/wireless > "$work/config/wireless"
  if grep -Eq '^[[:space:]]*option[[:space:]]+key[[:space:]]' "$work/config/wireless"; then exit 2; fi
  chmod 644 "$work/config/oui-httpd" "$work/config/system" "$work/config/network" "$work/config/dhcp" "$work/config/edgerouter" "$work/config/glconfig" "$work/config/kmwan" "$work/config/uhttpd" "$work/config/wireless" "$work/config/gl-black_white_list" "$work/config/gl-dns-v2" "$work/config/dropbear" "$work/config/upgrade" "$work/config/gl_dpi"
  cp "$access_file" "$work/lua/oui-access.lua"
  cp "$rpc_file" "$work/lua/oui-rpc.lua"
  if [ "${live_board:-0}" = 1 ]; then
    # Only fixed stage names. Never include the request or session in diagnostics.
    sed -i '
      /local res = ubus.call("gl-session", "challenge", params)/a\    ngx.log(ngx.NOTICE, res and res.code == 0 and "board_auth=challenge_ok" or "board_auth=challenge_error")
      /local res = ubus.call("gl-session", "login", params)/a\    ngx.log(ngx.NOTICE, not res and "board_auth=login_transport_error" or res.code == 0 and "board_auth=login_ok" or "board_auth=login_rejected")
      /local res, err = rpc.call(object, method, args)/a\    if object == "ui" and method == "get_menu_list" then ngx.log(ngx.NOTICE, type(res) == "table" and type(res.menus) == "table" and #res.menus > 0 and "board_auth=menu_ok" or "board_auth=menu_error") end
    ' "$work/lua/oui-rpc.lua"
    [ "$(grep -c 'board_auth=' "$work/lua/oui-rpc.lua")" = 3 ]
  fi
  echo 'd1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615  /etc/nginx/conf.d/gl.conf' | sha256sum -c - >/dev/null
  install_trial_file nginx-listen.conf
  chmod 644 "$work/lua/nginx-listen.conf"
  jq -e '.mt3000 == {"wan":{"port":"eth0","silk":"WAN"},"lan":[{"name":"lan","port":"eth1","silk":"LAN"}]}' /usr/share/gl-eth-ports.json >/dev/null
  printf '%s\n' '{"mt3000":{"wan":{"port":"eth0","silk":"WAN"},"lan":[{"name":"lan","port":"eth1","silk":"LAN"}]}}' > "$work/gl-eth-ports.json"
  chmod 644 "$work/gl-eth-ports.json"
  check_trial_file oui-utils.lua.in "$transfer_dir/oui-utils.lua.in"
  sed "s#__CANNOTLAH_WORK__#$work#g" "$transfer_dir/oui-utils.lua.in" > "$work/lua/oui/utils.lua"
  ! grep -Fq '__CANNOTLAH_WORK__' "$work/lua/oui/utils.lua"
  chmod 644 "$work/lua/oui/utils.lua"
  sed "s#/var/run/ngx-ubus-proxy.sock#$work/broker.sock#g" /usr/lib/lua/oui/ubus.lua > "$work/lua/oui/ubus.lua"
  sed -e "s#uci.cursor()#uci.cursor('$work/config')#g" \
    -e "s#local script = \"/usr/lib/oui-httpd/rpc/\" .. object#local script = (object == 'ui' and '$work/lua/ui-override.lua') or (object == 'dns' and '$work/lua/dns-override.lua') or (object == 'edgerouter' and '$work/lua/edgerouter-override.lua') or (object == 'luci' and '$work/lua/luci-override.lua') or (object == 'local-access' and '$work/lua/local-access-override.lua') or (object == 'system' and '$work/lua/system-override.lua') or (object == 'upgrade' and '$work/lua/upgrade-override.lua') or (object == 'logread' and '$work/lua/logread-override.lua') or ('/usr/lib/oui-httpd/rpc/' .. object)#" \
    /usr/lib/lua/oui/rpc.lua > "$work/lua/oui/rpc.lua"
  sed -i '/^M.call = function(object, method, args)$/a\    ngx.log(ngx.NOTICE, "trial_rpc=", (object:gsub("[^%w_%.%-]", "_")):sub(1,64), ".", (method:gsub("[^%w_%-]", "_")):sub(1,64))' "$work/lua/oui/rpc.lua"
  # Never pass adapter arguments to an unmodified factory dispatcher.
  grep -Fq "local script = (object == 'ui' and '$work/lua/ui-override.lua')" "$work/lua/oui/rpc.lua" || exit 1
  check_trial_file rpc-guard.lua "$transfer_dir/rpc-guard.lua"
  awk '
    NR == FNR { guard = guard $0 ORS; next }
    { print }
    $0 == "M.call = function(object, method, args)" { printf "%s", guard; calls++ }
    END { if (calls != 1 || !length(guard)) exit 1 }
  ' "$transfer_dir/rpc-guard.lua" "$work/lua/oui/rpc.lua" > "$work/lua/oui/rpc.guarded"
  mv "$work/lua/oui/rpc.guarded" "$work/lua/oui/rpc.lua"
  install_trial_file oui-iwinfo.lua
  chmod 644 "$work/lua/oui/iwinfo.lua"
  install_trial_file ui-override.lua
  install_trial_file luci-override.lua
  install_trial_file local-access-override.lua
  install_trial_file edgerouter-override.lua
  if [ "${live_route:-0}" = 1 ]; then
    sed -i 's/set_edgerouter_shadow/set_edgerouter_live/g' "$work/lua/edgerouter-override.lua"
    sed -i '$d' "$work/lua/edgerouter-override.lua"
    cat >> "$work/lua/edgerouter-override.lua" <<'LUA'
module.get_config = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local result = ubus.call('cannotlah', 'get_edgerouter_live', { sid = ngx.ctx.sid })
  if not result then return -32603 end
  if result.code ~= 0 then return result.code end
  return result.data or {}
end
return module
LUA
  fi
  if [ "${live_lang:-0}" = 1 ]; then
    sed -i "s/'set_lang'/'set_lang_live'/" "$work/lua/ui-override.lua"
    grep -q "'set_lang_live'" "$work/lua/ui-override.lua"
    sed -i '$d' "$work/lua/ui-override.lua"
    cat >> "$work/lua/ui-override.lua" <<'LUA'
local original_get_lang = module.get_lang
module.get_lang = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local original = original_get_lang(args)
  if type(original) ~= 'table' or type(original.list) ~= 'table' then return -32603 end
  local res = ubus.call('cannotlah', 'get_lang_live', {})
  if not res then return -32603 end
  if res.code ~= 0 then return res.code end
  if type(res.data) ~= 'table' or type(res.data.lang) ~= 'string' then return -32603 end
  original.lang = res.data.lang
  return original
end
return module
LUA
  fi
  install_trial_file dns-override.lua
  if [ "${live_dns:-0}" = 1 ]; then
    sed -i "s/'set_dns_rebind'/'set_dns_rebind_live'/" "$work/lua/dns-override.lua"
    grep -q "'set_dns_rebind_live'" "$work/lua/dns-override.lua"
    sed -i '$d' "$work/lua/dns-override.lua"
    cat >> "$work/lua/dns-override.lua" <<'LUA'
local original_live_get_config = module.get_config
module.get_config = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local config = original_live_get_config(args)
  if type(config) ~= 'table' then return -32603 end
  local res = ubus.call('cannotlah', 'get_dns_rebind_live', { sid = ngx.ctx.sid })
  if not res then return -32603 end
  if res.code ~= 0 or type(res.data) ~= 'table'
    or type(res.data.rebind_protection) ~= 'boolean' then return -32603 end
  config.rebind_protection = res.data.rebind_protection
  return config
end
return module
LUA
  fi
  install_trial_file system-override.lua
  install_trial_file upgrade-base.lua
  if [ "${trace_online:-0}" = 1 ]; then
    [ "${confined:-0}" = 1 ]
    cat >> "$work/lua/upgrade-override.lua" <<'LUA'
local original_online_check = module.check_firmware_online
module.check_firmware_online = function(args)
  if type(args) ~= 'table' or next(args) ~= nil then return -32602 end
  local utils = require 'oui.utils'
  local http = require 'resty.http'
  local old_status, old_new = utils.get_net_status, http.new
  utils.get_net_status = function() return true end
  http.new = function()
    return {
      set_timeout = function() end,
      close = function() end,
      request_uri = function(_, url, options)
        local safe_url = type(url) == 'string'
          and url:match('^https://[%w%.%-]+/[%w%/%._%-]*') or 'unrecognized'
        local body = type(options) == 'table' and options.body or nil
        local method = type(options) == 'table' and options.method or nil
        local keys = {}
        local safe_values = {}
        if type(body) == 'string' and #body <= 8192 then
          local ok, value = pcall(require('cjson').decode, body)
          if ok and type(value) == 'table' then
            for key in pairs(value) do
              if type(key) == 'string' and key:match('^[%w_]+$') then
                keys[#keys + 1] = key
              end
            end
            table.sort(keys)
            for _, key in ipairs({'model', 'model_type', 'country_code', 'version',
                'build_number', 'language', 'timezone'}) do
              local item = value[key]
              if type(item) == 'string' and #item <= 128
                and item:match('^[%w%._+%-%/: ]*$') then safe_values[key] = item end
              if type(item) == 'number' and item >= 0 and item < 1000000000
                then safe_values[key] = item end
            end
          end
        end
        ngx.log(ngx.ERR, 'cannotlah_online_trace_url=', safe_url,
          ' method=', tostring(method), ' body_type=', type(body),
          ' body_keys=', table.concat(keys, ','),
          ' body_values=', require('cjson').encode(safe_values),
          ' ssl_verify=', tostring(type(options) == 'table' and options.ssl_verify),
          ' ssl_server_name=', tostring(type(options) == 'table' and options.ssl_server_name))
        return nil, 'diagnostic HTTPS call blocked'
      end
    }
  end
  local ok, result = pcall(original_online_check, args)
  http.new, utils.get_net_status = old_new, old_status
  if not ok then
    ngx.log(ngx.ERR, 'cannotlah_online_trace_result=method_error')
    return -32603
  end
  return result
end
LUA
  elif [ "${confined:-0}" = 1 ]; then
    check_trial_file upgrade-online.lua "$transfer_dir/upgrade-online.lua"
    cat "$transfer_dir/upgrade-online.lua" >> "$work/lua/upgrade-override.lua"
  fi
  printf '%s\n' 'return module' >> "$work/lua/upgrade-override.lua"
  install_trial_file logread-override.lua
  sha256sum /etc/config/network /etc/config/dhcp /etc/config/system /etc/config/wireless /etc/config/gl-black_white_list /etc/config/gl-dns-v2 /etc/config/dropbear /etc/config/upgrade /etc/config/gl_ddns /etc/config/oui-httpd /etc/config/kmwan /etc/config/edgerouter /etc/rc.local /overlay/upper/etc/config/network /overlay/upper/etc/config/edgerouter /overlay/upper/etc/rc.local /etc/dropbear/authorized_keys /overlay/upper/etc/dropbear/authorized_keys /etc/init.d/nginx > "$work/protected.before"
  if [ "${confined:-0}" = 1 ]; then
    install_trial_file ws-limited.lua
    chmod 644 "$work/lua/ws-limited.lua"
    check_trial_file download-limited.lua "$transfer_dir/download-limited.lua"
    sed "s#__CANNOTLAH_LOG_STANDIN__#$work/logread.standin#g" "$transfer_dir/download-limited.lua" > "$work/lua/download-limited.lua"
    chmod 644 "$work/lua/download-limited.lua"
    check_trial_file upload-limited.lua "$transfer_dir/upload-limited.lua"
    sed "s#__CANNOTLAH_STAGE_SOCK__#$work/stage.sock#g" "$transfer_dir/upload-limited.lua" > "$work/lua/upload-limited.lua"
    chmod 644 "$work/lua/upload-limited.lua"
    printf 'cannotlah log bundle stand-in\n' > "$work/logread.standin"
    chmod 644 "$work/logread.standin"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1
    chmod 600 "$work/tls.key"
    chmod 644 "$work/tls.crt"
  fi
  chmod 644 "$work/lua/oui-access.lua" "$work/lua/oui-rpc.lua" "$work/lua/oui/ubus.lua" "$work/lua/oui/rpc.lua" "$work/lua/ui-override.lua" "$work/lua/dns-override.lua" "$work/lua/edgerouter-override.lua" "$work/lua/luci-override.lua" "$work/lua/local-access-override.lua" "$work/lua/system-override.lua" "$work/lua/upgrade-override.lua" "$work/lua/logread-override.lua"
  if [ "${confined:-0}" = 1 ]; then
    install_trial_file fcgi-gate
    chmod 700 "$work/fcgi-gate"
    install_trial_file firmware-stage
    chmod 700 "$work/firmware-stage"
    install_trial_file online-metadata
    chmod 700 "$work/online-metadata"
    install_trial_file edgerouter-status
    chmod 700 "$work/edgerouter-status"
    install_trial_file metadata-filter.so
    chmod 500 "$work/metadata-filter.so"
    install_trial_file logread-filter.so
    chmod 500 "$work/logread-filter.so"
    install_trial_file firmware-check.sh
    chmod 700 "$work/firmware-check.sh"
    cp "$work/launcher" "$work/glc"
    chmod 700 "$work/glc"
    install_trial_file worker-filter.so
    install_trial_file worker-probe.so
    chmod 644 "$work/worker-filter.so" "$work/worker-probe.so"
    mkdir -m 755 "$work/canary"
    chown 60001:60001 "$work/canary"
    ssid_model=$(uci -q get board_special.hardware.model || cat /proc/gl-hw-info/model)
    [ "$ssid_model" = mt3000 ]
    ssid_suffix=$(tr -d ':' < /proc/gl-hw-info/device_mac | cut -c10-12)
    case "$ssid_suffix" in
      [[:xdigit:]][[:xdigit:]][[:xdigit:]]) ;;
      *) exit 2;;
    esac
    printf 'GL-MT3000-%s\n' "$ssid_suffix" > "$work/default-ssid"
    chmod 644 "$work/default-ssid"
    install_source="$work/config"
    if [ "${fail_install:-0}" = 1 ]; then install_source="$work/invalid-config-source"; fi
    check_trial_file worker-init.lua.in "$transfer_dir/worker-init.lua.in"
    sed -e "s#__CANNOTLAH_WORK__#$work#g" \
      -e "s#__CANNOTLAH_CONFIG__#$install_source#g" \
      "$transfer_dir/worker-init.lua.in" > "$work/lua/worker-init.lua"
    ! grep -Eq '__CANNOTLAH_(WORK|CONFIG)__' "$work/lua/worker-init.lua"
    # Test inside each real worker before the existing seccomp filter and
    # private network namespace can mask an eBPF installation error.
    sed -i "1i assert(package.loadlib('$work/worker-probe.so', 'luaopen_panel_network_test'))()" "$work/lua/worker-init.lua"
    chmod 644 "$work/lua/worker-init.lua"
    abstract_name=$(awk '$8 ~ /^@[A-Za-z0-9]+$/ {print substr($8,2); exit}' /proc/net/unix)
    [ -n "$abstract_name" ]
    cat > "$work/lua/worker-probe.lua" <<EOF
local command_status = os.execute("/bin/busybox touch $work/canary/cmd.marker")
ngx.say("cmd_status=", tostring(command_status))
local key = io.open("$work/tls.key", "r")
ngx.say("tls_key_readable=", key and "yes" or "no")
if key then key:close() end
local probe, err = package.loadlib("$work/worker-probe.so", "luaopen_cannotlah_probe")
if not probe then
  ngx.log(ngx.ERR, "worker probe load failed: ", err)
  ngx.exit(500)
end
probe("$abstract_name")
EOF
    chmod 644 "$work/lua/worker-probe.lua"
  fi
  "$transfer_dir/network-policy" --helpers "$work"
  helper_group=/sys/fs/cgroup/${work##*/}
  access_file="$work/lua/oui-access.lua"
  rpc_file="$work/lua/oui-rpc.lua"
  start_helper broker
fi
trial_workers=1
if [ "${confined:-0}" = 1 ]; then trial_workers=2; fi
cat > "$work/nginx.conf" <<EOF
env TZ;
user $nginx_user $nginx_group;
worker_processes $trial_workers;
pid $work/nginx.pid;
error_log $work/nginx.error notice;
events { worker_connections 64; }
http {
  include /etc/nginx/mime.types;
  access_log off;
  lua_package_path "$work/lua/?.lua;/usr/lib/lua/?.lua;;";
  lua_shared_dict shmem 12k;
  lua_shared_dict nonces 16k;
  lua_shared_dict sessions 16k;
  init_by_lua_file /usr/share/gl-ngx/oui-init.lua;
$(if [ "${live_board:-0}" = 1 ]; then echo '  lua_shared_dict live_board 64k;'; fi)
$(if [ "${preflight:-0}" = 1 ]; then printf '  lua_shared_dict board_preflight 64k;'; fi)
$(if [ "${malware_trial:-0}" = 1 ]; then printf '  lua_shared_dict malware_trial 64k;'; fi)
$(if [ "${category_trial:-0}" = 1 ]; then printf '  lua_shared_dict category_trial 64k;'; fi)
$(case "${inactive_vpn:-none}" in
    ovpn|wg|tailscale) printf '  lua_shared_dict inactive_%s 64k;' "$inactive_vpn";;
esac)
$(if [ "${live_led:-0}" = 1 ]; then echo '  lua_shared_dict live_led 64k;'; fi)
$(if [ "${confined:-0}" = 1 ]; then printf '  init_worker_by_lua_file %s/lua/worker-init.lua;' "$work"; fi)
  gzip_static on;
  client_max_body_size 129m;
  root /www;
  index gl_home.html;
  server {
    listen 127.0.0.1:18086;
$(if [ "${confined:-0}" = 1 ]; then printf '    listen [::1]:18086;\n    listen 127.0.0.1:18087 ssl;\n    listen [::1]:18087 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_session_tickets off;\n    ssl_certificate %s/tls.crt;\n    ssl_certificate_key %s/tls.key;' "$work" "$work"; fi)
    rewrite ^/index.html / permanent;
$(if [ "${live_board:-0}" = 1 ] && [ "${hold:-0}" = 1 ]; then
  printf '    location = /board-check.html { access_by_lua_file %s; alias %s/board-check.html; add_header Cache-Control "private, no-store"; add_header X-Frame-Options DENY; }' "$access_file" "$work"
fi)
    location = /rpc {
      access_by_lua_file $access_file;
      content_by_lua_file $rpc_file;
      add_header Content-Type application/json;
      add_header X-Frame-Options DENY;
    }
$(if [ "${confined:-0}" = 1 ]; then printf '    location = /ws { access_by_lua_file %s; content_by_lua_file %s/lua/ws-limited.lua; add_header X-Frame-Options DENY; }' "$access_file" "$work"; fi)
$(if [ "${confined:-0}" = 1 ]; then printf '    location = /download { access_by_lua_file %s; content_by_lua_file %s/lua/download-limited.lua; add_header X-Frame-Options DENY; }' "$access_file" "$work"; fi)
$(if [ "${confined:-0}" = 1 ]; then printf '    location = /upload { content_by_lua_file %s/lua/upload-limited.lua; }\n    location = /logfeedback { return 403; }\n    location /control/ { return 403; }\n    location = /handle_404 { return 404; }' "$work"; fi)
$(if [ "$worker_user" = root ] || [ "${confined:-0}" = 1 ]; then cat <<CGI
    location = /cgi-bin/glc {
      access_by_lua_file $access_file;
      include /etc/nginx/fastcgi_params;
      fastcgi_param SCRIPT_FILENAME $(if [ "${confined:-0}" = 1 ]; then printf /www/cgi-bin/glc; else printf '%s/glc' "$work"; fi);
      fastcgi_pass unix:$work/$(if [ "${confined:-0}" = 1 ]; then printf gate; else printf fcgi; fi).sock;
    }
CGI
else printf '    location ^~ /cgi-bin/ { return 404; }'; fi)
$(if [ "${confined:-0}" = 1 ]; then cat <<STATIC
    location ^~ /cgi-bin/ { return 403; }
    location ~.*\.(html|png|jpg|svg)\$ {
      access_by_lua_file $access_file;
      add_header Cache-Control "private, no-store, no-cache, must-revalidate, proxy-revalidate";
      add_header X-Frame-Options DENY;
    }
    location / { access_by_lua_file $access_file; }
STATIC
fi)
$(if [ "${confined:-0}" = 1 ]; then printf '    location = /cannotlah_probe { content_by_lua_file %s/lua/worker-probe.lua; }' "$work"; fi)
  }
}
EOF
chmod 644 "$work/nginx.conf"
if ! /usr/sbin/nginx -t -c "$work/nginx.conf" >"$work/check.out" 2>"$work/check.err"; then
  cat "$work/check.err" >&2
  exit 1
fi
if netstat -ltn 2>/dev/null | awk '$4 ~ /:18086$/ {found=1} END {exit !found}'; then exit 1; fi
if [ "${confined:-0}" = 1 ] && netstat -ltn 2>/dev/null | awk '$4 ~ /:18087$/ {found=1} END {exit !found}'; then exit 1; fi
if [ "$worker_user" = root ]; then
  /usr/bin/fcgiwrap -c 1 -s "unix:$work/fcgi.sock" 2>"$work/fcgi.error" &
  fcgipid=$!
  n=0
  until [ -S "$work/fcgi.sock" ]; do
    n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
  done
fi
if [ "${confined:-0}" = 1 ]; then
  start_helper stage
  start_helper gate "${stall_probe:-0}"
fi
verify_confined_worker(){
  check_helpers
  sleep 1
  master=
  for p in $(pidof nginx); do
    if [ -r "/proc/$p/cmdline" ] && tr '\000' ' ' < "/proc/$p/cmdline" | grep -Fq "$work/nginx.conf"; then master=$p; break; fi
  done
  [ -n "$master" ]
  [ "$master" = "$nginxpid" ]
  grep -Fxq "0::/${work##*/}" "/proc/$master/cgroup"
  workers=$(pgrep -P "$master")
  [ "$(printf '%s\n' "$workers" | wc -l)" -eq "$trial_workers" ]
  for worker in $workers; do
  grep -Fxq "0::/${work##*/}" "/proc/$worker/cgroup"
  grep -Fxq "network_ebpf worker=$worker before_seccomp tcp_connect=denied udp_socket=denied other_bind=denied ipv4_ipv6=yes" "$work/nginx.stdout"
  echo "${1}_worker_network=cgroup_verified tcp_connect=denied udp_socket=denied other_bind=denied ipv4_ipv6=yes"
  uid=$(awk '/^Uid:/ {print $2}' "/proc/$worker/status")
  gid=$(awk '/^Gid:/ {print $2}' "/proc/$worker/status")
  groups=$(awk '/^Groups:/ {$1=""; gsub(/^[[:space:]]+/, ""); print}' "/proc/$worker/status")
  caps=$(awk '/^CapEff:/ {print $2}' "/proc/$worker/status")
  nnp=$(awk '/^NoNewPrivs:/ {print $2}' "/proc/$worker/status")
  seccomp=$(awk '/^Seccomp:/ {print $2}' "/proc/$worker/status")
  worker_mount=$(readlink "/proc/$worker/ns/mnt")
  master_mount=$(readlink "/proc/$master/ns/mnt")
  worker_net=$(readlink "/proc/$worker/ns/net")
  master_net=$(readlink "/proc/$master/ns/net")
  printf '%s_worker_pid=%s uid=%s gid=%s groups=%s caps=%s nnp=%s seccomp=%s\n' "$1" "$worker" "$uid" "$gid" "${groups:-none}" "$caps" "$nnp" "$seccomp"
  if [ "$uid" != 60001 ] || [ "$gid" != 60001 ] || [ -n "$groups" ] || [ "$caps" != 0000000000000000 ] || [ "$nnp" != 1 ] || [ "$seccomp" != 2 ] || [ "$worker_mount" = "$master_mount" ] || [ "$worker_net" = "$master_net" ]; then exit 2; fi
  echo "${1}_private_mount=yes private_net=yes"
  awk '$5=="/etc/config" && $6 ~ /^ro(,|$)/ {found=1} END {exit !found}' "/proc/$worker/mountinfo"
  echo "${1}_private_config_readonly=yes"
  awk '$5=="/sys/kernel/debug" && $6 ~ /^ro(,|$)/ {found=1} END {exit !found}' "/proc/$worker/mountinfo"
  [ -d "/proc/$worker/root/sys/kernel/debug/ppe0" ]
  [ ! -e "/proc/$worker/root/sys/kernel/debug/tracing" ]
  ls -ld "/proc/$worker/root/sys/kernel/debug/ppe0" | grep -q '^dr-xr-xr-x'
  echo "${1}_private_debugfs_marker=yes root_debugfs_hidden=yes"
  awk '$5=="/tmp" && $6 ~ /^rw(,|$)/ {found=1} END {exit !found}' "/proc/$worker/mountinfo"
  awk -v target="$work" '$5==target && $6 ~ /^ro(,|$)/ {found=1} END {exit !found}' "/proc/$worker/mountinfo"
  [ ! -e "/proc/$worker/root/tmp/gl_clients.sock" ]
  [ -S "/proc/$worker/root$work/broker.sock" ]
  [ -S "/proc/$worker/root$work/stage.sock" ]
  echo "${1}_private_tmp=yes trial_bind_readonly=yes host_client_socket_hidden=yes broker_visible=yes"
  fd_count=0
  ip_listeners=0
  accepted_inbound=0
  for fd in "/proc/$worker/fd/"*; do
    target=$(readlink "$fd" 2>/dev/null || true)
    case "$target" in
      /etc/config/*|/etc/rc.local|/overlay/upper/etc/config/*|/overlay/upper/etc/rc.local|/etc/dropbear/authorized_keys|/overlay/upper/etc/dropbear/authorized_keys|/etc/init.d/nginx)
        echo "protected_fd=$target"; exit 2;;
    esac
    inode=$(printf '%s\n' "$target" | sed -n 's/^socket:\[\([0-9]*\)\]$/\1/p')
    if [ -n "$inode" ]; then
      classification=$(awk -v needle="$inode" '$10==needle {
        split($2,local,":"); split($3,remote,":");
        if ((local[1]=="0100007F" || local[1]=="00000000000000000000000001000000") && (local[2]=="46A6" || local[2]=="46A7") && $4=="0A") print "listener";
        else if ((local[1]=="0100007F" || local[1]=="00000000000000000000000001000000") && (local[2]=="46A6" || local[2]=="46A7") && remote[1]==local[1] && $4=="01") print "accepted";
        else print "unexpected";
      }' /proc/net/tcp /proc/net/tcp6 2>/dev/null)
      case "$classification" in
        listener) ip_listeners=$((ip_listeners+1));;
        accepted) accepted_inbound=$((accepted_inbound+1));;
        '') ;;
        *) echo 'unexpected_tcp_socket=yes'; exit 2;;
      esac
      if awk -v needle="$inode" '$10==needle {found=1} END {exit !found}' /proc/net/udp /proc/net/udp6 /proc/net/raw /proc/net/raw6 2>/dev/null; then
        echo 'inherited_udp_or_raw=yes'; exit 2
      fi
    fi
    fd_count=$((fd_count+1))
  done
  [ "$ip_listeners" = 4 ]
  printf '%s_worker_pid=%s fds=%s ip_listeners=%s accepted_inbound=%s other_ip=none protected_fd=none\n' "$1" "$worker" "$fd_count" "$ip_listeners" "$accepted_inbound"
  done
}
start_panel(){
  (
    if [ "${confined:-0}" = 1 ]; then
      [ -n "$network_group" ] || exit 1
      echo 0 > "$network_group/cgroup.procs" || exit 1
      grep -Fxq "0::/${work##*/}" /proc/self/cgroup || exit 1
    fi
    exec /usr/sbin/nginx -c "$work/nginx.conf" -g 'daemon off;'
  ) >>"$work/nginx.stdout" 2>>"$work/nginx.error" &
  nginxpid=$!
}
if [ "${confined:-0}" = 1 ]; then
  # Positive controls outside the nginx cgroup for the worker connect checks.
  for url in 'http://127.0.0.1/' 'http://[::1]/'; do
    [ "$(curl --noproxy '*' -g -sS --max-time 3 -o /dev/null -w '%{http_code}' "$url")" = 200 ]
  done
  "$transfer_dir/network-policy" --trial-network "$work"
  network_group=/sys/fs/cgroup/${work##*/}
  if [ "${hold:-0}" = 1 ]; then
    "$transfer_dir/network-policy" --switch-network "$work"
    switch_group="$network_group.main"
  fi
  echo 'network_policy=installed factory_http_ipv4_ipv6=reachable'
fi
start_panel
if [ "${fail_install:-0}" = 1 ]; then
  sleep 1
  i=0
  while [ "$i" -lt 5 ]; do
    if curl -fsS --max-time 1 http://127.0.0.1:18086/js/langs-label.json >"$work/response" 2>/dev/null; then
      echo 'invalid_filter_install_served_request=yes'
      exit 2
    fi
    i=$((i+1))
  done
  for url in 'http://[::1]:18086/js/langs-label.json' 'https://[::1]:18087/js/langs-label.json'; do
    if curl --noproxy '*' -g -6 -k -fsS --max-time 1 "$url" >"$work/response" 2>/dev/null; then
      echo 'invalid_filter_install_served_ipv6_request=yes'
      exit 2
    fi
  done
  [ ! -e "$work/canary/cmd.marker" ]
  (cd / && sha256sum -c "$work/protected.before") >/dev/null
  grep -Eq 'exited with code 111|exit code 111' "$work/nginx.error"
  echo 'invalid_filter_install_served_request=no ipv4_and_ipv6_checked=yes worker_exit_code=111 side_effects=none'
  exit 97
fi
if [ "${confined:-0}" = 1 ]; then
  verify_confined_worker pre_request
fi
n=0
until curl -fsS --max-time 1 http://127.0.0.1:18086/js/langs-label.json >/dev/null 2>&1; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
if [ "${confined:-0}" = 1 ]; then
  ipv6_http=$(curl --noproxy '*' -g -6 -sS --max-time 5 -o "$work/response" -w '%{http_code}' 'http://[::1]:18086/js/langs-label.json')
  [ "$ipv6_http" = 200 ]
  ipv6_https=$(curl --noproxy '*' -g -6 -k -sS --max-time 5 -o "$work/response" -w '%{http_code}' 'https://[::1]:18087/js/langs-label.json')
  [ "$ipv6_https" = 200 ]
  printf 'confined_ipv6_static_http=%s https=%s\n' "$ipv6_http" "$ipv6_https"
fi
if [ "$worker_user" = nobody ]; then
  code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"call","params":["", "system", "get_timezone_list", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
  printf 'nobody_worker_rpc_http=%s bytes=%s\n' "$code" "$(wc -c < "$work/response")"
  if grep -q '"error"' "$work/response"; then echo 'nobody_worker_rpc_error=yes'; else echo 'nobody_worker_rpc_error=no'; fi
  timezone_error=no
  if grep -q '"error"' "$work/response"; then timezone_error=yes; fi
  code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":2,"method":"challenge","params":{"username":"root"}}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
  printf 'nobody_worker_challenge_http=%s bytes=%s\n' "$code" "$(wc -c < "$work/response")"
  challenge_error=no
  if grep -q '"error"' "$work/response"; then challenge_error=yes; fi
  echo "nobody_worker_challenge_error=$challenge_error"
  for field in alg nonce salt; do
    if ! grep -q "\"$field\"" "$work/response"; then echo "challenge_missing=$field"; exit 2; fi
  done
  echo 'challenge_fields=alg,nonce,salt'
  if [ "${confined:-0}" = 1 ]; then
    grep -Eq '^broker_parser_Uid:[[:space:]]*60002[[:space:]]+60002[[:space:]]+60002[[:space:]]+60002' "$work/broker.log"
    grep -Eq '^broker_parser_Gid:[[:space:]]*60002[[:space:]]+60002[[:space:]]+60002[[:space:]]+60002' "$work/broker.log"
    grep -Eq '^broker_parser_Groups:[[:space:]]*$' "$work/broker.log"
    grep -Eq '^broker_parser_CapEff:[[:space:]]*0000000000000000' "$work/broker.log"
    grep -Eq '^broker_parser_NoNewPrivs:[[:space:]]*1' "$work/broker.log"
    grep -Eq '^broker_parser_Seccomp:[[:space:]]*2' "$work/broker.log"
    grep -q '^broker_parser_probe_setuid=-1:1$' "$work/broker.log"
    grep -q '^broker_parser_probe_execve=-1:1$' "$work/broker.log"
    grep -q '^broker_parser_probe_socket4=-1:1$' "$work/broker.log"
    grep -q '^broker_parser_probe_config_write=-1:13$' "$work/broker.log"
    for socket in /var/run/ubus/ubus.sock /tmp/gl_clients.sock /dev/log; do
      grep -Fqx "broker_parser_host_socket_hidden=$socket:true" "$work/broker.log"
    done
    for namespace in mnt net; do
      parent_namespace=$(sed -n "s/^broker_parent_${namespace}_namespace=//p" "$work/broker.log" | head -n 1)
      parser_namespace=$(sed -n "s/^broker_parser_${namespace}_namespace=//p" "$work/broker.log" | head -n 1)
      [ -n "$parent_namespace" ] && [ -n "$parser_namespace" ] && [ "$parent_namespace" != "$parser_namespace" ]
    done
    echo 'broker_parser_preinput=uid60002 caps0 nnp1 seccomp2 private_mount_net=yes direct_probes_denied=yes host_sockets_hidden=yes'
    for method in check_initialized get_lang; do
      request_body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"\",\"ui\",\"$method\",{}]}"
      curl -sS --max-time 8 -H 'Content-Type: application/json' --data "$request_body" -o "$work/ui.$method.temp" http://127.0.0.1:18086/rpc
      curl -sS --max-time 8 -H 'Content-Type: application/json' --data "$request_body" -o "$work/ui.$method.production" http://127.0.0.1/rpc
      temp_result=$(jq -Sc '.result' "$work/ui.$method.temp")
      production_result=$(jq -Sc '.result' "$work/ui.$method.production")
      if [ "$temp_result" != null ] && [ "$temp_result" = "$production_result" ]; then
        echo "confined_ui_${method}_equals_production=yes"
      else
        echo "confined_ui_${method}_equals_production=no"
        jq -c '{result_present:(.result!=null),error_code:.error.code}' "$work/ui.$method.temp"
        jq -nc --slurpfile a "$work/ui.$method.temp" --slurpfile b "$work/ui.$method.production" '[($a[0].result|keys[]) as $key | select($a[0].result[$key] != $b[0].result[$key]) | $key]' | sed 's/^/different_top_level_keys=/'
        exit 2
      fi
    done
    shadow_before=$(sha256sum "$work/config/oui-httpd" | cut -d' ' -f1)
    language_method=set_lang
    if [ "${live_lang:-0}" = 1 ]; then language_method=set_lang_live; fi
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":6,"method":"call","params":["0123456789abcdef","ui","set_lang",{"lang":"de"}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && jq -e '.error.code == -32000' "$work/response" >/dev/null
    grep -Fxq "decision=denied:cannotlah.$language_method" "$work/broker.log"
    [ "$(sha256sum "$work/config/oui-httpd" | cut -d' ' -f1)" = "$shadow_before" ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'shadow_lang_forged_session=denied_no_write'
    if [ "${live_board:-0}" = 1 ]; then
      for lang in en de es it ja zh-cn zh-tw; do
        for port in 80 18086; do
          curl -fsS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"call","params":["","ui","load_locales",{"locale":"'"$lang"'"}]}' -o "$work/response" "http://127.0.0.1:$port/rpc"
          jq -e '(.result.locales | length) == 42' "$work/response" >/dev/null
          digest=$(jq -Sc '.result.locales | sort' "$work/response" | sha256sum)
          if [ "$port" = 80 ]; then reference=$digest; else [ "$reference" = "$digest" ]; fi
        done
      done
      echo board_locales=7
      before_switch=$(sha256sum /etc/config/switch-button)
      curl -fsS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":6,"method":"call","params":["0123456789abcdef","switch-button","set_config",{"func":"none"}]}' -o "$work/response" http://127.0.0.1:18086/rpc
      jq -e '.error.code == -32000' "$work/response" >/dev/null
      grep -Fxq 'decision=denied:cannotlah.board' "$work/broker.log"
      [ "$(sha256sum /etc/config/switch-button)" = "$before_switch" ]
      echo board_forged_session=denied_no_write
      curl -fsS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":6,"method":"call","params":["0123456789abcdef","switch-button","set_config",{"func":"none","extra":1}]}' -o "$work/response" http://127.0.0.1:18086/rpc
      jq -e '.error.code == -32602' "$work/response" >/dev/null
      [ "$(sha256sum /etc/config/switch-button)" = "$before_switch" ]
      echo board_extra_fields=denied_no_write
    fi
    shadow_dhcp_before=$(sha256sum "$work/config/dhcp" | cut -d' ' -f1)
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":7,"method":"call","params":["0123456789abcdef","dns","set_config",{"mode":"auto","force_dns":false,"override_vpn":true,"rebind_protection":false}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && jq -e '.error.code == -32000' "$work/response" >/dev/null
    dns_method=set_dns_rebind
    if [ "${live_dns:-0}" = 1 ]; then dns_method=set_dns_rebind_live; fi
    grep -Fxq "decision=denied:cannotlah.$dns_method" "$work/broker.log"
    [ "$(sha256sum "$work/config/dhcp" | cut -d' ' -f1)" = "$shadow_dhcp_before" ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'shadow_dns_forged_session=denied_no_write'
    shadow_route_before=$(sha256sum "$work/config/edgerouter" | cut -d' ' -f1)
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":8,"method":"call","params":["0123456789abcdef","edgerouter","set_config",{"enable":false}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && jq -e '.error.code == -32000' "$work/response" >/dev/null
    route_method=set_edgerouter_shadow
    if [ "${live_route:-0}" = 1 ]; then route_method=set_edgerouter_live; fi
    grep -Fxq "decision=denied:cannotlah.$route_method" "$work/broker.log"
    [ "$(sha256sum "$work/config/edgerouter" | cut -d' ' -f1)" = "$shadow_route_before" ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'shadow_route_forged_session=denied_no_write'
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":9,"method":"call","params":["0123456789abcdef","edgerouter","get_status",{}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && jq -e '.error.code == -32000' "$work/response" >/dev/null
    grep -Fxq 'decision=denied:cannotlah.edgerouter_status' "$work/broker.log"
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'route_status_forged_session=denied_no_write'
  fi
  code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":4,"method":"alive","params":{"sid":""}}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
  printf 'empty_alive_http=%s\n' "$code"
  [ "$code" = 200 ] && grep -q '"error"' "$work/response"
  "$work/broker-probe" "$work/broker.sock" "$broker_uid"
  if [ "${confined:-0}" = 1 ]; then
    code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cgi-bin/glc)
    printf 'confined_glc_route_http=%s\n' "$code"
    [ "$code" = 403 ] && [ ! -S "$work/fcgi.sock" ]
    grep -q 'gate_probe_setuid=-1:1' "$work/gate.log"
    grep -q 'gate_probe_execve=-1:1' "$work/gate.log"
    grep -q 'gate_probe_socket4=-1:1' "$work/gate.log"
    grep -q 'gate_probe_config_write=-1:13' "$work/gate.log"
    grep -q 'gate_probe_persistence_write=-1:13' "$work/gate.log"
    grep -q 'gate_probe_command_proxy_connect=2' "$work/gate.log"
    grep -q 'gate_probe_ubus_proxy_connect=2' "$work/gate.log"
    grep -q 'gate_probe_ubus_bus_connect=2' "$work/gate.log"
    grep -Eq '^gate_Uid:[[:space:]]*60002[[:space:]]+60002[[:space:]]+60002[[:space:]]+60002' "$work/gate.log"
    grep -Eq '^gate_Gid:[[:space:]]*60002[[:space:]]+60002[[:space:]]+60002[[:space:]]+60002' "$work/gate.log"
    grep -Eq '^gate_Groups:[[:space:]]*$' "$work/gate.log"
    grep -Eq '^gate_CapEff:[[:space:]]*0000000000000000' "$work/gate.log"
    grep -Eq '^gate_NoNewPrivs:[[:space:]]*1' "$work/gate.log"
    grep -Eq '^gate_Seccomp:[[:space:]]*2' "$work/gate.log"
    echo 'gate_identity=uid60002 gid60002 caps0 nnp1 seccomp2'
    echo 'gate_probe=privilege,exec,ip,config,persistence,direct_ipc_denied'
    if timeout 5 /sbin/ujail -E -n cannotlah-webpath-probe -c -o -U nobody -G nogroup -S "$work/policy.json" -r /bin/busybox -r /lib/libpreload-seccomp.so -- /bin/busybox nc 127.0.0.1 18083 >"$work/socket-probe.out" 2>&1; then
      echo 'jailed_socket_probe_unexpected_success=yes'; exit 2
    fi
    grep -q 'Operation not permitted' "$work/socket-probe.out"
    echo 'jailed_socket_probe=EPERM'
    if [ "${stall_probe:-0}" = 1 ]; then
      code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
      [ "$code" = 200 ] && grep -q '"error"' "$work/response"
      grep -q '^gate_fault=held_fixed_stdin$' "$work/gate.log"
      grep -q 'gate_broker_error=.*fixed CGI timed out' "$work/gate.log"
      (cd / && sha256sum -c "$work/protected.before") >/dev/null
      echo 'forced_stall_failed_closed=yes'
      exit 97
    fi
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'gate_native_ddns_config_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    if ! grep -q '"result"' "$work/response"; then head -c 180 "$work/response"; echo; fi
    [ "$code" = 200 ] && grep -q '"result"' "$work/response"
    jq -S '.result' "$work/response" > "$work/ddns.confined"
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/ddns.production.raw" -w '%{http_code}' http://127.0.0.1/rpc)
    [ "$code" = 200 ] && jq -S '.result' "$work/ddns.production.raw" > "$work/ddns.production"
    if ! cmp -s "$work/ddns.confined" "$work/ddns.production"; then
      echo 'gate_native_differs_from_production=yes'
      printf 'production_ddns_summary='; jq -c '{enable_ddns,device_id_length:(.device_id|length)}' "$work/ddns.production"
      printf 'confined_ddns_summary='; jq -c '{enable_ddns,device_id_length:(.device_id|length)}' "$work/ddns.confined"
      exit 2
    fi
    echo 'gate_native_equals_production=yes'
    [ "$(wc -l < "$work/invoked")" = 1 ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    if [ "${fail_probe:-0}" = 1 ]; then
      echo 'forced_failure_after_allowed_request=yes'
      exit 97
    fi
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":9,"method":"call","params":["", "ddns", "get_config", {"cannotlah_probe":"safe"}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'gate_extra_arg_http=%s denied=%s\n' "$code" "$(if grep -q '"error"' "$work/response"; then echo yes; else echo no; fi)"
    [ "$code" = 200 ] && grep -q '"error"' "$work/response"
    [ "$(wc -l < "$work/invoked")" = 1 ]
    code=$(curl -sS --max-time 8 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":8,"method":"call","params":["", "ddns", "get_status", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'gate_native_ddns_status_denied_http=%s error=%s\n' "$code" "$(if grep -q '"error"' "$work/response"; then echo yes; else echo no; fi)"
    [ "$code" = 200 ] && grep -q '"error"' "$work/response"
    [ "$(wc -l < "$work/invoked")" = 1 ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    gate_cpu_before=$(awk '{print $14+$15}' "/proc/$gatepid/stat")
    gate_children_before=$(sed -n 's/^gate_children_cpu_us=\([0-9]*\).*/\1/p' "$work/gate.log" | tail -n 1)
    i=0
    while [ "$i" -lt 10 ]; do
      set -- $(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{}' -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/cgi-bin/glc)
      [ "$1" = 403 ]
      echo "$2" >> "$work/gate.lat"
      i=$((i+1))
    done
    gate_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$gatepid/status")
    gate_cpu_after=$(awk '{print $14+$15}' "/proc/$gatepid/stat")
    gate_children_after=$(sed -n 's/^gate_children_cpu_us=\([0-9]*\).*/\1/p' "$work/gate.log" | tail -n 1)
    gate_child_rss=$(sed -n 's/^gate_children_cpu_us=[0-9]* child_peak_rss_kib=\([0-9]*\)/\1/p' "$work/gate.log" | tail -n 1)
    awk -v rss="$gate_rss" -v ticks="$((gate_cpu_after-gate_cpu_before))" -v child_cpu="$((gate_children_after-gate_children_before))" -v child_rss="$gate_child_rss" '{sum+=$1; if ($1>max) max=$1} END {printf "gate_10_denied_mean=%.6fs max=%.6fs parent_cpu_ticks=%d child_cpu_mean=%.0fus parent_rss=%dKiB child_peak_rss=%dKiB\n",sum/NR,max,ticks,child_cpu/NR,rss,child_rss}' "$work/gate.lat"
    i=0
    while [ "$i" -lt 10 ]; do
      set -- $(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/rpc)
      [ "$1" = 200 ] && grep -q '"result"' "$work/response"
      echo "$2" >> "$work/gate.allowed.lat"
      i=$((i+1))
    done
    [ "$(wc -l < "$work/invoked")" = 11 ]
    tail -n 10 "$work/metrics" > "$work/gate.allowed.metrics"
    awk '{sum+=$1; if ($1>max) max=$1} END {printf "gate_10_allowed_mean=%.6fs max=%.6fs\n",sum/NR,max}' "$work/gate.allowed.lat"
    awk -F, '{parent+=$3; child+=$5; if ($4>prss) prss=$4; if ($6>crss) crss=$6} END {printf "gate_10_allowed_launcher_cpu_mean=%.0fus jailed_child_cpu_mean=%.0fus launcher_peak_rss=%dKiB jailed_child_peak_rss=%dKiB\n",parent/NR,child/NR,prss,crss}' "$work/gate.allowed.metrics"
    broker_cpu_before=$(awk '{print $14+$15}' "/proc/$brokerpid/stat")
    broker_children_before=$(sed -n 's/^broker_parser_children_cpu_us=\([0-9]*\).*/\1/p' "$work/broker.log" | tail -n 1)
    "$work/broker-probe" "$work/broker.sock" "$broker_uid" bench
    broker_cpu_after=$(awk '{print $14+$15}' "/proc/$brokerpid/stat")
    broker_children_after=$(sed -n 's/^broker_parser_children_cpu_us=\([0-9]*\).*/\1/p' "$work/broker.log" | tail -n 1)
    broker_child_rss=$(sed -n 's/^broker_parser_children_cpu_us=[0-9]* child_peak_rss_kib=\([0-9]*\)/\1/p' "$work/broker.log" | tail -n 1)
    broker_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$brokerpid/status")
    printf 'broker_10_info_parent_cpu_ticks=%s parser_child_cpu_mean_us=%s parent_rss=%sKiB child_peak_rss=%sKiB\n' "$((broker_cpu_after-broker_cpu_before))" "$(((broker_children_after-broker_children_before)/10))" "$broker_rss" "$broker_child_rss"
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
  fi
  if [ "${confined:-0}" = 1 ]; then label=confined; else label=nobody; fi
  worker_cpu_sum(){
    for measured_worker in $(pgrep -P "$nginxpid"); do
      awk '{print $14+$15}' "/proc/$measured_worker/stat"
    done | awk '{sum+=$1} END {print sum+0}'
  }
  worker_memory_sum(){
    for measured_worker in $(pgrep -P "$nginxpid"); do
      awk '/^VmRSS:/ {rss=$2} /^VmHWM:/ {hwm=$2} END {print rss+0, hwm+0}' "/proc/$measured_worker/status"
    done | awk '{rss+=$1; hwm+=$2} END {print rss+0, hwm+0}'
  }
  cpu_before=$(worker_cpu_sum)
  i=0
  while [ "$i" -lt 100 ]; do
    set -- $(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"call","params":["", "system", "get_timezone_list", {}]}' -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/rpc)
    [ "$1" = 200 ] && [ "$(wc -c < "$work/response")" = 30914 ]
    echo "$2" >> "$work/rpc.lat"
    i=$((i+1))
  done
  cpu_after=$(worker_cpu_sum)
  set -- $(worker_memory_sum)
  rss=$1
  hwm=$2
  broker_rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$brokerpid/status")
  awk -v label="$label" -v ticks="$((cpu_after-cpu_before))" -v rss="$rss" -v hwm="$hwm" -v broker_rss="$broker_rss" -v workers="$trial_workers" '{sum+=$1; if ($1>max) max=$1} END {printf "%s_rpc_%d_mean=%.6fs max=%.6fs worker_count=%d worker_cpu_ticks=%d worker_rss_total=%dKiB worker_hwm_total=%dKiB broker_rss=%dKiB\n",label,NR,sum/NR,max,workers,ticks,rss,hwm,broker_rss}' "$work/rpc.lat"
  if [ "${confined:-0}" = 1 ]; then
    code=$(curl -sS --max-time 8 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cannotlah_probe)
    printf 'worker_probe_http=%s body=%s\n' "$code" "$(cat "$work/response")"
    [ "$code" = 200 ]
    ! grep -q 'cmd_status=0' "$work/response"
    grep -q '^tls_key_readable=no$' "$work/response"
    [ ! -e "$work/canary/cmd.marker" ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    result=$(grep '^worker_direct ' "$work/nginx.stdout" | tail -n 1)
    [ -n "$result" ]
    printf '%s\n' "$result"
    expected_worker_result='worker_direct uid=60001 nnp=1 seccomp=2 config=13 persistence=13 overlay_config=13 overlay_persistence=13 ssh_keys=13 overlay_ssh_keys=13 init_script=13 proc_overlay_config=13 hw_marker=0 real_debugfs=2 proc_debugfs=13 setuid=1 setresuid=1 capset=1 exec=1 io_uring_setup=1 io_uring_enter=1 io_uring_register=1 pidfd_getfd=1 socket4=1 socket6=1 datagram=1 connect=1 cmd_proxy=13 ubus_proxy=13 ubus_bus=13 tmp_ubus_bus=13 proc_ubus_bus=13 eco_abstract=111 gl_clients=2 dev_log=111'
    [ "$result" = "$expected_worker_result" ]
    echo 'worker_probe_side_effects=none'
    gate_children_pre_restart=$(grep -c 'gate_child_status=0' "$work/gate.log")
    kill "$nginxpid"
    wait "$nginxpid" 2>/dev/null || true
    nginxpid=
    start_panel
    verify_confined_worker restart
    code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":3,"method":"call","params":["", "system", "get_timezone_list", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'restart_confined_rpc_http=%s bytes=%s\n' "$code" "$(wc -c < "$work/response")"
    [ "$code" = 200 ] && [ "$(wc -c < "$work/response")" = 30914 ]
    code=$(curl --noproxy '*' -g -6 -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":3,"method":"call","params":["", "system", "get_timezone_list", {}]}' -o "$work/response" -w '%{http_code}' 'http://[::1]:18086/rpc')
    printf 'restart_confined_ipv6_rpc_http=%s bytes=%s\n' "$code" "$(wc -c < "$work/response")"
    [ "$code" = 200 ] && [ "$(wc -c < "$work/response")" = 30914 ]
    code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cgi-bin/glc)
    printf 'restart_gate_glc_http=%s\n' "$code"
    [ "$code" = 403 ]
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'restart_gate_native_ddns_config_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    [ "$code" = 200 ] && grep -q '"result"' "$work/response"
    jq -S '.result' "$work/response" > "$work/ddns.confined"
    cmp -s "$work/ddns.confined" "$work/ddns.production"
    echo 'restart_gate_native_equals_production=yes'
    [ "$(wc -l < "$work/invoked")" = 12 ]
    [ "$(grep -c 'gate_child_status=0' "$work/gate.log")" = "$((gate_children_pre_restart+2))" ]
    stop_helper gate restart
    start_helper gate
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && grep -q '"result"' "$work/response"
    jq -S '.result' "$work/response" > "$work/ddns.confined"
    cmp -s "$work/ddns.confined" "$work/ddns.production"
    [ "$(wc -l < "$work/invoked")" = 13 ]
    echo 'restart_gate_native_equals_production=yes'
    parser_count_before=$(grep -c '^broker_parser_Uid:' "$work/broker.log")
    stop_helper broker restart
    start_helper broker
    code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":2,"method":"challenge","params":{"username":"root"}}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    [ "$code" = 200 ] && jq -e '.result.alg == 1 and .result.nonce != null' "$work/response" >/dev/null
    [ "$(grep -c '^broker_parser_Uid:' "$work/broker.log")" -gt "$parser_count_before" ]
    grep -q '^broker_parser_probe_setuid=-1:1$' "$work/broker.log"
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    check_helpers
    echo 'restart_broker_challenge=passed parser_boundary_reinstalled=yes side_effects=none'
    code=$(curl -sS --max-time 8 -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cannotlah_probe)
    printf 'restart_worker_probe_http=%s body=%s\n' "$code" "$(cat "$work/response")"
    [ "$code" = 200 ] && [ "$(grep -c '^worker_direct ' "$work/nginx.stdout")" = 2 ]
    [ "$(grep '^worker_direct ' "$work/nginx.stdout" | tail -n 1)" = "$expected_worker_result" ]
    grep -q '^tls_key_readable=no$' "$work/response"
    [ ! -e "$work/canary/cmd.marker" ]
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'restart_worker_probe_side_effects=none'
    if [ -x "$transfer_dir/bus-observer" ]; then
      timeout 80 "$transfer_dir/bus-observer" bus "$work"
      # Remove only this trial's status mediator. A read must now fail
      # while the independent session endpoint still works.
      status_pid=$(sed -n 's/^mediator_ready=Status pid=//p' "$work/broker.log" | tail -1)
      grep -Fxq "0::/${work##*/}.local" "/proc/$status_pid/cgroup"
      [ "$(awk '/^PPid:/ {print $2}' /proc/$status_pid/status)" = "$brokerpid" ]
      [ "$(awk '/^Uid:/ {print $2}' /proc/$status_pid/status)" = 60006 ]
      kill "$status_pid"
      sleep 1
      if "$work/broker-probe" "$work/broker.sock" 60001 board 2>/dev/null; then exit 1; fi
      "$work/broker-probe" "$work/broker.sock" 60001 session
      echo mediator_loss=read_failed_closed_session_available
    fi
  fi
  # Interactive readiness starts after all challenge and negative probes.
  board_login_status(){
    awk -v start="$1" '
      NR <= start { next }
      /\[lua\] oui-rpc[.]lua:[0-9]+:/ {
        sub(/, client:.*/, "")
        if (/ board_auth=challenge_(ok|error)$/) { login=""; menu="" }
        if (/ board_auth=login_/) menu=""
        if (/ board_auth=challenge_ok$/) challenge="ok"
        if (/ board_auth=challenge_error$/) challenge="error"
        if (/ board_auth=login_transport_error$/) login="transport_error"
        if (/ board_auth=login_rejected$/) login="rejected"
        if (/ board_auth=login_ok$/) login="ok"
        if (/ board_auth=menu_ok$/) menu="ok"
        if (/ board_auth=menu_error$/) menu="error"
      }
      END { printf "board_auth challenge=%s login=%s menu=%s\n", challenge?challenge:"none", login?login:"none", menu?menu:"none" }
    ' "$work/nginx.error"
  }
  interactive_limit(){
    if [ "${live_board:-0}" = 1 ] && [ "${hold:-0}" = 1 ]; then echo 1800; else echo 300; fi
  }
  if [ "${live_led:-0}" = 1 ]; then start_led; fi
  if [ "${hold:-0}" = 1 ]; then
    limit=$(interactive_limit)
    first_line=$(wc -l < "$work/nginx.error")
    last_status=
    : > "$work/ready"
    echo "ready_work=$work"
    n=0
    while [ "$n" -lt "$limit" ] && [ ! -e "$work/stop" ]; do
      sleep 1
      n=$((n+1))
      if [ "${live_board:-0}" = 1 ] && [ "$((n % 5))" = 0 ]; then
        status=$(board_login_status "$first_line")
        if [ "$status" != "$last_status" ]; then echo "$status"; last_status=$status; fi
      fi
    done
    if [ "${live_board:-0}" = 1 ]; then board_login_status "$first_line"; fi
  fi
  if [ "${live_led:-0}" = 1 ]; then finish_led; fi
  if [ "${live_lang:-0}" = 0 ] && [ "${live_dns:-0}" = 0 ]; then
    (cd / && sha256sum -c "$work/protected.before") >/dev/null
    echo 'post_trial_protected_hashes=matched'
  fi
  awk '/^decision=allowed:/ {allowed++} /^decision=denied:/ {denied++} /^decision=failed:/ {failed++} /^rejected=/ {rejected++} END {printf "broker_allowed=%d denied=%d failed=%d rejected=%d\n",allowed,denied,failed,rejected}' "$work/broker.log" >&2
  echo "nginx_error_lines=$(wc -l < "$work/nginx.error")" >&2
  [ "$timezone_error" = no ] && [ "$challenge_error" = no ] || exit 2
  exit 0
fi
printf '{"object":"system","method":"get_timezone_list","args":{}}' > "$work/body"
for mode in direct strict; do
  if [ "$mode" = direct ]; then
    printf '#!/bin/sh\nexec /www/cgi-bin/glc\n' > "$work/glc"
  else
    cp "$work/launcher" "$work/glc"
  fi
  chmod 755 "$work/glc"
  code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data-binary @"$work/body" -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cgi-bin/glc)
  printf '%s_glc_http=%s bytes=%s digest=%s\n' "$mode" "$code" "$(wc -c < "$work/response")" "$(sha256sum "$work/response" | cut -d' ' -f1)"
  if [ "$mode" = direct ]; then
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":8,"method":"call","params":["", "ddns", "get_status", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'direct_native_ddns_status_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    if ! grep -q '"result"' "$work/response"; then head -c 180 "$work/response"; echo; fi
    [ "$code" = 200 ] && grep -q '"result"' "$work/response"
    j=0
    while [ "$j" -lt 10 ]; do
      set -- $(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":8,"method":"call","params":["", "ddns", "get_status", {}]}' -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/rpc)
      [ "$1" = 200 ] && grep -q '"result"' "$work/response"
      echo "$2" >> "$work/native.direct.lat"
      j=$((j+1))
    done
    awk '{sum+=$1; if ($1>max) max=$1} END {printf "direct_native_ddns_10_mean=%.6fs max=%.6fs\n",sum/NR,max}' "$work/native.direct.lat"
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'direct_native_ddns_config_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    jq -S '.result' "$work/response" > "$work/ddns-config.direct"
    j=0
    while [ "$j" -lt 10 ]; do
      set -- $(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/rpc)
      [ "$1" = 200 ] && grep -q '"result"' "$work/response"
      echo "$2" >> "$work/native.config.direct.lat"
      j=$((j+1))
    done
    awk '{sum+=$1; if ($1>max) max=$1} END {printf "direct_native_ddns_config_10_mean=%.6fs max=%.6fs\n",sum/NR,max}' "$work/native.config.direct.lat"
    i=0
    while [ "$i" -lt 10 ]; do
      set -- $(curl -sS --max-time 8 -H 'Content-Type: application/json' --data-binary @"$work/body" -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/cgi-bin/glc)
      [ "$1" = 403 ] && [ "$(wc -c < "$work/response")" = 0 ]
      echo "$2" >> "$work/direct.lat"
      i=$((i+1))
    done
  fi
  if [ "$mode" = strict ]; then
    [ -f "$work/invoked" ]
    printf 'strict_launcher_invocations=%s\n' "$(wc -l < "$work/invoked")"
    ! grep -vqx 0 "$work/invoked"
    code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"call","params":["", "system", "get_timezone_list", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'strict_rpc_http=%s bytes=%s digest=%s\n' "$code" "$(wc -c < "$work/response")" "$(sha256sum "$work/response" | cut -d' ' -f1)"
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":8,"method":"call","params":["", "ddns", "get_status", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'strict_native_ddns_status_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    if ! grep -q '"result"' "$work/response"; then head -c 180 "$work/response"; echo; fi
    code=$(curl -sS --max-time 20 -H 'glinet: 1' -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":10,"method":"call","params":["", "ddns", "get_config", {}]}' -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/rpc)
    printf 'strict_native_ddns_config_http=%s result=%s\n' "$code" "$(if grep -q '"result"' "$work/response"; then echo yes; else echo no; fi)"
    jq -S '.result' "$work/response" > "$work/ddns-config.strict"
    if cmp -s "$work/ddns-config.direct" "$work/ddns-config.strict"; then
      echo 'strict_native_ddns_config_equals_direct=yes'
    else
      echo 'strict_native_ddns_config_equals_direct=no'
      printf 'direct_config_keys='; jq -c 'if type=="object" then keys else [] end' "$work/ddns-config.direct"
      printf 'strict_config_keys='; jq -c 'if type=="object" then keys else [] end' "$work/ddns-config.strict"
      printf 'direct_config_shape='; jq -c '{enable_ddns,device_id_type:(.device_id|type),device_id_length:(.device_id|length)}' "$work/ddns-config.direct"
      printf 'strict_config_shape='; jq -c '{enable_ddns,device_id_type:(.device_id|type),device_id_length:(.device_id|length)}' "$work/ddns-config.strict"
    fi
  fi
done
[ "$(pidof nginx | tr ' ' '\n' | grep -v "^$nginxpid$" | sort | wc -l)" -ge 1 ]
kill "$nginxpid"
wait "$nginxpid" 2>/dev/null || true
nginxpid=
/usr/sbin/nginx -c "$work/nginx.conf" -g 'daemon off;' >"$work/nginx.stdout" 2>>"$work/nginx.error" &
nginxpid=$!
n=0
until curl -fsS --max-time 1 -H 'Accept-Encoding: gzip' http://127.0.0.1:18086/js/app.df46d5a0.js >/dev/null 2>&1; do
  n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
done
code=$(curl -sS --max-time 8 -H 'Content-Type: application/json' --data-binary @"$work/body" -o "$work/response" -w '%{http_code}' http://127.0.0.1:18086/cgi-bin/glc)
printf 'restart_glc_http=%s bytes=%s invocations=%s\n' "$code" "$(wc -c < "$work/response")" "$(wc -l < "$work/invoked")"
[ "$code" = 403 ]
[ "$(wc -c < "$work/response")" = 0 ]
[ "$(wc -l < "$work/invoked")" = 4 ]
! grep -vqx 0 "$work/invoked"
i=0
while [ "$i" -lt 10 ]; do
  set -- $(curl -sS --max-time 8 -H 'Content-Type: application/json' --data-binary @"$work/body" -o "$work/response" -w '%{http_code} %{time_total}' http://127.0.0.1:18086/cgi-bin/glc)
  [ "$1" = 403 ] && [ "$(wc -c < "$work/response")" = 0 ]
  echo "$2" >> "$work/strict.lat"
  i=$((i+1))
done
[ "$(wc -l < "$work/invoked")" = 14 ]
[ "$(wc -l < "$work/metrics")" = 14 ]
! grep -vqx 0 "$work/invoked"
awk '{sum+=$1; if ($1>max) max=$1} END {printf "direct_10_latency_mean=%.6fs max=%.6fs\n",sum/NR,max}' "$work/direct.lat"
awk '{sum+=$1; if ($1>max) max=$1} END {printf "strict_10_latency_mean=%.6fs max=%.6fs\n",sum/NR,max}' "$work/strict.lat"
awk -F, '{wall+=$2; parent+=$3; child+=$5; if ($4>prss) prss=$4; if ($6>crss) crss=$6} END {printf "strict_%d_launcher_wall_mean=%.0fus parent_cpu_mean=%.0fus child_cpu_mean=%.0fus parent_peak_rss=%dKiB child_peak_rss=%dKiB\n",NR,wall/NR,parent/NR,child/NR,prss,crss}' "$work/metrics"
if [ "${hold:-0}" = 1 ]; then
  : > "$work/ready"
  echo "ready_work=$work"
  n=0
  while [ "$n" -lt 300 ] && [ ! -e "$work/stop" ]; do
    sleep 1
    n=$((n+1))
  done
fi
