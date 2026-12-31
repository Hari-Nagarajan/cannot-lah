#!/bin/sh
# Invoked over pinned SSH, or independently by procd for pending installs.
set -eu
root=/usr/lib/cannotlah
bin=$root/web-boot-v1
init=/etc/init.d/nginx
guard=/etc/init.d/cannotlah-guard
link=/etc/rc.d/S79cannotlah-guard
luci=/etc/init.d/uhttpd
factory=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340
action=$1
boot=$(cat /proc/sys/kernel/random/boot_id)
[ "$(id -u)" = 0 ]
[ "$(cat /tmp/sysinfo/board_name)" = glinet,mt3000-snand ]
[ "$(cat /proc/gl-hw-info/model)" = mt3000 ]
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ -f "$init" ]
[ ! -L "$init" ]
[ ! -L "$root" ]

digest() { sha256sum "$1" | awk '{print $1}'; }
pinned() {
    [ -f "$1" ]
    [ ! -L "$1" ]
    printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null
}
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
state() { cat "$root/state"; }
write_record() {
    [ ! -L "$1" ]
    [ ! -e "$1" ] || [ -f "$1" ]
    record=$(mktemp "$1.XXXXXX")
    printf '%s\n' "$2" > "$record"
    mv -f "$record" "$1"
}
transition() {
    write_record "$root/state" "$1"
    sync
}
lock() {
    # All writers, including the timeout guard, serialize the decision here.
    [ ! -L /var/lock/cannotlah-deploy.lock ]
    exec 9>>/var/lock/cannotlah-deploy.lock
    flock -x 9
}
factory_running() {
    ubus -S call service list '{"name":"nginx"}' |
        jq -e '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]' >/dev/null
}
web() {
    [ "$(curl -fsS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ] &&
    [ "$(curl -kfsS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ]
}
network() {
    ip route get "$source_ip" | awk -v ip="$router" '{
        for (i=1; i<=NF; i++) if ($i=="dev" && $(i+1)=="br-lan" && $(i+2)=="src" && $(i+3)==ip) ok=1
    } END {exit !ok}'
    nslookup GL-MT3000.lan 127.0.0.1 | awk -v ip="$router" '$1=="Address:" && $2==ip {ok=1} END {exit !ok}'
    [ "$(free -k | awk '/^Mem:/ {print $7}')" -ge 16384 ]
}
luci_state() {
    pinned "$luci" f87e3c58bf1eb78a6eb52643ef974ba6f2eddbfa103b5acb333bb77d53c534b9
    ports=$(netstat -ltn)
    if "$luci" enabled; then
        [ "$(readlink /etc/rc.d/S50uhttpd)" = ../init.d/uhttpd ]
        ubus -S call service list '{"name":"uhttpd"}' | jq -e '.uhttpd.instances.instance1.running == true' >/dev/null
        for port in 8080 8443; do echo "$ports" | grep -Eq ":${port}[[:space:]]"; done
        echo enabled
    else
        absent /etc/rc.d/S50uhttpd
        if echo "$ports" | grep -Eq ':(8080|8443)[[:space:]]'; then exit 1; fi
        echo disabled
    fi
}
preflight() {
    absent "$root"
    absent "$guard"
    absent "$link"
    pinned "$init" "$factory"
    "$init" enabled
    factory_running
    web
    network
    luci_state >/dev/null
    [ "$(df -k /overlay | awk 'NR==2 {print $4}')" -ge 60000 ]
    [ "$(free -k | awk '/^Mem:/ {print $7}')" -ge 65536 ]
    for tool in flock timeout tar sha256sum mktemp pidof; do command -v "$tool" >/dev/null; done
}
owned() {
    [ -d "$root" ]
    [ "$(LC_ALL=C ls -ldn "$root" | awk '{print $1 ":" $3 ":" $4}')" = drwxr-xr-x:0:0 ]
    [ -f "$root/state" ]
    [ ! -L "$root/state" ]
    [ "$(cat "$root/owner")" = cannotlah-panel-v1 ]
    (cd "$root" && sha256sum -c original.sha256 >/dev/null)
    case "$(cat "$root/luci")" in enabled|disabled) ;; *) exit 1 ;; esac
    [ -z "$transaction" ] || [ "$(cat "$root/transaction")" = "$transaction" ]
    pinned "$root/factory-nginx.init" "$factory"
}
verify_package() {
    (cd "$root" && sha256sum -c checksums >/dev/null)
    "$bin/boot-verify" "$bin" "$(cat "$root/manifest-pin")" >/dev/null
}
guard_ready() {
    [ "$(readlink "$link")" = ../init.d/cannotlah-guard ]
    pinned "$guard" "$(digest "$root/guard.init")"
    [ "$(cat /var/lock/cannotlah-deploy-ready)" = "$(cat "$root/transaction"):$boot" ]
    [ "$(cut -d. -f1 /proc/uptime)" -lt "$(cat /var/lock/cannotlah-deploy-deadline)" ]
    ubus -S call service list '{"name":"cannotlah-guard"}' |
        jq -e '."cannotlah-guard".instances | any(.[]; .running == true)' >/dev/null
}
confined() {
    verify_package
    pinned "$init" "$(digest "$root/candidate")"
    "$init" enabled
    current_luci=$(luci_state)
    [ "$current_luci" = disabled ]
    ubus -S call service list '{"name":"nginx"}' |
        jq -e --arg bin "$bin" --arg pin "$(cat "$root/manifest-pin")" \
        '.nginx.instances.instance1 | .running == true and .command == [($bin+"/boot-runner"),$bin,$pin]' >/dev/null
    # The supervisor continuously checks parentage, cgroups and namespaces.
    # Independently read both workers' kernel credentials and filter state.
    count=0
    for pid in $(pidof nginx); do
        grep -q '^nginx: worker process' "/proc/$pid/cmdline" || continue
        awk '/^Uid:/ && $2==60001 && $3==60001 {u=1}
             /^CapEff:/ && $2=="0000000000000000" {c=1}
             /^NoNewPrivs:/ && $2==1 {n=1}
             /^Seccomp:/ && $2==2 {s=1}
             END {exit !(u && c && n && s)}' "/proc/$pid/status"
        grep -q '^0::/cannotlah-webpath\.' "/proc/$pid/cgroup"
        count=$((count+1))
    done
    [ "$count" = 2 ]
    web
    network
    if [ "$(state)" = pending ]; then
        sha256sum -c "$root/config.sha256" >/dev/null
    fi
}
replace_init() {
    tmp=$(mktemp /etc/init.d/.cannotlah.XXXXXX)
    cp "$1" "$tmp"
    chmod 755 "$tmp"
    pinned "$tmp" "$2"
    mv -f "$tmp" "$3"
}
restored() {
    pinned "$init" "$factory"
    "$init" enabled
    factory_running
    web
    previous=$(luci_state)
    [ "$previous" = "$(cat "$root/luci")" ]
}
restore() {
    # Never execute installed helpers to recover a damaged package.
    case "$(state)" in pending|committed|restoring|restored) ;; *) exit 1 ;; esac
    current=$(digest "$init")
    [ "$current" = "$factory" ] || [ "$current" = "$(cat "$root/candidate-pin")" ]
    transition restoring
    if [ "$current" != "$factory" ]; then
        replace_init "$root/factory-nginx.init" "$factory" "$init"
        sync
    fi
    if ! factory_running; then
        timeout 20 "$init" stop 9>&- || :
        timeout 20 "$init" start 9>&-
    fi
    if [ "$(cat "$root/luci")" = enabled ]; then
        pinned "$luci" f87e3c58bf1eb78a6eb52643ef974ba6f2eddbfa103b5acb333bb77d53c534b9
        if ! "$luci" enabled; then "$luci" enable 9>&-; fi
        if ! ubus -S call service list '{"name":"uhttpd"}' | jq -e '.uhttpd.instances.instance1.running == true' >/dev/null; then
            "$luci" start 9>&-
        fi
    fi
    n=0
    until factory_running && web; do
        n=$((n+1)); [ "$n" -lt 15 ]; sleep 1
    done
    restored
    transition restored
}
watch() {
    transaction=$(cat "$root/transaction")
    owned
    # Use uptime so NTP adjustments cannot extend the deadline.
    deadline=$(($(cut -d. -f1 /proc/uptime) + 240))
    write_record /var/lock/cannotlah-deploy-deadline "$deadline"
    write_record /var/lock/cannotlah-deploy-ready "$transaction:$boot"
    while [ "$(state)" = pending ] && [ "$(cut -d. -f1 /proc/uptime)" -lt "$deadline" ]; do
        sleep 2
    done
    lock
    case "$(state)" in pending|restoring) restore ;; esac
    rm -f /var/lock/cannotlah-deploy-ready /var/lock/cannotlah-deploy-deadline
}
install() {
    preflight
    [ "$boot" = "$original" ]
    original_luci=$(luci_state)
    work=$(mktemp -d /usr/lib/.cannotlah.XXXXXX)
    trap 'rm -rf "$work"' EXIT
    timeout 60 cat > "$work/package.tar"
    pinned "$work/package.tar" "$archive_pin"
    tar -xf "$work/package.tar" -C "$work"
    staged=$work/usr/lib/cannotlah
    chmod 755 "$staged"
    [ "$(cat "$staged/transaction")" = "$transaction" ]
    (cd "$staged" && sha256sum -c checksums >/dev/null)
    pinned "$staged/factory-nginx.init" "$factory"
    digest "$staged/candidate" > "$staged/candidate-pin"
    echo cannotlah-panel-v1 > "$staged/owner"
    echo "$original_luci" > "$staged/luci"
    echo "$boot" > "$staged/original"
    (cd "$staged" && sha256sum owner transaction original luci candidate-pin > original.sha256)
    echo pending > "$staged/state"
    sha256sum /etc/config/network /etc/config/dhcp /etc/config/oui-httpd /etc/nginx/nginx.conf > "$staged/config.sha256"
    mv "$staged" "$root"
    verify_package
    runtime=/tmp/cannotlah-webpath.${work##*.}
    absent "$runtime"
    "$bin/boot-prepare" "$bin" "$(cat "$root/manifest-pin")" "$runtime" >/dev/null
    trap 'rm -rf "$work" "$runtime"' EXIT
    /usr/sbin/nginx -t -c "$runtime/nginx.conf" >/dev/null 2>&1
    replace_init "$root/guard.init" "$(digest "$root/guard.init")" "$guard"
    "$guard" enable 9>&-
    sync
    "$guard" start 9>&-
    n=0
    until [ "$(cat /var/lock/cannotlah-deploy-ready 2>/dev/null)" = "$transaction:$boot" ]; do
        n=$((n+1)); [ "$n" -lt 10 ]; sleep 1
    done
    guard_ready
    if [ "$original_luci" = enabled ]; then
        timeout 15 "$luci" disable 9>&-
        timeout 15 "$luci" stop 9>&-
    fi
    current_luci=$(luci_state)
    [ "$current_luci" = disabled ]
    guard_ready
    pinned "$init" "$factory"
    replace_init "$root/candidate" "$(cat "$root/candidate-pin")" "$init"
    sync
    echo armed
}
uninstall() {
    restored
    # Check ownership and file types before removing even the recovery hook.
    [ -d "$bin" ]
    [ ! -L "$bin" ]
    for file in "$root"/* "$root"/.[!.]* "$root"/..?*; do
        if absent "$file"; then continue; fi
        case "${file##*/}" in
            web-boot-v1) continue ;;
            owner|transaction|state|original|original.sha256|luci|candidate|candidate-pin|guard.init|manage.sh|checksums|manifest-pin|config.sha256|factory-nginx.init|rollback-nginx.sh) ;;
            *) exit 1 ;;
        esac
        [ -f "$file" ]
        [ ! -L "$file" ]
    done
    verify_package
    if ! absent "$guard"; then
        pinned "$guard" "$(digest "$root/guard.init")"
        "$guard" stop 9>&- || :
        if ! absent "$link"; then
            [ "$(readlink "$link")" = ../init.d/cannotlah-guard ]
            "$guard" disable 9>&-
        fi
        rm -f "$guard"
    fi
    absent "$link"
    rm -f /var/lock/cannotlah-deploy-ready /var/lock/cannotlah-deploy-deadline
    # The verifier checked the exact set of regular bundle files. Never
    # recursively delete the persistent installation tree.
    rm -f "$bin"/*
    rmdir "$bin"
    rm -f "$root"/*
    rmdir "$root"
    sync
    absent "$root"
    echo absent
}

if [ "$action" = guard ]; then watch; exit 0; fi
router=$2
source_ip=$3
transaction=${4:-}
case "$action" in
    preflight) preflight; echo "$boot"; exit 0 ;;
    factory) pinned "$init" "$factory"; cat "$init"; exit 0 ;;
    status|probe) ;;
    *) lock ;;
esac
if [ "$action" = install ]; then
    original=$5
    archive_pin=$6
    install
    exit 0
fi
if absent "$root"; then
    [ -z "$transaction" ]
    case "$action" in status|uninstall) absent "$guard"; absent "$link"; pinned "$init" "$factory"; echo absent; exit 0 ;; esac
fi
owned
case "$action" in
    reboot)
        [ "$(state)" = pending ]
        [ "$boot" = "$5" ]
        [ "$boot" = "$(cat "$root/original")" ]
        guard_ready
        pinned "$init" "$(cat "$root/candidate-pin")"
        sync
        /sbin/reboot 9>&- ;;
    probe|commit)
        [ "$(state)" = pending ]
        [ "$boot" != "$(cat "$root/original")" ]
        guard_ready
        confined
        if [ "$action" = commit ]; then
            [ "$boot" = "$5" ]
            guard_ready
            transition committed
            echo committed
        else
            echo "$boot"
        fi ;;
    rollback) restore; echo restored ;;
    uninstall) restore; uninstall ;;
    status)
        result=$(state)
        case "$result" in
            committed) confined ;;
            restored) restored ;;
            pending|restoring) ;;
            *) exit 1 ;;
        esac
        echo "$result" ;;
    *) exit 2 ;;
esac
