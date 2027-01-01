#!/bin/sh
# Run only on the verified GL-MT3000 with a staged pinned bundle.
set -eu
root=/usr/lib/cannotlah/factory-upload
guard=/etc/init.d/cannotlah-factory-upload-recovery
route=/etc/nginx/conf.d/gl.conf
feedback=/etc/nginx/gl-conf.d/log_feedback.conf
lua=/usr/lib/lua
ready=/var/lock/cannotlah-factory-upload-ready
runtime_log=/var/log/nginx
runtime_lib=/var/lib/nginx

digest() { sha256sum "$1" | cut -d' ' -f1; }
factory() {
    grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
    [ "$(cat /etc/glversion)" = 4.9.0-op24 ]
    [ "$(digest /usr/share/gl-ngx/oui-upload.lua)" = 8b5f16c176947a95db5843b21be38df1bc72e6d93b1bbc26399d2c6cbcfeaaf3 ]
    [ "$(digest /usr/share/gl-ngx/oui-log-feedback.lua)" = ce5777e689cd1f286f1af1a6fa20aa88b5688899c487006f21c1ae8c61bf80a9 ]
}
copy_atomic() {
    source=$1 target=$2
    temp=$(mktemp "$target.cannotlah-upload.XXXXXX")
    cp "$source" "$temp"
    chmod 644 "$temp"
    mv "$temp" "$target"
}
original() {
    [ "$(digest "$route")" = d1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615 ]
    [ "$(digest "$feedback")" = cc92dcc67d6cdc0a547ad188d02084bf3a0f3cb5b09b4682c8a08c41b62356fd ]
}
restore() {
    [ -f "$root/original-gl.conf" ] && [ -f "$root/original-log_feedback.conf" ]
    copy_atomic "$root/original-gl.conf" "$route"
    copy_atomic "$root/original-log_feedback.conf" "$feedback"
    mkdir -p "$runtime_log" "$runtime_lib"
    nginx -t
    if pidof nginx >/dev/null 2>&1; then
        nginx -s reload
    fi
    # Keep the wrappers until reset: workers from before reload may still
    # finish requests through their cached guarded route.
    echo restored > "$root/state"
    rm -f "$ready"
    "$guard" disable || :
    echo restored
}
case "${1:-}" in
    install)
        stage=${2:?staged bundle required}
        factory
        [ ! -e "$root" ] && [ ! -e "$guard" ]
        original
        (cd "$stage" && sha256sum -c SHA256SUMS >/dev/null)
        [ "$(digest "$stage/manage.sh")" = "$(digest "$0")" ]
        mkdir -m 700 -p "$root"
        cp "$route" "$root/original-gl.conf"
        cp "$feedback" "$root/original-log_feedback.conf"
        cp "$stage/manage.sh" "$root/manage.sh"
        cp "$stage/guard.init" "$guard"
        digest "$stage/etc/nginx/conf.d/gl.conf" > "$root/guarded-gl.sha256"
        digest "$stage/etc/nginx/gl-conf.d/log_feedback.conf" > "$root/guarded-feedback.sha256"
        for name in factory-upload-guard factory-upload factory-logfeedback; do
            digest "$stage/usr/lib/lua/$name.lua" > "$root/$name.sha256"
        done
        chmod 700 "$root/manage.sh" "$guard"
        echo pending > "$root/state"
        "$guard" enable
        "$guard" start
        count=0
        until [ -e "$ready" ]; do
            count=$((count + 1))
            [ "$count" -le 10 ] || { restore; exit 1; }
            sleep 1
        done
        copy_atomic "$stage/usr/lib/lua/factory-upload-guard.lua" "$lua/factory-upload-guard.lua"
        copy_atomic "$stage/usr/lib/lua/factory-upload.lua" "$lua/factory-upload.lua"
        copy_atomic "$stage/usr/lib/lua/factory-logfeedback.lua" "$lua/factory-logfeedback.lua"
        copy_atomic "$stage/etc/nginx/conf.d/gl.conf" "$route"
        copy_atomic "$stage/etc/nginx/gl-conf.d/log_feedback.conf" "$feedback"
        nginx -t && nginx -s reload || { restore; exit 1; }
        echo pending
        ;;
    guard)
        touch "$ready"
        count=0
        while [ "$(cat "$root/state" 2>/dev/null)" = pending ] && [ "$count" -lt 240 ]; do
            count=$((count + 1))
            sleep 1
        done
        if [ "$(cat "$root/state" 2>/dev/null)" = pending ]; then restore; fi
        ;;
    commit)
        [ "$(cat "$root/state")" = pending ]
        [ -e "$ready" ]
        factory
        nginx -t
        [ "$(digest "$route")" = "$(cat "$root/guarded-gl.sha256")" ]
        [ "$(digest "$feedback")" = "$(cat "$root/guarded-feedback.sha256")" ]
        for name in factory-upload-guard factory-upload factory-logfeedback; do
            [ "$(digest "$lua/$name.lua")" = "$(cat "$root/$name.sha256")" ]
        done
        echo committed > "$root/state"
        rm -f "$ready"
        echo committed
        ;;
    rollback)
        case "$(cat "$root/state" 2>/dev/null)" in pending|committed) restore ;; *) exit 1 ;; esac
        ;;
    status)
        cat "$root/state" 2>/dev/null || echo absent
        ;;
    *) exit 2 ;;
esac
