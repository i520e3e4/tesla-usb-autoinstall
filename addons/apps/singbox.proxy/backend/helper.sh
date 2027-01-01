#!/bin/bash
# Sing-Box Safe Split-Tunnel L4 Backend Helper v1.0.0
# Strict vehicle safety invariants:
#   1. NEVER creates a TUN interface or edits /etc/resolv.conf.
#   2. Default mode is local_only (127.0.0.1:7890) with ZERO iptables changes.
#   3. Optional chromium_whitelist mode ONLY redirects TCP 80/443 of verified non-root
#      Chromium sandbox UID(s) after bypassing UID 0 and all RFC1918/private/multicast ranges.
#      If no non-root Chromium UID can be verified, refuses to touch iptables.
#   4. Dead-man's-switch clears iptables immediately if sing-box stops or crashes.
# Bash 3.2.57 compatible, AppArmor usr.bin.jq pure-pipe clean.
set -uo pipefail
exec 6>&- 7>&- 8>&- 9>&- 2>/dev/null || true
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# Pure-pipe jq wrapper for Tesla OS AppArmor (`usr.bin.jq` pure-pipe confinement)
jq() {
    local args=() files=() filter_seen=0 has_null_in=0
    while [ $# -gt 0 ]; do
        if [ "$filter_seen" -eq 0 ]; then
            case "$1" in
                --arg|--argjson) args+=("$1" "${2:-}" "${3:-}"); shift 3 || break ;;
                --indent)        args+=("$1" "${2:-}"); shift 2 || break ;;
                --null-input)    has_null_in=1; args+=("$1"); shift ;;
                --) shift; if [ $# -gt 0 ]; then args+=("$1"); filter_seen=1; shift; fi; while [ $# -gt 0 ]; do files+=("$1"); shift; done; break ;;
                -?*) case "$1" in *n*) has_null_in=1 ;; esac; args+=("$1"); shift ;;
                *)   args+=("$1"); filter_seen=1; shift ;;
            esac
        else
            files+=("$1"); shift
        fi
    done
    local rc=0
    if [ "${#files[@]}" -gt 0 ]; then
        local f
        for f in "${files[@]}"; do
            if [ ! -r "$f" ]; then echo "jq: error: Could not open file $f" >&2; return 2; fi
        done
        if [ "${#files[@]}" -eq 1 ]; then
            if /bin/cat -- "${files[0]}" | /usr/bin/jq "${args[@]}" 9>&- | /bin/cat; then rc=0; else rc="${PIPESTATUS[1]:-1}"; if [ "$rc" -eq 0 ]; then rc=1; fi; fi
        else
            if { for f in "${files[@]}"; do /bin/cat -- "$f"; printf '\n'; done; } | /usr/bin/jq "${args[@]}" 9>&- | /bin/cat; then rc=0; else rc="${PIPESTATUS[1]:-1}"; if [ "$rc" -eq 0 ]; then rc=1; fi; fi
        fi
    elif [ "$has_null_in" -eq 1 ]; then
        if printf '' | /usr/bin/jq "${args[@]}" 9>&- | /bin/cat; then rc=0; else rc="${PIPESTATUS[1]:-1}"; if [ "$rc" -eq 0 ]; then rc=1; fi; fi
    else
        if /bin/cat | /usr/bin/jq "${args[@]}" 9>&- | /bin/cat; then rc=0; else rc="${PIPESTATUS[1]:-1}"; if [ "$rc" -eq 0 ]; then rc=1; fi; fi
    fi
    return "$rc"
}

DATA_DIR="/opt/games/var/WebApp.singbox.proxy"
STATE_FILE="$DATA_DIR/state.json"
SVC_DIR="/run/appstore/services/singbox.proxy"
SB_CFG="$SVC_DIR/singbox.json"
SB_PID="$SVC_DIR/sing-box.pid"
SB_LOG="$SVC_DIR/sing-box.log"
PROXY_ENV="$SVC_DIR/proxy.env"
LAN_PID="$SVC_DIR/lan-drop.pid"
LAN_INFO="$SVC_DIR/lan_drop.json"
RUNTIME_FILE="$SVC_DIR/runtime.json"
WAKE_FILE="$SVC_DIR/wake"
SB_FILE="/run/appstore/statusbar/singbox.proxy.json"
SW_FILE="/run/appstore/switches/singbox.proxy.json"

APP_BIN_DIR="/opt/games/usr/appstore/webapps/singbox.proxy/bin"
RUN_BIN_DIR="/run/appstore/bin"
RUN_SB_BIN="$RUN_BIN_DIR/sing-box"
RUN_CTL_BIN="$RUN_BIN_DIR/singbox-ctl"

MIXED_PORT=7890
REDIRECT_PORT=7892
LAN_PORT=18970
FW_CHAIN="SINGBOX_SAFE_OUT"

mkdir -p "$DATA_DIR" "$SVC_DIR" "$RUN_BIN_DIR" /run/appstore/statusbar /run/appstore/switches

stage_one_bin() {
    local name="$1" src="$APP_BIN_DIR/$1" dst="$RUN_BIN_DIR/$1"
    if [ -x "$dst" ] && [ -f "$src" ] && [ ! "$src" -nt "$dst" ]; then
        return 0
    fi
    if [ ! -f "$src" ]; then
        return 1
    fi
    local tmp="${dst}.stage.$$"
    if cp -f "$src" "$tmp" 2>/dev/null && chmod 755 "$tmp" 2>/dev/null && mv -f "$tmp" "$dst" 2>/dev/null; then
        return 0
    fi
    rm -f "$tmp" 2>/dev/null || true
    return 1
}

stage_bins() {
    stage_one_bin "singbox-ctl" || return 1
    stage_one_bin "sing-box" || return 1
    return 0
}

signal_wake() {
    date +%s > "$WAKE_FILE" 2>/dev/null || true
}

# Detect non-root Chromium sandbox UID(s) ONLY. Never returns UID 0.
detect_chromium_uids() {
    local uids="" u=""
    # 1. Inspect live chromium/webapp renderer/browser processes
    if command -v ps >/dev/null 2>&1; then
        for u in $(ps -eo uid=,comm= 2>/dev/null | awk '$1 >= 100 && ($2 ~ /chrom/ || $2 ~ /webapp/) {print $1}' | sort -u); do
            uids="${uids} ${u}"
        done
    fi
    # 2. Fallback to well-known Tesla Chromium sandbox accounts in /etc/passwd
    if [ -r /etc/passwd ]; then
        for u in $(awk -F: '$3 >= 100 && ($1 ~ /chrom/ || $1 ~ /browser/ || $1 ~ /webapp/) {print $3}' /etc/passwd | sort -u); do
            uids="${uids} ${u}"
        done
    fi
    printf '%s\n' "$uids" | tr ' ' '\n' | awk '/^[0-9]+$/ && $1 >= 100' | sort -u | tr '\n' ' ' | sed 's/ *$//'
}

# Always safe to call repeatedly: removes all Sing-Box nat OUTPUT rules completely.
clear_fw_rules() {
    if ! command -v iptables >/dev/null 2>&1; then
        return 0
    fi
    while iptables -w 2 -t nat -D OUTPUT -p tcp -j "$FW_CHAIN" 2>/dev/null; do :; done
    iptables -w 2 -t nat -F "$FW_CHAIN" 2>/dev/null || true
    iptables -w 2 -t nat -X "$FW_CHAIN" 2>/dev/null || true
}

clear_lan_fw_rules() {
    if ! command -v iptables >/dev/null 2>&1; then
        return 0
    fi
    while iptables -w 2 -D INPUT -p tcp --dport "$LAN_PORT" -j ACCEPT 2>/dev/null; do :; done
}

# Apply strictly scoped Chromium-only TCP 80/443 REDIRECT rules.
# Returns 0 if active, 1 if refused/unavailable (caller stays safely in local_only).
apply_chromium_fw_rules() {
    clear_fw_rules
    if ! command -v iptables >/dev/null 2>&1; then
        return 1
    fi
    local uids
    uids="$(detect_chromium_uids)"
    if [ -z "$uids" ]; then
        return 1
    fi

    iptables -w 2 -t nat -N "$FW_CHAIN" 2>/dev/null || iptables -w 2 -t nat -F "$FW_CHAIN" 2>/dev/null || return 1

    # 1. Root (UID 0) & system daemons NEVER enter proxy
    iptables -w 2 -t nat -A "$FW_CHAIN" -m owner --uid-owner 0 -j RETURN 2>/dev/null || { clear_fw_rules; return 1; }

    # 2. All private, loopback, link-local, CGNAT, multicast, broadcast subnets NEVER enter proxy
    local cidr
    for cidr in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        iptables -w 2 -t nat -A "$FW_CHAIN" -d "$cidr" -j RETURN 2>/dev/null || { clear_fw_rules; return 1; }
    done

    # 3. ONLY verified non-root Chromium sandbox UID(s), ONLY TCP 80 & 443 -> redirect inbound
    local uid attached=0
    for uid in $uids; do
        if iptables -w 2 -t nat -A "$FW_CHAIN" -p tcp -m owner --uid-owner "$uid" --dport 443 -j REDIRECT --to-ports "$REDIRECT_PORT" 2>/dev/null; then
            iptables -w 2 -t nat -A "$FW_CHAIN" -p tcp -m owner --uid-owner "$uid" --dport 80 -j REDIRECT --to-ports "$REDIRECT_PORT" 2>/dev/null || true
            attached=1
        fi
    done

    if [ "$attached" -eq 0 ]; then
        clear_fw_rules
        return 1
    fi

    iptables -w 2 -t nat -A OUTPUT -p tcp -j "$FW_CHAIN" 2>/dev/null || { clear_fw_rules; return 1; }
    return 0
}

is_fw_active() {
    command -v iptables >/dev/null 2>&1 && iptables -w 2 -t nat -C OUTPUT -p tcp -j "$FW_CHAIN" 2>/dev/null
}

write_proxy_env() {
    local tmp="${PROXY_ENV}.tmp.$$"
    cat > "$tmp" <<EOF
export http_proxy="http://127.0.0.1:${MIXED_PORT}"
export https_proxy="http://127.0.0.1:${MIXED_PORT}"
export HTTP_PROXY="http://127.0.0.1:${MIXED_PORT}"
export HTTPS_PROXY="http://127.0.0.1:${MIXED_PORT}"
export all_proxy="socks5h://127.0.0.1:${MIXED_PORT}"
export ALL_PROXY="socks5h://127.0.0.1:${MIXED_PORT}"
export NO_PROXY="127.0.0.1,localhost,*.tesla.com,*.tesla.cn,*.teslamotors.com,*.tesla.services,*.ts.la,*.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
export no_proxy="127.0.0.1,localhost,*.tesla.com,*.tesla.cn,*.teslamotors.com,*.tesla.services,*.ts.la,*.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
EOF
    mv -f "$tmp" "$PROXY_ENV"
}

clear_proxy_env() {
    rm -f "$PROXY_ENV" 2>/dev/null || true
}

is_singbox_running() {
    if [ -f "$SB_PID" ]; then
        local p
        p="$(cat "$SB_PID" 2>/dev/null || true)"
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
            return 0
        fi
    fi
    pgrep -f "$RUN_SB_BIN run -c $SB_CFG" >/dev/null 2>&1
}

stop_singbox() {
    clear_fw_rules
    clear_proxy_env
    if [ -f "$SB_PID" ]; then
        local p
        p="$(cat "$SB_PID" 2>/dev/null || true)"
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
            kill "$p" 2>/dev/null || true
            sleep 0.3
            kill -9 "$p" 2>/dev/null || true
        fi
        rm -f "$SB_PID" 2>/dev/null || true
    fi
    pkill -f "$RUN_SB_BIN run -c $SB_CFG" 2>/dev/null || true
}

start_singbox() {
    stop_singbox
    if ! stage_bins; then
        echo "缺少 sing-box 或 singbox-ctl 二进制"
        return 1
    fi
    local gen_out
    gen_out="$("$RUN_CTL_BIN" generate --state "$STATE_FILE" --run-dir "$SVC_DIR" --singbox-bin "$RUN_SB_BIN" --out "$SB_CFG" 2>&1)"
    if [ $? -ne 0 ]; then
        echo "$gen_out" | jq -r '.message // "配置校验失败"' 2>/dev/null || echo "$gen_out"
        return 1
    fi

    nohup "$RUN_SB_BIN" run -c "$SB_CFG" > "$SB_LOG" 2>&1 &
    local pid=$!
    echo "$pid" > "$SB_PID"
    sleep 0.8

    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$SB_PID"
        local err_tail
        err_tail="$(tail -n 5 "$SB_LOG" 2>/dev/null | tr '\n' ' ')"
        echo "sing-box 启动失败: ${err_tail:-未知错误}"
        return 1
    fi

    write_proxy_env

    local mode
    mode="$(jq -r '.mode // "local_only"' "$STATE_FILE" 2>/dev/null || echo "local_only")"
    if [ "$mode" = "chromium_whitelist" ]; then
        if ! apply_chromium_fw_rules; then
            # Safe fallback: keep local_only proxy running without touching iptables
            echo "已启动本地端口代理 (127.0.0.1:${MIXED_PORT})；未检测到非 root Chromium UID，已安全跳过 iptables"
            return 0
        fi
        echo "已启动严格白名单分流（本地端口 + 仅 Chromium TCP 80/443，原车直连）"
        return 0
    fi

    echo "已启动纯本地端口代理 (127.0.0.1:${MIXED_PORT}，零系统路由改动)"
    return 0
}

stop_lan_drop() {
    clear_lan_fw_rules
    if [ -f "$LAN_PID" ]; then
        local p
        p="$(cat "$LAN_PID" 2>/dev/null || true)"
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
            kill "$p" 2>/dev/null || true
            sleep 0.2
            kill -9 "$p" 2>/dev/null || true
        fi
        rm -f "$LAN_PID" 2>/dev/null || true
    fi
    pkill -f "$RUN_CTL_BIN lan-serve" 2>/dev/null || true
    rm -f "$LAN_INFO" 2>/dev/null || true
}

start_lan_drop() {
    stop_lan_drop
    stage_bins || return 1
    if command -v iptables >/dev/null 2>&1; then
        iptables -w 2 -C INPUT -p tcp --dport "$LAN_PORT" -j ACCEPT 2>/dev/null || \
            iptables -w 2 -I INPUT -p tcp --dport "$LAN_PORT" -j ACCEPT 2>/dev/null || true
    fi
    nohup "$RUN_CTL_BIN" lan-serve --state "$STATE_FILE" --run-dir "$SVC_DIR" --singbox-bin "$RUN_SB_BIN" --port "$LAN_PORT" --idle-min 10 >/dev/null 2>&1 &
    echo $! > "$LAN_PID"
    local i=0
    while [ "$i" -lt 15 ]; do
        if [ -s "$LAN_INFO" ]; then
            return 0
        fi
        sleep 0.15
        i=$((i + 1))
    done
    return 0
}

is_lan_drop_running() {
    if [ -f "$LAN_PID" ]; then
        local p
        p="$(cat "$LAN_PID" 2>/dev/null || true)"
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ -s "$LAN_INFO" ]; then
            return 0
        fi
    fi
    rm -f "$LAN_INFO" 2>/dev/null || true
    clear_lan_fw_rules
    return 1
}

set_state_enabled() {
    local val="$1"
    local tmp="${STATE_FILE}.en.$$"
    jq --argjson e "$val" '.enabled = $e' "$STATE_FILE" > "$tmp" 2>/dev/null && mv -f "$tmp" "$STATE_FILE" || rm -f "$tmp"
}

publish_status() {
    local msg="${1:-}"
    local running="false" fw_active="false" lan_running="false"
    if is_singbox_running; then running="true"; fi
    if is_fw_active; then fw_active="true"; fi
    if is_lan_drop_running; then lan_running="true"; fi

    local base_json
    if [ -x "$RUN_CTL_BIN" ]; then
        base_json="$("$RUN_CTL_BIN" status --state "$STATE_FILE" --run-dir "$SVC_DIR" 2>/dev/null || echo '{"ok":false}')"
    else
        base_json='{"ok":false,"message":"缺少 singbox-ctl 二进制"}'
    fi

    local en show_tb mode active_name sb_ver uids
    en="$(printf '%s' "$base_json" | jq -r 'if .enabled == true then "true" else "false" end' 2>/dev/null || echo "false")"
    show_tb="$(printf '%s' "$base_json" | jq -r 'if .show_topbar == false then "false" else "true" end' 2>/dev/null || echo "true")"
    mode="$(printf '%s' "$base_json" | jq -r '.mode // "local_only"' 2>/dev/null || echo "local_only")"
    active_name="$(printf '%s' "$base_json" | jq -r '.active_node_name // ""' 2>/dev/null || true)"
    sb_ver="$("$RUN_SB_BIN" version 2>/dev/null | head -n 1 | awk '{print $3}' || true)"
    uids="$(detect_chromium_uids)"

    # Publish Top-Bar Status Capsule
    if [ "$show_tb" = "true" ]; then
        local dot="gray" det="直连" online="false"
        if [ "$running" = "true" ]; then
            dot="green"
            online="true"
            if [ "$fw_active" = "true" ]; then
                det="白名单分流"
            else
                det="127.0.0.1:${MIXED_PORT}"
            fi
        elif [ "$en" = "true" ]; then
            dot="amber"
            det="未运行"
        fi
        local tmp="${SB_FILE}.tmp.$$"
        jq -n --arg id "singbox.proxy" --arg lbl "SB" --arg det "$det" \
              --arg tit "Sing-Box 安全分流" --arg sub "${active_name:-未选节点}" \
              --arg dot "$dot" --argjson onl "$online" --arg ts "$(date -Iseconds)" \
              '{app_id:$id, label:$lbl, detail:$det, title:$tit, subtitle:$sub, dot:$dot, online:$onl, theme:"auto", display_mode:"full", anchor:"auto_left", radius:16, show_dot:true, updated_at:$ts}' > "$tmp"
        mv -f "$tmp" "$SB_FILE"
    else
        rm -f "$SB_FILE"
    fi

    # Publish Quick Switch Control Center
    local sw_sub="已暂停（全部直连）"
    if [ "$running" = "true" ]; then
        if [ "$fw_active" = "true" ]; then
            sw_sub="白名单分流中 · ${active_name:-节点}"
        else
            sw_sub="本地端口 :${MIXED_PORT} · ${active_name:-节点}"
        fi
    fi
    local sw_tmp="${SW_FILE}.tmp.$$"
    jq -n --arg id "singbox.proxy" --arg tit "Sing-Box 安全分流" --arg sub "$sw_sub" \
          --argjson en "$running" --arg ts "$(date -Iseconds)" \
          '{app_id:$id, title:$tit, subtitle:$sub, enabled:$en, updated_at:$ts}' > "$sw_tmp"
    mv -f "$sw_tmp" "$SW_FILE"

    local out_json
    out_json="$(printf '%s' "$base_json" | jq \
        --argjson running "$running" \
        --argjson fw_active "$fw_active" \
        --argjson lan_running "$lan_running" \
        --arg sb_ver "${sb_ver:-unknown}" \
        --arg uids "$uids" \
        --arg msg "$msg" \
        --arg ts "$(date -Iseconds)" \
        '. + {
            running: $running,
            fw_active: $fw_active,
            lan_running: $lan_running,
            singbox_version: $sb_ver,
            chromium_uids: $uids,
            message: (if ($msg | length) > 0 then $msg else (.message // "") end),
            updated_at: $ts
        }')"

    local rtmp="${RUNTIME_FILE}.tmp.$$"
    printf '%s\n' "$out_json" > "$rtmp" && mv -f "$rtmp" "$RUNTIME_FILE"
    printf '%s\n' "$out_json"
}

stage_bins >/dev/null 2>&1 || true
if [ -x "$RUN_CTL_BIN" ]; then
    "$RUN_CTL_BIN" init --state "$STATE_FILE" --run-dir "$SVC_DIR" >/dev/null 2>&1 || true
fi

CMD="${1:-status}"
ARG="${2:-}"
if [ -z "$ARG" ] && [[ "$CMD" == *" "* ]]; then
    ARG="${CMD#* }"
    CMD="${CMD%% *}"
fi

case "$CMD" in
    status|switch-status)
        publish_status ""
        ;;

    watchdog)
        en_now="$(jq -r 'if .enabled == true then "true" else "false" end' "$STATE_FILE" 2>/dev/null || echo "false")"
        if [ "$en_now" = "true" ]; then
            if ! is_singbox_running; then
                # Dead-man's-switch: immediately clear any iptables before attempting restart
                clear_fw_rules
                clear_proxy_env
                m="$(start_singbox)" || true
                publish_status "$m" >/dev/null
            else
                publish_status "" >/dev/null
            fi
        else
            if is_singbox_running || is_fw_active; then
                stop_singbox
            fi
            publish_status "" >/dev/null
        fi
        ;;

    reload-if-enabled)
        en_now="$(jq -r 'if .enabled == true then "true" else "false" end' "$STATE_FILE" 2>/dev/null || echo "false")"
        if [ "$en_now" = "true" ]; then
            m="$(start_singbox)" || true
            publish_status "$m"
        else
            publish_status "配置已保存（当前代理处于暂停状态）"
        fi
        ;;

    s3-wake)
        en_now="$(jq -r 'if .enabled == true then "true" else "false" end' "$STATE_FILE" 2>/dev/null || echo "false")"
        if [ "$en_now" = "true" ]; then
            m="$(start_singbox)" || true
            publish_status "$m" >/dev/null
        else
            clear_fw_rules
            clear_proxy_env
            publish_status "" >/dev/null
        fi
        ;;

    switch-on|start)
        set_state_enabled true
        m="$(start_singbox)"
        rc=$?
        if [ "$rc" -ne 0 ]; then
            set_state_enabled false
            stop_singbox
        fi
        publish_status "$m"
        ;;

    switch-off|stop|down)
        set_state_enabled false
        stop_singbox
        publish_status "Sing-Box 已暂停，全部流量恢复原车直连"
        ;;

    toggle|statusbar-toggle|switch-toggle)
        if is_singbox_running; then
            set_state_enabled false
            stop_singbox
            publish_status "Sing-Box 已暂停，全部流量恢复原车直连"
        else
            set_state_enabled true
            m="$(start_singbox)"
            rc=$?
            if [ "$rc" -ne 0 ]; then
                set_state_enabled false
                stop_singbox
            fi
            publish_status "$m"
        fi
        ;;

    import-b64)
        payload="$(printf '%s' "$ARG" | openssl base64 -d -A 2>/dev/null || true)"
        if [ -z "$payload" ]; then
            jq -n '{ok:false, message:"导入参数为空或 Base64 无效"}'
            exit 1
        fi
        tmp_in="$SVC_DIR/import.$$.txt"
        rep_flag=""
        text_val="$(printf '%s' "$payload" | jq -r '.text // ""' 2>/dev/null || true)"
        if [ "$(printf '%s' "$payload" | jq -r 'if .replace == true then "true" else "false" end' 2>/dev/null || echo "false")" = "true" ]; then
            rep_flag="--replace"
        fi
        printf '%s' "$text_val" > "$tmp_in"
        res="$("$RUN_CTL_BIN" import --state "$STATE_FILE" --run-dir "$SVC_DIR" --singbox-bin "$RUN_SB_BIN" --out "$SB_CFG" --input-file "$tmp_in" $rep_flag 2>&1)"
        rc=$?
        rm -f "$tmp_in"
        if [ "$rc" -ne 0 ]; then
            printf '%s\n' "$res"
            exit 1
        fi
        msg="$(printf '%s' "$res" | jq -r '.message // "导入成功"' 2>/dev/null || echo "导入成功")"
        if is_singbox_running; then
            start_singbox >/dev/null 2>&1 || true
        fi
        publish_status "$msg"
        ;;

    select-node)
        res="$("$RUN_CTL_BIN" select --state "$STATE_FILE" --run-dir "$SVC_DIR" --singbox-bin "$RUN_SB_BIN" --out "$SB_CFG" --node "$ARG" 2>&1)"
        if [ $? -ne 0 ]; then
            printf '%s\n' "$res"
            exit 1
        fi
        if is_singbox_running; then
            m="$(start_singbox)" || true
            publish_status "已切换节点；${m}"
        else
            publish_status "已切换默认节点"
        fi
        ;;

    delete-node)
        "$RUN_CTL_BIN" delete-node --state "$STATE_FILE" --run-dir "$SVC_DIR" --node "$ARG" >/dev/null 2>&1 || true
        if is_singbox_running; then
            start_singbox >/dev/null 2>&1 || stop_singbox
        fi
        publish_status "已删除节点"
        ;;

    clear-nodes)
        stop_singbox
        "$RUN_CTL_BIN" clear-nodes --state "$STATE_FILE" --run-dir "$SVC_DIR" >/dev/null 2>&1 || true
        publish_status "已清空全部节点"
        ;;

    set-mode)
        res="$("$RUN_CTL_BIN" set-mode --state "$STATE_FILE" --run-dir "$SVC_DIR" --mode "$ARG" 2>&1)"
        if [ $? -ne 0 ]; then
            printf '%s\n' "$res"
            exit 1
        fi
        if is_singbox_running; then
            m="$(start_singbox)" || true
            publish_status "$m"
        else
            publish_status "已切换模式为 ${ARG}"
        fi
        ;;

    whitelist-b64)
        wl_txt="$(printf '%s' "$ARG" | openssl base64 -d -A 2>/dev/null || true)"
        tmp_wl="$SVC_DIR/wl.$$.txt"
        printf '%s' "$wl_txt" > "$tmp_wl"
        res="$("$RUN_CTL_BIN" set-whitelist --state "$STATE_FILE" --run-dir "$SVC_DIR" --singbox-bin "$RUN_SB_BIN" --out "$SB_CFG" --input-file "$tmp_wl" 2>&1)"
        rc=$?
        rm -f "$tmp_wl"
        if [ "$rc" -ne 0 ]; then
            printf '%s\n' "$res"
            exit 1
        fi
        msg="$(printf '%s' "$res" | jq -r '.message // "白名单已更新"' 2>/dev/null || echo "白名单已更新")"
        if is_singbox_running; then
            start_singbox >/dev/null 2>&1 || true
        fi
        publish_status "$msg"
        ;;

    reset-whitelist)
        "$RUN_CTL_BIN" reset-whitelist --state "$STATE_FILE" --run-dir "$SVC_DIR" >/dev/null 2>&1 || true
        if is_singbox_running; then
            start_singbox >/dev/null 2>&1 || true
        fi
        publish_status "已恢复默认 Meta Muse 白名单"
        ;;

    lan-start)
        start_lan_drop
        publish_status "已开启手机扫码传配置（10 分钟无操作自动关闭）"
        ;;

    lan-stop)
        stop_lan_drop
        publish_status "已关闭手机扫码传配置服务"
        ;;

    test-proxy)
        if ! is_singbox_running; then
            jq -n '{ok:false, message:"请先开启 Sing-Box 代理再测试连通性"}'
            exit 1
        fi
        "$RUN_CTL_BIN" test-proxy --target "${ARG:-https://muse.ai}"
        ;;

    topbar)
        stb="true"
        if [ "$ARG" = "off" ] || [ "$ARG" = "false" ]; then stb="false"; fi
        tmp="${STATE_FILE}.tb.$$"
        jq --argjson s "$stb" '.show_topbar = $s' "$STATE_FILE" > "$tmp" 2>/dev/null && mv -f "$tmp" "$STATE_FILE" || rm -f "$tmp"
        publish_status ""
        ;;

    on-stop|on-uninstall)
        stop_singbox
        stop_lan_drop
        rm -f "$SB_FILE" "$SW_FILE" "$RUNTIME_FILE" "$WAKE_FILE" "$SB_CFG"
        jq -n '{ok:true, app_id:"singbox.proxy", stopped:true}'
        ;;

    *)
        publish_status ""
        ;;
esac
