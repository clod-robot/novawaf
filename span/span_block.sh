#!/usr/bin/env bash
# NovaWAF - 旁路镜像「联动阻断」开关（独立启停，不重启引擎）
#
# 旁路默认只告警。需要联动处置时：
#   sudo bash span_block.sh off      # 关闭（默认，只告警）
#   sudo bash span_block.sh reset    # 命中后注入 TCP RST（best-effort）
#   sudo bash span_block.sh fw       # 命中后写 novawaf:fw:ban（fw_enforcer 负责封禁）
#   sudo bash span_block.sh both     # 两者同时
#   sudo bash span_block.sh status   # 查看当前状态（含引擎是否在跑）
#
# 实现：写 $SPAN_BLOCK_FILE 后向引擎发 SIGHUP 立即生效（引擎另每 500ms 轮询兜底）。
set -euo pipefail

CONF="${SPAN_CONF:-/etc/novawaf/span.conf}"
STATE_DIR_DEFAULT=/run/novawaf
info() { echo "[block] $*"; }

[ "$(id -u)" -eq 0 ] || { echo "[block] 需要 root" >&2; exit 1; }
if [ -f "$CONF" ]; then
    # shellcheck disable=SC1090
    source "$CONF"
fi
SPAN_STATE_DIR="${SPAN_STATE_DIR:-$STATE_DIR_DEFAULT}"
SPAN_BLOCK_FILE="${SPAN_BLOCK_FILE:-$SPAN_STATE_DIR/span.block}"
PIDFILE="$SPAN_STATE_DIR/span.pid"

case "${1:-status}" in
    off|0|none)   MODE=off ;;
    on|reset|rst) MODE=reset ;;
    fw|ban)       MODE=fw ;;
    both|all)     MODE=both ;;
    status)
        cur="$(cat "$SPAN_BLOCK_FILE" 2>/dev/null || echo off)"
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
            info "引擎运行中 pid=$(cat "$PIDFILE")  联动开关=$cur"
        else
            info "引擎未运行  联动开关=$cur"
        fi
        exit 0
        ;;
    *)
        echo "用法: span_block.sh off|reset|fw|both|status" >&2
        exit 2
        ;;
esac

mkdir -p "$(dirname "$SPAN_BLOCK_FILE")"
echo "$MODE" > "$SPAN_BLOCK_FILE"
info "联动开关已置为 $MODE（写入 $SPAN_BLOCK_FILE）"

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
    kill -HUP "$(cat "$PIDFILE")" 2>/dev/null || true
    sleep 0.3
    tail -n 3 "${SPAN_LOG:-/var/log/novawaf/span.log}" 2>/dev/null | sed 's/^/[block] /' || true
else
    info "引擎未运行，开关将在下次启动时生效"
fi
