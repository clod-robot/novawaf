#!/usr/bin/env bash
# NovaWAF - 旁路镜像（SPAN / TAP）停止
#
# 幂等；同时把联动阻断开关复位为 off（避免下次启动继承"已开启"状态），
# 并把抓包网卡的混杂模式还原为启动前状态。
#
# 用法：sudo bash span_stop.sh [--keep-block]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF="${SPAN_CONF:-/etc/novawaf/span.conf}"
STATE_DIR_DEFAULT=/run/novawaf

info() { echo "[stop] $*"; }

[ "$(id -u)" -eq 0 ] || { echo "[stop] 需要 root" >&2; exit 1; }

if [ -f "$CONF" ]; then
    # shellcheck disable=SC1090
    source "$CONF"
fi
SPAN_STATE_DIR="${SPAN_STATE_DIR:-$STATE_DIR_DEFAULT}"
SPAN_BLOCK_FILE="${SPAN_BLOCK_FILE:-$SPAN_STATE_DIR/span.block}"
PIDFILE="$SPAN_STATE_DIR/span.pid"
STATE="$SPAN_STATE_DIR/span.state"

# ---- 停引擎 ----
if [ "${SPAN_USE_SYSTEMD:-0}" = "1" ] && systemctl list-unit-files 2>/dev/null | grep -q '^novawaf-span.service'; then
    systemctl stop novawaf-span.service 2>/dev/null || true
    info "systemd 服务已停止"
fi
if [ -f "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
        info "已停止引擎 pid=$pid"
    fi
    rm -f "$PIDFILE"
else
    pkill -f 'novawaf-span' 2>/dev/null || true
    info "未找到 pidfile，已按进程名清理"
fi

# ---- 还原混杂模式 ----
if [ -f "$STATE" ]; then
    while IFS=$'\t' read -r tag ifn was; do
        [ "$tag" = "PROMISC" ] || continue
        [ -n "$ifn" ] && ip link show "$ifn" >/dev/null 2>&1 || continue
        if [ "$was" = "0" ]; then
            ip link set dev "$ifn" promisc off 2>/dev/null || true
            info "已还原 $ifn 混杂模式（off）"
        fi
    done < "$STATE"
    rm -f "$STATE"
fi

# ---- 联动开关复位 ----
if [ "${1:-}" != "--keep-block" ]; then
    echo "off" > "$SPAN_BLOCK_FILE" 2>/dev/null || true
    info "联动阻断开关已复位为 off"
fi

info "完成（链路未被改动：旁路模式不修改路由/网桥/源站）"
