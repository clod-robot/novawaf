#!/usr/bin/env bash
# NovaWAF - 旁路镜像（SPAN / TAP）启动
#
# 做的事（全部只影响本机抓包，不触碰链路/路由/源站）：
#   1. 校验配置与抓包网卡
#   2. 把抓包网卡置为混杂模式（记录原状态，停止时还原）
#   3. 拉起用户态引擎（默认 nohup + pidfile，可选 systemd）
#   4. 联动阻断开关默认关闭（/run/novawaf/span.block = off）
#
# 用法：
#   sudo bash span_start.sh                 # 用 /etc/novawaf/span.conf
#   sudo SPAN_CONF=/path/span.conf bash span_start.sh
#   sudo SPAN_USE_SYSTEMD=1 bash span_start.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF="${SPAN_CONF:-/etc/novawaf/span.conf}"
STATE_DIR_DEFAULT=/run/novawaf

die() { echo "[start] 错误: $*" >&2; exit 1; }
info() { echo "[start] $*"; }

[ "$(id -u)" -eq 0 ] || die "需要 root"
[ -f "$CONF" ] || die "缺少配置 $CONF（先执行: cp $REPO_ROOT/span/span.conf.tmpl $CONF 并按现场修改）"

# shellcheck disable=SC1090
source "$CONF"

SPAN_STATE_DIR="${SPAN_STATE_DIR:-$STATE_DIR_DEFAULT}"
SPAN_LOG="${SPAN_LOG:-/var/log/novawaf/span.log}"
SPAN_BLOCK_FILE="${SPAN_BLOCK_FILE:-$SPAN_STATE_DIR/span.block}"
SPAN_BIN="${SPAN_BIN:-$REPO_ROOT/span/novawaf-span}"
PIDFILE="$SPAN_STATE_DIR/span.pid"
STATE="$SPAN_STATE_DIR/span.state"

[ -n "${SPAN_IFACES:-}" ] || die "SPAN_IFACES 为空（镜像口未配置）"
[ -n "${SPAN_PORTS:-}" ] || die "SPAN_PORTS 为空（未配置被保护服务端口）"
[ -x "$SPAN_BIN" ] || die "引擎不存在: $SPAN_BIN（先执行 bash $REPO_ROOT/span/build_span.sh）"

IFS=',' read -r -a IFACES <<< "$SPAN_IFACES"
for ifn in "${IFACES[@]}"; do
    ifn="$(echo "$ifn" | xargs)"
    [ -n "$ifn" ] || continue
    ip link show "$ifn" >/dev/null 2>&1 || die "抓包网卡不存在: $ifn"
    if ip route show default 2>/dev/null | grep -q "dev $ifn"; then
        info "警告: $ifn 承载默认路由（管理面流量也会被镜像进来），建议使用专用镜像口"
    fi
done

mkdir -p "$SPAN_STATE_DIR" "$(dirname "$SPAN_LOG")"

# ---- 记录原始混杂状态（仅首次；停止时还原，避免污染管理口）----
if [ ! -f "$STATE" ]; then
    : > "$STATE"
    for ifn in "${IFACES[@]}"; do
        ifn="$(echo "$ifn" | xargs)"
        [ -n "$ifn" ] || continue
        if ip -o link show dev "$ifn" | grep -q 'PROMISC'; then
            printf 'PROMISC\t%s\t1\n' "$ifn" >> "$STATE"
        else
            printf 'PROMISC\t%s\t0\n' "$ifn" >> "$STATE"
        fi
    done
    info "已保存网卡原始状态到 $STATE"
fi

for ifn in "${IFACES[@]}"; do
    ifn="$(echo "$ifn" | xargs)"
    [ -n "$ifn" ] || continue
    ip link set dev "$ifn" up
    ip link set dev "$ifn" promisc on
done

# ---- 联动阻断默认关闭（幂等；不覆盖运维已手工打开的状态需要显式 --reset-block）----
if [ "${SPAN_RESET_BLOCK:-0}" = "1" ] || [ ! -f "$SPAN_BLOCK_FILE" ]; then
    echo "off" > "$SPAN_BLOCK_FILE"
fi

# ---- 停掉旧实例（校准语义）----
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
    kill "$(cat "$PIDFILE")" 2>/dev/null || true
    for _ in $(seq 1 30); do
        kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null || break
        sleep 0.1
    done
fi

# ---- 拉起引擎 ----
if [ "${SPAN_USE_SYSTEMD:-0}" = "1" ] && systemctl list-unit-files 2>/dev/null | grep -q '^novawaf-span.service'; then
    systemctl restart novawaf-span.service
    sleep 0.8
    systemctl is-active --quiet novawaf-span.service || die "systemd 引擎未起来：journalctl -u novawaf-span"
    info "用户态引擎 systemd 运行中"
else
    : > "$SPAN_LOG"
    # NOVA_FW_BAN_DISABLE=1：禁用引擎内建防火墙联动，确保旁路默认"只告警"。
    # 需要联动时由 span_block.sh 打开，走引擎自己的 novawaf:fw:ban 投递队列。
    nohup env \
        NOVA_REDIS_HOST="${NOVA_REDIS_HOST:-127.0.0.1}" \
        NOVA_REDIS_PORT="${NOVA_REDIS_PORT:-6379}" \
        NOVA_REDIS_DB="${NOVA_REDIS_DB:-0}" \
        NOVA_FW_BAN_DISABLE=1 \
        NOVA_SPAN_FW_TTL="${SPAN_FW_TTL:-120}" \
        ${NOVA_SECRETS_FILE:+NOVA_SECRETS_FILE="$NOVA_SECRETS_FILE"} \
        ${NOVA_REDIS_PASS:+NOVA_REDIS_PASS="$NOVA_REDIS_PASS"} \
        "$SPAN_BIN" --conf "$CONF" >>"$SPAN_LOG" 2>&1 &
    echo $! > "$PIDFILE"
    sleep 1.0
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { tail -n 20 "$SPAN_LOG" >&2; die "引擎启动失败，见 $SPAN_LOG"; }
    grep -q '就绪' "$SPAN_LOG" || { tail -n 20 "$SPAN_LOG" >&2; die "引擎未就绪，见 $SPAN_LOG"; }
    info "用户态引擎 pid=$(cat "$PIDFILE") 运行中"
fi

info "抓包口: ${SPAN_IFACES}（混杂模式）  服务端口: ${SPAN_PORTS}"
info "联动阻断: $(cat "$SPAN_BLOCK_FILE" 2>/dev/null || echo off)（默认 off = 只告警）"
info "链路形态: 旁路镜像 —— 不串接、不改路由、不影响源站"
info "停止: sudo bash $(dirname "${BASH_SOURCE[0]}")/span_stop.sh"
