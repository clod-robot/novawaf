#!/usr/bin/env bash
# NovaWAF - 透明网桥一键回滚
#
# 用法：
#   sudo bash bridge_rollback.sh            # 默认 --full：摘桥恢复直通（物理 bypass 配合重新布线/硬件 byass 网卡）
#   sudo bash bridge_rollback.sh --soft     # 保留网桥，仅停止检测与 nft 规则（软件 fail-open，零中断）
#
# --full 行为（逆序于 setup）：
#   1) 停止用户态引擎          2) 删除 nft bridge 表（规则消失即不再入队）
#   3) 业务口脱离网桥           4) 删除 br0
#   5) 恢复业务口 MTU/IPv4/IPv6 地址、链路状态
#   6) 恢复 ip_forward / rp_filter / bridge-nf-call-* / disable_ipv6
#   7) 清理 pidfile 与状态文件
set -uo pipefail

BR="${NOVA_BRIDGE_NAME:-br0}"
STATE_DIR="${NOVA_BRIDGE_STATE_DIR:-/run/novawaf}"
STATE="$STATE_DIR/bridge.state"
PIDFILE="$STATE_DIR/bridge-nfq.pid"
MODE="${1:---full}"

say() { echo "[rollback] $*"; }
warn() { echo "[rollback] 警告: $*" >&2; }

[ "$(id -u)" -eq 0 ] || { echo "[rollback] 需要 root" >&2; exit 1; }

# ---- 1) 停用户态引擎 ----
if [ "${NOVA_BRIDGE_USE_SYSTEMD:-0}" = "1" ] && systemctl list-unit-files 2>/dev/null | grep -q '^novawaf-bridge-nfq.service'; then
    systemctl stop novawaf-bridge-nfq.service 2>/dev/null && say "systemd 引擎已停止"
fi
if [ -f "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null
        for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -9 "$pid" 2>/dev/null || true
        say "用户态引擎 pid=$pid 已停止（退出前已放行暂扣包）"
    fi
    rm -f "$PIDFILE"
fi

# ---- 2) 删除 nft bridge 表 ----
if nft list table bridge novawaf >/dev/null 2>&1; then
    nft delete table bridge novawaf && say "已删除 nft table bridge novawaf"
else
    say "nft 表不存在（跳过）"
fi

if [ "$MODE" = "--soft" ]; then
    say "--soft 完成：网桥保留，流量未经检测直通（零中断）"
    say "需要彻底拆除时执行: bash $0 --full"
    exit 0
fi

# ---- 3~6) 摘端口、删桥、恢复原始配置 ----
restore_sysctl() {
    local k="$1" v="$2"
    sysctl -qw "$k=$v" 2>/dev/null && say "恢复 $k=$v" || warn "恢复 $k=$v 失败"
}

if [ -f "$STATE" ]; then
    # 先收集端口，用于摘桥
    mapfile -t PORTS < <(awk -F'\t' '$1=="PORT"{print $2}' "$STATE")
    for p in "${PORTS[@]:-}"; do
        [ -n "$p" ] || continue
        if ip link show master "$BR" 2>/dev/null | grep -q " $p:"; then
            ip link set "$p" nomaster 2>/dev/null && say "业务口 $p 已脱离网桥"
        fi
    done
    if ip link show "$BR" >/dev/null 2>&1; then
        ip link set "$BR" down 2>/dev/null || true
        ip link del "$BR" 2>/dev/null && say "已删除网桥 $BR"
    fi
    # 恢复端口 MTU / 地址 / 链路
    while IFS=$'\t' read -r kind a b; do
        case "$kind" in
            MTU) ip link set "$a" mtu "$b" 2>/dev/null && say "恢复 $a mtu=$b" ;;
            ADDR4) ip addr add "$b" dev "$a" 2>/dev/null && say "恢复 $a IPv4 $b" ;;
            ADDR6) ip -6 addr add "$b" dev "$a" 2>/dev/null && say "恢复 $a IPv6 $b" ;;
        esac
    done < "$STATE"
    for p in "${PORTS[@]:-}"; do
        [ -n "$p" ] || continue
        ip link set "$p" promisc off 2>/dev/null || true
        ip link set "$p" up 2>/dev/null || true
    done
    # 恢复 sysctl
    while IFS=$'\t' read -r kind k v; do
        [ "$kind" = "SYS" ] && restore_sysctl "$k" "$v"
    done < "$STATE"
    mv -f "$STATE" "$STATE.done" 2>/dev/null || rm -f "$STATE"
    say "原始状态已恢复（备份保留为 $STATE.done）"
else
    warn "无状态文件，仅做通用清理"
    for p in $(ip -o link show master "$BR" 2>/dev/null | awk -F': ' '{print $2}'); do
        ip link set "$p" nomaster 2>/dev/null || true
    done
    ip link del "$BR" 2>/dev/null && say "已删除网桥 $BR"
fi

say "完成：已摘桥，业务口恢复直通（如为物理串接，请配合硬件 bypass 或恢复原始布线）"
