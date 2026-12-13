#!/usr/bin/env bash
# NovaWAF - 二层透明网桥初始化
#
# 拓扑（客户端与源站均不改 IP/DNS）：
#   客户端 --- [业务口A] br0 [业务口B] --- 源站
#   管理口独立，不入桥（默认取默认路由所在网卡）
#
# 用法：
#   sudo bash bridge_setup.sh <业务口A> <业务口B>
#   sudo NOVA_BRIDGE_PORTS=8002,80,443 bash bridge_setup.sh eth1 eth2
#
# 关键环境变量：
#   NOVA_BRIDGE_NAME=br0              网桥名
#   NOVA_BRIDGE_PORTS=8002,18084      需要检测的“客户端→服务端”端口（必填或传参）
#   NOVA_BRIDGE_QUEUE=1               NFQUEUE 队列号
#   NOVA_BRIDGE_MGMT=<网卡>           管理口（默认：默认路由网卡，禁止入桥）
#   NOVA_BRIDGE_NFQ_BIN=<路径>        用户态引擎路径（默认 <repo>/bridge/novawaf-bridge-nfq）
#   NOVA_BRIDGE_USE_SYSTEMD=1         用 systemd 拉起用户态引擎（否则 nohup + pidfile）
#   NOVA_BRIDGE_DRY_RUN=1             只告警不阻断
#   NOVA_BRIDGE_REJECT=1              命中后额外注入 TCP RST（尽力而为，提升客户端感知速度；
#                                     实际是否复位取决于对端 TCP 状态机，阻断本身始终由 drop 保证）
#   NOVA_BRIDGE_DISABLE_IPV6=1        关闭业务口 IPv6（默认 1，减少 RA/ND 噪声）
#
# 幂等：重复执行为“校准”而非重复创建；回滚用 bridge_rollback.sh
set -euo pipefail

BR="${NOVA_BRIDGE_NAME:-br0}"
P1="${1:-}"
P2="${2:-}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NFQ_BIN="${NOVA_BRIDGE_NFQ_BIN:-$REPO_ROOT/bridge/novawaf-bridge-nfq}"
QUEUE="${NOVA_BRIDGE_QUEUE:-1}"
PORTS="${NOVA_BRIDGE_PORTS:-}"
STATE_DIR="${NOVA_BRIDGE_STATE_DIR:-/run/novawaf}"
STATE="$STATE_DIR/bridge.state"
LOG="${NOVA_BRIDGE_LOG:-/var/log/novawaf-bridge-nfq.log}"
PIDFILE="$STATE_DIR/bridge-nfq.pid"
NFT_TABLE="bridge novawaf"

die() { echo "[setup] 错误: $*" >&2; exit 1; }
info() { echo "[setup] $*"; }

[ "$(id -u)" -eq 0 ] || die "需要 root"
[ -n "$P1" ] && [ -n "$P2" ] || die "用法: bridge_setup.sh <业务口A> <业务口B>（或设置 NOVA_BRIDGE_PORT_A/B）"
P1="${P1:-${NOVA_BRIDGE_PORT_A:-}}"
P2="${P2:-${NOVA_BRIDGE_PORT_B:-}}"
[ "$P1" != "$P2" ] || die "两个业务口不能相同: $P1"
for p in "$P1" "$P2"; do
    ip link show "$p" >/dev/null 2>&1 || die "网卡不存在: $p"
    [ "$p" != "lo" ] || die "loopback 不能入桥"
done
[ -n "$PORTS" ] || die "未指定检测端口：请设置 NOVA_BRIDGE_PORTS=8002,80,443"

# ---- 管理口保护：默认路由网卡 / 显式指定，均禁止入桥 ----
MGMT="${NOVA_BRIDGE_MGMT:-$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')}"
if [ -n "$MGMT" ]; then
    for p in "$P1" "$P2"; do
        [ "$p" != "$MGMT" ] || die "业务口 $p 是管理口（默认路由），拒绝入桥（可设 NOVA_BRIDGE_MGMT 覆盖判断）"
    done
fi
# 业务口不得承载默认路由（防止把管理面流量吸进桥）
for p in "$P1" "$P2"; do
    if ip route show default 2>/dev/null | grep -q "dev $p"; then
        die "业务口 $p 承载默认路由，拒绝入桥"
    fi
done

# ---- 依赖检查 ----
command -v nft >/dev/null || die "缺少 nft"
[ -x "$NFQ_BIN" ] || die "用户态引擎不存在或不可执行: $NFQ_BIN（先执行 bridge/build_nfq.sh）"

mkdir -p "$STATE_DIR"

# ---- 记录原始状态（仅首次；便于回滚恢复地址/MTU/sysctl）----
if [ ! -f "$STATE" ]; then
    : > "$STATE"
    printf 'BR\t%s\n' "$BR" >> "$STATE"
    printf 'MGMT\t%s\n' "$MGMT" >> "$STATE"
    for p in "$P1" "$P2"; do
        printf 'PORT\t%s\n' "$p" >> "$STATE"
        mtu="$(cat "/sys/class/net/$p/mtu" 2>/dev/null || echo 1500)"
        printf 'MTU\t%s\t%s\n' "$p" "$mtu" >> "$STATE"
        while read -r cidr; do
            [ -n "$cidr" ] && printf 'ADDR4\t%s\t%s\n' "$p" "$cidr" >> "$STATE"
        done < <(ip -o -4 addr show dev "$p" 2>/dev/null | awk '{print $4}')
        while read -r cidr; do
            case "$cidr" in fe80*) continue;; esac   # 链路本地不恢复
            [ -n "$cidr" ] && printf 'ADDR6\t%s\t%s\n' "$p" "$cidr" >> "$STATE"
        done < <(ip -o -6 addr show dev "$p" 2>/dev/null | awk '{print $4}')
        printf 'LINKSTATE\t%s\t%s\n' "$p" "$(cat "/sys/class/net/$p/operstate" 2>/dev/null || echo unknown)" >> "$STATE"
    done
    for k in net.ipv4.ip_forward \
             net.ipv4.conf.all.rp_filter \
             "net.ipv4.conf.$P1.rp_filter" "net.ipv4.conf.$P2.rp_filter" \
             "net.ipv6.conf.$P1.disable_ipv6" "net.ipv6.conf.$P2.disable_ipv6"; do
        v="$(sysctl -n "$k" 2>/dev/null || echo '')"
        [ -n "$v" ] && printf 'SYS\t%s\t%s\n' "$k" "$v" >> "$STATE"
    done
    for k in net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables \
             net.bridge.bridge-nf-call-arptables; do
        v="$(sysctl -n "$k" 2>/dev/null || echo '')"
        [ -n "$v" ] && printf 'SYS\t%s\t%s\n' "$k" "$v" >> "$STATE"
    done
    info "已保存原始状态到 $STATE"
fi

# ---- 三层转发与 rp_filter ----
# 纯二层转发不需要 ip_forward；但管理面/引擎若给 br0 配地址就需要，
# 且用户明确要求处理，这里按“开转发、业务口关严格反向过滤”落地。
sysctl -qw net.ipv4.ip_forward=1 || true
# br_netfilter 存在时，禁止 iptables 再过滤桥接帧（避免与 bridge 家族规则双重裁决）
modprobe br_netfilter 2>/dev/null || true
for k in net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables \
         net.bridge.bridge-nf-call-arptables; do
    [ -w "/proc/sys/net/bridge/${k##*.}" ] && sysctl -qw "$k=0" || true
done
sysctl -qw net.ipv4.conf.all.rp_filter=0 || true
for p in "$P1" "$P2"; do
    sysctl -qw "net.ipv4.conf.$p.rp_filter=0" || true
    sysctl -qw "net.ipv4.conf.$p.arp_ignore=1" 2>/dev/null || true
    if [ "${NOVA_BRIDGE_DISABLE_IPV6:-1}" = "1" ]; then
        sysctl -qw "net.ipv6.conf.$p.disable_ipv6=1" || true
    fi
done

# ---- 创建/校准网桥 ----
if ! ip link show "$BR" >/dev/null 2>&1; then
    ip link add "$BR" type bridge
    info "创建网桥 $BR"
fi
ip link set "$BR" type bridge stp_state 0 forward_delay 0
ip link set "$BR" type bridge multicast_snooping 0 2>/dev/null || true
ip link set "$BR" up

for p in "$P1" "$P2"; do
    # 业务口必须纯二层：清空地址（已在 state 备份），关 IPv6，开混杂
    ip addr flush dev "$p" scope global 2>/dev/null || true
    ip link set "$p" down
    ip link set "$p" master "$BR"
    ip link set "$p" up promisc on
    info "业务口 $p 已入桥 $BR"
done

# br0 若曾配过地址，rp_filter 同样放开
[ -e "/proc/sys/net/ipv4/conf/$BR/rp_filter" ] && sysctl -qw "net.ipv4.conf.$BR.rp_filter=0" || true

# ---- 渲染并加载 nft bridge 表 ----
TMPl="$REPO_ROOT/bridge/nft_bridge.nft.tmpl"
[ -f "$TMPl" ] || die "缺少模板: $TMPl"
RULES="$STATE_DIR/bridge.nft"
IFACES="\"$P1\", \"$P2\""
sed -e "s/@PORTS@/$(echo "$PORTS" | tr -d ' ')/g" \
    -e "s/@QUEUE@/$QUEUE/g" \
    -e "s/@IFACES@/$IFACES/g" "$TMPl" > "$RULES"
nft -c -f "$RULES" || die "nft 规则校验失败: $RULES"
nft -f "$RULES" || die "nft 规则加载失败: $RULES"
info "已加载 nft $NFT_TABLE（ports=$PORTS queue=$QUEUE）"

# ---- 拉起用户态引擎 ----
start_nfq() {
    if [ "${NOVA_BRIDGE_USE_SYSTEMD:-0}" = "1" ] && systemctl list-unit-files | grep -q '^novawaf-bridge-nfq.service'; then
        systemctl restart novawaf-bridge-nfq.service
        return
    fi
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
        kill "$(cat "$PIDFILE")" 2>/dev/null || true
        sleep 0.3
    fi
    mkdir -p "$(dirname "$LOG")"
    NOVA_SECRETS_FILE="${NOVA_SECRETS_FILE:-/etc/novawaf/novawaf.secrets.enc}" \
    NOVA_REDIS_HOST="${NOVA_REDIS_HOST:-127.0.0.1}" \
    NOVA_REDIS_PORT="${NOVA_REDIS_PORT:-6379}" \
    NOVA_BRIDGE_DRY_RUN="${NOVA_BRIDGE_DRY_RUN:-0}" \
    NOVA_BRIDGE_REJECT="${NOVA_BRIDGE_REJECT:-0}" \
    NOVA_BRIDGE_VERBOSE="${NOVA_BRIDGE_VERBOSE:-0}" \
        nohup "$NFQ_BIN" --queue "$QUEUE" >>"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
}
start_nfq
sleep 0.6
if [ "${NOVA_BRIDGE_USE_SYSTEMD:-0}" = "1" ]; then
    systemctl is-active --quiet novawaf-bridge-nfq.service && info "用户态引擎 systemd 运行中" || die "systemd 引擎未起来，见 journalctl -u novawaf-bridge-nfq"
else
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || die "用户态引擎启动失败，见 $LOG"
    info "用户态引擎 pid=$(cat "$PIDFILE") 运行中"
fi

# ---- 就绪自检 ----
nft list table $NFT_TABLE >/dev/null 2>&1 || die "nft 表未生效"
info "完成：br0 端口=[$(ip -o link show master "$BR" | awk -F': ' '{print $2}' | tr '\n' ' ')] 管理口=$MGMT 检测端口=$PORTS"
info "回滚：sudo bash $(dirname "${BASH_SOURCE[0]}")/bridge_rollback.sh"
