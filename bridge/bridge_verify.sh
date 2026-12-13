#!/usr/bin/env bash
# NovaWAF - 透明网桥端到端验证（隔离 netns + veth，不触碰管理网卡）
#
# 验证项：
#   T1 正常流量透传零中断（顺序 20 次）
#   T2 并发流量零中断（40 次 / 10 并发）
#   T3 大响应多包直通（2MB 下载字节数一致）
#   T4 已知攻击 payload 被丢弃（SQL 引号恒真 / union select）
#   T5 攻击后普通请求仍 200（只封该连接）
#   T6 告警写入 Redis novawaf:ips:alerts（复用现有键）
#   T7 fail-open：引擎进程被杀后流量自动直通
#   T8 管理口隔离：br0 仅含两个业务口
#   T9 一键回滚：br0 拆除、端口恢复
#
# 用法：sudo bash bridge_verify.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BR="${NOVA_BRIDGE_NAME:-br0}"
NS_C=nvc
NS_S=nvs
IP_C=10.77.0.1
IP_S=10.77.0.2
PORT=18084
DOCROOT=/tmp/nova-bridge-verify/docroot
LOG=/tmp/nova-bridge-nfq.verify.log
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $*"; }
hdr()  { echo; echo "== $* =="; }

cleanup() {
    set +e
    bash "$REPO_ROOT/bridge/bridge_rollback.sh" --full >/dev/null 2>&1
    ip netns del "$NS_C" 2>/dev/null
    ip netns del "$NS_S" 2>/dev/null
    ip link del veth-cb 2>/dev/null
    ip link del veth-sb 2>/dev/null
    rm -rf /tmp/nova-bridge-verify
    echo "[verify] 清理完成"
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "需要 root"; exit 1; }

hdr "构建用户态引擎"
bash "$REPO_ROOT/bridge/build_nfq.sh" >/dev/null || { echo "编译失败"; exit 1; }
[ -x "$REPO_ROOT/bridge/novawaf-bridge-nfq" ] && ok "编译产物存在" || { bad "编译产物缺失"; exit 1; }

hdr "搭建隔离拓扑（netns + veth）"
ip link show "$BR" >/dev/null 2>&1 && bash "$REPO_ROOT/bridge/bridge_rollback.sh" --full >/dev/null 2>&1
rm -f /run/novawaf/bridge.state /run/novawaf/bridge.state.done
ip netns add "$NS_C" && ip netns add "$NS_S" || { echo "netns 创建失败"; exit 1; }
ip link add veth-c type veth peer name veth-cb || exit 1
ip link add veth-s type veth peer name veth-sb || exit 1
ip link set veth-c netns "$NS_C"
ip link set veth-s netns "$NS_S"
ip -n "$NS_C" addr add "$IP_C/24" dev veth-c
ip -n "$NS_C" link set veth-c up
ip -n "$NS_C" link set lo up
ip -n "$NS_S" addr add "$IP_S/24" dev veth-s
ip -n "$NS_S" link set veth-s up
ip -n "$NS_S" link set lo up
mkdir -p "$DOCROOT"
echo "hello-novawaf" > "$DOCROOT/index.html"
dd if=/dev/zero of="$DOCROOT/big.bin" bs=1M count=2 status=none
# 独立源站（模拟被保护的业务服务器，客户端 IP/路由不变）
ip netns exec "$NS_S" python3 -m http.server "$PORT" --bind "$IP_S" --directory "$DOCROOT" \
    >/tmp/nova-bridge-verify/origin.log 2>&1 &
ORIGIN_PID=$!
# 在源站侧确认 HTTP 服务就绪（桥接前客户端不可达，不能从客户端探测）
for _ in $(seq 1 60); do
    ip netns exec "$NS_S" curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$PORT/" && break
    sleep 0.1
done
ok "源站就绪（ns $NS_S $IP_S:$PORT，客户端 ns $NS_C $IP_C）"

hdr "初始化透明网桥（业务口 veth-cb/veth-sb）"
if NOVA_BRIDGE_PORTS="$PORT" NOVA_BRIDGE_LOG="$LOG" \
   bash "$REPO_ROOT/bridge/bridge_setup.sh" veth-cb veth-sb; then
    ok "bridge_setup 成功"
else
    bad "bridge_setup 失败"; exit 1
fi

wait_nfq_stats() { sleep 0.5; }
# 清理客户端可能残留的失败邻居项（桥接前的探测会留下 FAILED ARP，首个连接会被立即拒绝）
ip -n "$NS_C" neigh flush all 2>/dev/null || true
code() { ip netns exec "$NS_C" curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$1"; }

hdr "T1 正常流量透传（顺序 20 次）"
echo "=== T1 start $(date +%T.%N) ===" >> "$LOG" 2>/dev/null || true
fail1=0
for i in $(seq 1 20); do
    t0=$(date +%s%N)
    c="$(code "http://$IP_S:$PORT/")"
    t1=$(date +%s%N)
    [ "$c" = "200" ] || { fail1=$((fail1+1)); echo "    #$i -> $c ($(( (t1-t0)/1000000 ))ms)"; }
done
echo "=== T1 end $(date +%T.%N) ===" >> "$LOG" 2>/dev/null || true
[ "$fail1" -eq 0 ] && ok "20/20 返回 200（零中断）" || {
    bad "$fail1 次非 200"
    echo "    --- 引擎日志（T1 窗口） ---"
    grep -E 'INSPECT|DROP|skip frame|pkts=' "$LOG" 2>/dev/null | tail -8 | sed 's/^/    /'
}

hdr "T2 并发流量（40 次 / 10 并发）"
seq 1 40 | xargs -P 10 -I{} sh -c \
    "ip netns exec $NS_C curl -s -o /dev/null -w '%{http_code}\n' --max-time 3 http://$IP_S:$PORT/" \
    > /tmp/nova-bridge-verify/par.txt 2>/dev/null
n200=$(grep -c '^200$' /tmp/nova-bridge-verify/par.txt || true)
[ "${n200:-0}" -eq 40 ] && ok "40/40 并发请求 200" || bad "并发成功 $n200/40"

hdr "T3 大响应多包直通（2MB）"
sz=$(ip netns exec "$NS_C" curl -s -o /dev/null -w '%{size_download}' --max-time 10 \
     "http://$IP_S:$PORT/big.bin")
[ "${sz:-0}" -eq 2097152 ] && ok "下载 2097152 字节一致" || bad "下载字节 $sz != 2097152"

hdr "T4 攻击 payload 被丢弃"
attack_code() {
    ip netns exec "$NS_C" curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" 2>/dev/null
}
c1="$(attack_code "http://$IP_S:$PORT/?q='a'='a")"
c2="$(attack_code "http://$IP_S:$PORT/?id=1%20union%20select%201")"
[ "${c1:-ERR}" != "200" ] && ok "引号恒真被丢弃（code=${c1:-ERR}）" || bad "引号恒真未被拦（code=$c1）"
[ "${c2:-ERR}" != "200" ] && ok "union select 被丢弃（code=${c2:-ERR}）" || bad "union select 未被拦（code=$c2）"

hdr "T5 攻击后普通请求仍 200"
c3="$(code "http://$IP_S:$PORT/")"
[ "$c3" = "200" ] && ok "攻击仅影响该连接，其他请求 200" || bad "普通请求受影响 code=$c3"

hdr "T6 告警写入 Redis novawaf:ips:alerts"
alert_ok=0
for _ in $(seq 1 10); do
    if python3 - "$IP_C" <<'PY'
import sys, socket
sys.path.insert(0, '/home/mao/novawaf/scripts')
try:
    from secrets_tool import get_secret
    pw = get_secret('NOVA_REDIS_PASS') or ''
    s = socket.create_connection(('127.0.0.1', 6379), 2)
    f = s.makefile('rb')
    def cmd(*a):
        req = ('*%d\r\n' % len(a)).encode()
        for x in a:
            b = x.encode() if isinstance(x, str) else x
            req += b'$%d\r\n%s\r\n' % (len(b), b)
        s.sendall(req)
        line = f.readline()
        if line.startswith(b'*'):
            n = int(line[1:])
            out = []
            for _ in range(n):
                f.readline()
                out.append(f.readline().rstrip(b'\r\n'))
            return out
        if line.startswith(b'$'):
            n = int(line[1:])
            return [b'' if n < 0 else f.read(n + 2).rstrip(b'\r\n')]
        return [line.rstrip(b'\r\n')]
    if pw:
        cmd('AUTH', pw)
    rows = cmd('LRANGE', 'novawaf:ips:alerts', '0', '30')
    target = sys.argv[1].encode()
    hit = any(target in r for r in rows)
    sys.exit(0 if hit else 1)
except SystemExit:
    raise
except Exception as e:
    sys.stderr.write('redis check error: %s\n' % e)
    sys.exit(2)
PY
    then alert_ok=1; break; fi
    sleep 0.5
done
[ "$alert_ok" -eq 1 ] && ok "告警含源 IP $IP_C（键 novawaf:ips:alerts）" || bad "未在 Redis 找到告警"

hdr "T7 fail-open（引擎被杀后直通）"
PIDF=/run/novawaf/bridge-nfq.pid
if [ -f "$PIDF" ]; then kill "$(cat "$PIDF")" 2>/dev/null; fi
sleep 0.5
c4="$(code "http://$IP_S:$PORT/")"
[ "$c4" = "200" ] && ok "引擎停止后流量自动直通（200）" || bad "引擎停止后流量中断（code=$c4）"
# 重新拉起，供后续检查
NOVA_BRIDGE_PORTS="$PORT" NOVA_BRIDGE_LOG="$LOG" \
    bash "$REPO_ROOT/bridge/bridge_setup.sh" veth-cb veth-sb >/dev/null 2>&1 || true
sleep 0.5

hdr "T8 管理口隔离"
mapfile -t ENS < <(ip -o link show master "$BR" 2>/dev/null | awk -F': ' '{print $2}')
n_ports="${#ENS[@]}"
has_mgmt=0
for e in "${ENS[@]:-}"; do
    [ "$e" = "enp2s0" ] && has_mgmt=1
done
[ "$n_ports" -eq 2 ] && ok "br0 仅含 2 个业务口: ${ENS[*]}" || bad "br0 端口数 $n_ports"
[ "$has_mgmt" -eq 0 ] && ok "管理口未入桥" || bad "管理口被误加入桥"

hdr "T10 keep-alive 复用连接：二次请求仍受检"
out=$(ip netns exec "$NS_C" curl -s -o /dev/null -w '%{http_code} ' --max-time 4 \
      "http://$IP_S:$PORT/" "http://$IP_S:$PORT/?q='a'='a" 2>/dev/null)
echo "    codes: [$out]"
first=$(echo "$out" | awk '{print $1}')
second=$(echo "$out" | awk '{print $2}')
[ "$first" = "200" ] && ok "同连接首个请求 200" || bad "同连接首个请求 $first"
[ "${second:-000}" != "200" ] && ok "同连接第二个攻击请求被拦（${second:-无响应}）" || bad "同连接第二个请求未被拦"

hdr "T9 一键回滚（摘桥恢复直通）"
bash "$REPO_ROOT/bridge/bridge_rollback.sh" --full >/dev/null 2>&1
if ip link show "$BR" >/dev/null 2>&1; then bad "br0 未拆除"; else ok "br0 已拆除"; fi
if nft list table bridge novawaf >/dev/null 2>&1; then bad "nft 表残留"; else ok "nft 表已清理"; fi
ip link show veth-cb >/dev/null 2>&1 && ok "业务口已回到 root ns 直通形态" || bad "业务口丢失"

kill "$ORIGIN_PID" 2>/dev/null

hdr "结果"
echo "  PASS=$PASS  FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && { echo "ALL OK"; exit 0; } || { echo "存在失败项"; exit 1; }
