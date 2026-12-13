#!/usr/bin/env bash
# NovaWAF - 旁路镜像（SPAN / TAP）端到端验证
#
# 隔离拓扑（不触碰管理网卡、不改动任何真实链路）：
#   ns nvc10 ── veth-c | veth-cb ──[ nvasw0 模拟交换机 ]── veth-sb | veth-s ── ns nvs10
#   引擎在「镜像口」veth-cb / veth-sb 上混杂抓包（等价于交换机 SPAN 口复制双向流量）
#
# 验证项：
#   T0 构建 + 引擎启动（镜像口混杂、端口白名单）
#   T1 正常流量 20 次全 200，且零告警
#   T2 并发 40 次 / 10 并发全 200
#   T3 2MB 大响应字节数一致（不影响大流量）
#   T4 攻击 payload 触发告警（Redis novawaf:ips:alerts），且业务仍 200 —— 旁路不串接
#   T5 联动 off：无 RST、无 fw 封禁投递
#   T6 联动 reset：命中注入 RST（引擎 rst 计数增长）
#   T7 联动 fw：命中投递 novawaf:fw:ban（引擎 fw 计数增长）
#   T8 开关关闭后立即停止联动（独立启停）
#   T9 引擎进程被杀，业务零影响（旁路天然不依赖）
#   T10 非 HTTP 流量（SSH banner）不误判、不告警
#   T11 开关切换不重启进程（pid 不变）
#
# 用法：sudo bash span_verify.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NS_C=nvc10
NS_S=nvs10
BR=nvasw0
IP_C=10.99.7.1
IP_S=10.99.7.2
PORT=18084
WORK=/tmp/nova-span-verify
CONF="$WORK/span.conf"
LOG="$WORK/span.log"
PIDFILE=/run/novawaf/span.pid
BLOCKF=/run/novawaf/span.block
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $*"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $*"; }
hdr() { echo; echo "== $* =="; }

cleanup() {
    set +e
    SPAN_CONF="$CONF" bash "$REPO_ROOT/span/span_stop.sh" >/dev/null 2>&1
    kill "$ORIGIN_PID" 2>/dev/null
    ip link del veth-cb 2>/dev/null
    ip link del veth-sb 2>/dev/null
    ip link del "$BR" 2>/dev/null
    ip netns del "$NS_C" 2>/dev/null
    ip netns del "$NS_S" 2>/dev/null
    rm -rf "$WORK"
    echo "[verify] 清理完成"
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "需要 root"; exit 1; }
mkdir -p "$WORK"

# ---------------- Redis 探针（复用 secrets_tool 取密码） ----------------
cat > "$WORK/redis.py" <<'PY'
import os, sys, socket

def connect():
    pw = os.environ.get('NOVA_REDIS_PASS', '')
    if not pw:
        try:
            sys.path.insert(0, '/home/mao/novawaf/scripts')
            from secrets_tool import get_secret
            pw = get_secret('NOVA_REDIS_PASS') or ''
        except Exception:
            pw = ''
    s = socket.create_connection(('127.0.0.1', 6379), 3)
    f = s.makefile('rb')
    def reply():
        line = f.readline()
        if not line:
            raise RuntimeError('eof')
        t, body = line[:1], line[1:-2]
        if t == b'*':
            n = int(body)
            return [reply() for _ in range(n)] if n >= 0 else None
        if t == b'$':
            n = int(body)
            if n < 0:
                return None
            data = f.read(n); f.read(2); return data
        if t == b':':
            return int(body)
        return body
    def cmd(*args):
        req = ('*%d\r\n' % len(args)).encode()
        for a in args:
            b = a if isinstance(a, bytes) else str(a).encode()
            req += b'$%d\r\n' % len(b) + b + b'\r\n'
        s.sendall(req)
        return reply()
    if pw:
        cmd('AUTH', pw)
    return cmd

def main():
    cmd = connect()
    op = sys.argv[1]
    if op == 'alerts':
        rows = cmd('LRANGE', 'novawaf:ips:alerts', '0', '-1') or []
        sub = sys.argv[2].encode() if len(sys.argv) > 2 else b''
        print(sum(1 for r in rows if sub in r))
    elif op == 'alerts-tail':
        for r in (cmd('LRANGE', 'novawaf:ips:alerts', '0', '5') or []):
            print(r.decode('utf-8', 'replace'))
    elif op == 'fwlen':
        print(cmd('LLEN', 'novawaf:fw:ban'))
    elif op == 'fwtail':
        for r in (cmd('LRANGE', 'novawaf:fw:ban', '0', '20') or []):
            print(r.decode('utf-8', 'replace'))
    else:
        return 2
    return 0

sys.exit(main())
PY
redis_probe() { python3 "$WORK/redis.py" "$@" 2>/dev/null || echo "ERR"; }

hdr "T0 构建与启动"
bash "$REPO_ROOT/span/build_span.sh" >/dev/null || { echo "编译失败"; exit 1; }
[ -x "$REPO_ROOT/span/novawaf-span" ] && ok "编译产物存在" || { bad "编译产物缺失"; exit 1; }

# 隔离拓扑：nvasw0 模拟交换机，两个业务口都作为"镜像口"被抓包
for ns in "$NS_C" "$NS_S"; do ip netns del "$ns" 2>/dev/null; done
ip link del "$BR" 2>/dev/null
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
ip link add "$BR" type bridge
ip link set "$BR" type bridge stp_state 0 forward_delay 0
ip link set veth-cb master "$BR" up
ip link set veth-sb master "$BR" up
ip link set "$BR" up
mkdir -p "$WORK/docroot"
echo "hello-novawaf-span" > "$WORK/docroot/index.html"
dd if=/dev/zero of="$WORK/docroot/big.bin" bs=1M count=2 status=none
ip netns exec "$NS_S" python3 -m http.server "$PORT" --bind "$IP_S" --directory "$WORK/docroot" \
    >"$WORK/origin.log" 2>&1 &
ORIGIN_PID=$!
for _ in $(seq 1 60); do
    ip netns exec "$NS_S" curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$PORT/" && break
    sleep 0.1
done
ok "源站就绪（$NS_S $IP_S:$PORT），客户端 $IP_C"

cat > "$CONF" <<EOF
SPAN_IFACES="veth-cb,veth-sb"
SPAN_PORTS="$PORT"
SPAN_WORKERS=2
SPAN_MAX_FLOWS=8192
SPAN_IDLE_TIMEOUT=30
SPAN_REQ_TIMEOUT_MS=2000
SPAN_BLOCK_FILE=$BLOCKF
SPAN_INJECT_IFACE="veth-cb"
SPAN_FW_TTL=60
SPAN_ALERT_ACTION=alert
SPAN_VERBOSE=1
SPAN_LOG=$LOG
SPAN_STATE_DIR=/run/novawaf
NOVA_REDIS_HOST=127.0.0.1
NOVA_REDIS_PORT=6379
NOVA_REDIS_DB=0
EOF
rm -f "$PIDFILE" /run/novawaf/span.state
echo off > "$BLOCKF"
SPAN_CONF="$CONF" bash "$REPO_ROOT/span/span_start.sh" >/dev/null 2>&1 || { tail -n 20 "$LOG"; exit 1; }
EPID="$(cat "$PIDFILE" 2>/dev/null || true)"
[ -n "$EPID" ] && kill -0 "$EPID" 2>/dev/null && ok "引擎运行中 pid=$EPID" || { bad "引擎未运行"; exit 1; }
ip -o link show veth-cb | grep -q PROMISC && ok "镜像口 veth-cb 处于混杂模式" || bad "镜像口未开混杂"
grep -q 'mode=旁路只告警' "$LOG" && ok "启动声明旁路只告警" || bad "启动日志异常"

code() { ip netns exec "$NS_C" curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$1"; }
att()  { ip netns exec "$NS_C" curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$1"; }
stat_of() {  # 从引擎统计行取某计数（每 5s 打印一次）
    local k="$1" last=""
    last="$(grep -o "$k=[0-9]*" "$LOG" 2>/dev/null | tail -1 | cut -d= -f2)"
    echo "${last:-0}"
}
wait_stat() { sleep "${1:-6}"; }

hdr "T1 正常流量 20 次（零中断、零告警）"
base_alerts="$(redis_probe alerts "$IP_C")"
fail1=0
for i in $(seq 1 20); do
    c="$(code "http://$IP_S:$PORT/")"
    [ "$c" = "200" ] || { fail1=$((fail1+1)); echo "    #$i -> $c"; }
done
[ "$fail1" -eq 0 ] && ok "20/20 返回 200" || bad "$fail1 次非 200"
wait_stat 6
now_alerts="$(redis_probe alerts "$IP_C")"
if [ "$base_alerts" = "ERR" ] || [ "$now_alerts" = "ERR" ]; then
    bad "Redis 不可用，无法校验告警（后续告警项一并受限）"
elif [ "$now_alerts" -eq "$base_alerts" ]; then
    ok "正常流量未产生新告警（$now_alerts 条，与基线一致）"
else
    bad "正常流量误告警：$base_alerts -> $now_alerts"
fi

hdr "T2 并发 40 次 / 10 并发"
seq 1 40 | xargs -P 10 -I{} sh -c \
    "ip netns exec $NS_C curl -s -o /dev/null -w '%{http_code}\n' --max-time 4 http://$IP_S:$PORT/" \
    > "$WORK/par.txt" 2>/dev/null
n200=$(grep -c '^200$' "$WORK/par.txt" || true)
[ "${n200:-0}" -eq 40 ] && ok "40/40 并发请求 200" || bad "并发成功 $n200/40"

hdr "T3 2MB 大响应"
sz=$(ip netns exec "$NS_C" curl -s -o /dev/null -w '%{size_download}' --max-time 10 \
     "http://$IP_S:$PORT/big.bin")
[ "${sz:-0}" -eq 2097152 ] && ok "下载 2097152 字节（一致）" || bad "下载字节数 $sz"

hdr "T4 攻击流量触发告警（业务仍 200：旁路不串接）"
b4="$(redis_probe alerts "$IP_C")"
codes=""
codes+="$(att "http://$IP_S:$PORT/?id=1%27%20OR%20%271%27=%271") "
codes+="$(att "http://$IP_S:$PORT/?q=1%20union%20select%201,2") "
codes+="$(att "http://$IP_S:$PORT/?s=%3Cscript%3Ealert(1)%3C/script%3E")"
echo "    attack codes: [$codes]"
all200=1
for c in $codes; do [ "$c" = "200" ] || all200=0; done
[ "$all200" -eq 1 ] && ok "攻击请求仍返回 200（链路未被串接/阻断）" || bad "攻击请求返回码异常: $codes"
sleep 2
a4="$(redis_probe alerts "$IP_C")"
if [ "$b4" != "ERR" ] && [ "$a4" != "ERR" ] && [ "$a4" -gt "$b4" ]; then
    ok "告警已写入 novawaf:ips:alerts（$b4 -> $a4）"
else
    bad "未产生告警（$b4 -> $a4）"
    redis_probe alerts-tail | sed 's/^/    /' || true
fi
grep -q "\"ip\":\"$IP_C\"" <(redis_probe alerts-tail) 2>/dev/null && \
    ok "告警中携带源 IP $IP_C" || true

hdr "T5 联动 off：不注入 RST、不投递封禁"
wait_stat 6
rst_off="$(stat_of rst)"; fw_off="$(stat_of fw)"
[ "$rst_off" = "0" ] && ok "rst=0（未注入 RST）" || bad "rst=$rst_off"
[ "$fw_off" = "0" ] && ok "fw=0（未投递封禁）" || bad "fw=$fw_off"

hdr "T6 联动 reset：命中注入 TCP RST"
bash "$REPO_ROOT/span/span_block.sh" reset >/dev/null 2>&1 || SPAN_CONF="$CONF" bash "$REPO_ROOT/span/span_block.sh" reset >/dev/null 2>&1
grep -q 'reset' "$BLOCKF" && ok "开关已置为 reset" || bad "开关未写入: $(cat "$BLOCKF" 2>/dev/null)"
code "http://$IP_S:$PORT/?f=../../../../etc/passwd" >/dev/null
wait_stat 6
rst_on="$(stat_of rst)"
[ "${rst_on:-0}" -ge 1 ] && ok "rst=$rst_on（RST 已注入）" || bad "rst=$rst_on（未注入 RST）"

hdr "T7 联动 fw：命中投递 novawaf:fw:ban"
bash "$REPO_ROOT/span/span_block.sh" fw >/dev/null 2>&1
grep -q 'fw' "$BLOCKF" && ok "开关已置为 fw" || bad "开关未写入"
code "http://$IP_S:$PORT/?cmd=%3Bcat%20/etc/passwd" >/dev/null
wait_stat 6
fw_on="$(stat_of fw)"
[ "${fw_on:-0}" -ge 1 ] && ok "fw=$fw_on（封禁已投递）" || bad "fw=$fw_on（未投递封禁）"

hdr "T8 开关关闭后联动立即停止（独立启停）"
bash "$REPO_ROOT/span/span_block.sh" off >/dev/null 2>&1
grep -q 'off' "$BLOCKF" && ok "开关已置为 off" || bad "开关未置 off"
wait_stat 6
rst_a="$(stat_of rst)"; fw_a="$(stat_of fw)"
code "http://$IP_S:$PORT/?id=1%27%20OR%20%271%27=%271" >/dev/null
wait_stat 6
rst_b="$(stat_of rst)"; fw_b="$(stat_of fw)"
[ "$rst_a" = "$rst_b" ] && ok "关闭后 rst 不再增长（$rst_a）" || bad "关闭后 rst 仍增长 $rst_a -> $rst_b"
[ "$fw_a" = "$fw_b" ] && ok "关闭后 fw 不再增长（$fw_a）" || bad "关闭后 fw 仍增长 $fw_a -> $fw_b"

hdr "T9 引擎进程被杀，业务零影响"
kill "$EPID" 2>/dev/null
sleep 1
c9="$(code "http://$IP_S:$PORT/")"
[ "$c9" = "200" ] && ok "引擎停止后业务仍 200（旁路不依赖）" || bad "引擎停止后业务异常 code=$c9"

hdr "T10 非 HTTP 流量不误判"
SPAN_CONF="$CONF" bash "$REPO_ROOT/span/span_start.sh" >/dev/null 2>&1
EPID="$(cat "$PIDFILE" 2>/dev/null || true)"
sleep 1
b10="$(redis_probe alerts "$IP_C")"
ip netns exec "$NS_C" python3 - "$IP_S" "$PORT" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)
s.sendall(b'SSH-2.0-NovaProbe\r\n')
s.close()
PY
sleep 3
a10="$(redis_probe alerts "$IP_C")"
if [ "$b10" = "ERR" ] || [ "$a10" = "ERR" ]; then
    bad "Redis 不可用，无法校验"
elif [ "$a10" -eq "$b10" ]; then
    ok "非 HTTP 流量未产生告警（$a10）"
else
    bad "非 HTTP 流量误告警 $b10 -> $a10"
fi

hdr "T11 开关切换不重启进程"
pid_before="$(cat "$PIDFILE" 2>/dev/null || true)"
bash "$REPO_ROOT/span/span_block.sh" reset >/dev/null 2>&1
sleep 0.5
bash "$REPO_ROOT/span/span_block.sh" off >/dev/null 2>&1
pid_after="$(cat "$PIDFILE" 2>/dev/null || true)"
[ -n "$pid_before" ] && [ "$pid_before" = "$pid_after" ] && kill -0 "$pid_after" 2>/dev/null \
    && ok "pid 未变（$pid_after），开关热生效" || bad "开关切换导致进程变化 $pid_before -> $pid_after"

hdr "T12 停止脚本与清理"
SPAN_CONF="$CONF" bash "$REPO_ROOT/span/span_stop.sh" >/dev/null 2>&1
if [ -f "$PIDFILE" ]; then bad "pidfile 残留"; else ok "引擎已停止、pidfile 已清理"; fi
ip -o link show veth-cb 2>/dev/null | grep -q PROMISC && bad "混杂模式未还原" || ok "混杂模式已还原"
grep -q off "$BLOCKF" 2>/dev/null && ok "联动开关已复位 off" || bad "联动开关未复位"

hdr "结果"
echo "  PASS=$PASS  FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && { echo "ALL OK"; exit 0; } || { echo "存在失败项"; exit 1; }
