// NovaWAF - 旁路镜像（SPAN / TAP）检测引擎
//
// 部署形态：交换机镜像口（或分光 TAP）把流量**复制**到本机抓包网卡。
// 本进程只在旁路"听"流量：混杂模式抓包 → TCP 流重组 → HTTP 解析 →
// 复用现有检测流水线（novawaf/detect/pipeline.h，与 8099 反代同一套检测器）→
// 命中即写 Redis novawaf:ips:alerts；链路本身完全不串接，源站与客户端零感知。
//
// 设计要点：
//  - 抓包：AF_PACKET 原始套接字 + PACKET_MR_PROMISC，SO_RCVBUFFORCE 16MB，
//    poll + 批量 recvfrom（单次系统调用处理多包），不做 RX_RING 以保持零依赖。
//  - 分发：按**对称四元组哈希**把包投递给 N 个 Worker（C→S 与 S→C 必落同一 Worker，
//    保证双向重组正确），整批 swap 入队，把锁竞争摊薄到 64 包一次。
//  - 重组：每 Worker 独立 FlowTable（无锁），单向 StreamBuffer 处理乱序/重传/空洞；
//    HTTP 增量状态机支持 Content-Length 与 chunked、keep-alive 多请求。
//  - 告警：直接复用 IpsAlertSink（同一 Redis 键、同一 JSON 结构、同样 30s 去重），
//    仅把 action 标签标为 alert（旁路不阻断），控制台语义不失真。
//  - 联动阻断（默认 off，可独立启停）：
//      * reset：以 S→C 方向注入 TCP RST（best-effort，从 SPAN_INJECT_IFACE 发出）
//      * fw   ：把源 IP 写入 novawaf:fw:ban（复用 fw_enforcer 消费链路与格式）
//    开关来自 /run/novawaf/span.block，500ms 轮询 + SIGHUP 立即生效，无需重启进程。
//  - fail-open：抓包权限/网卡异常只影响自身；引擎崩溃不影响业务（旁路天然如此）。
#include "novawaf/core/secrets.h"
#include "novawaf/detect/http_model.h"
#include "novawaf/detect/ips_engine.h"
#include "novawaf/detect/pipeline.h"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

// ============================ 配置 ============================
struct Config {
    std::vector<std::string> ifaces;     // 抓包口（镜像口，可多口）
    std::unordered_set<uint16_t> ports;  // 被保护服务端口（用于判定客户端方向）
    int workers = 2;                     // Worker 线程数
    size_t maxFlows = 32768;             // 每 Worker 流表上限
    int idleSec = 120;                   // 流闲置回收（秒）
    int reqTimeoutMs = 3000;             // 请求拼装超时（超时按已收前缀部分检测）
    size_t maxHeader = 32768;            // 单请求头上限
    size_t maxBody = 262144;             // 单请求体上限（超出按部分检测）
    std::string blockFile = "/run/novawaf/span.block";
    std::string injectIface;             // RST 注入网卡（空=抓包口）
    std::string realipHeader;            // 真实客户端 IP 头（如 X-Forwarded-For，默认空）
    std::string alertAction = "alert";   // 告警 action 标签
    std::string confPath;
    bool verbose = false;
};

Config g_cfg;

// ============================ 统计 ============================
struct Stats {
    std::atomic<uint64_t> pkts{0};
    std::atomic<uint64_t> bytes{0};
    std::atomic<uint64_t> requests{0};
    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> nonHttp{0};
    std::atomic<uint64_t> truncated{0};
    std::atomic<uint64_t> rst{0};
    std::atomic<uint64_t> fw{0};
    std::atomic<uint64_t> dropped{0};
};
Stats g_stats;

std::atomic<bool> g_running{true};
std::atomic<int> g_blockMode{0};  // bit0=reset, bit1=fw

int64_t nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::string toLower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string ipText(uint32_t beIp) {
    char b[INET_ADDRSTRLEN] = {0};
    in_addr a{};
    a.s_addr = beIp;
    ::inet_ntop(AF_INET, &a, b, sizeof(b));
    return b;
}

// ============================ 配置解析 ============================
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string unquote(const std::string& s) {
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') ||
                          (s.front() == '\'' && s.back() == '\'')))
        return s.substr(1, s.size() - 2);
    return s;
}

std::vector<std::string> splitList(const std::string& s, const char* seps) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (std::strchr(seps, c)) {
            if (!cur.empty()) out.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!trim(cur).empty()) out.push_back(trim(cur));
    return out;
}

// 配置模板为 shell 风格 KEY=VALUE（便于 source 与人工编辑），此处只做最小解析
void applyKey(const std::string& k, const std::string& v) {
    if (k == "SPAN_IFACES") g_cfg.ifaces = splitList(v, ", ");
    else if (k == "SPAN_PORTS") {
        g_cfg.ports.clear();
        for (auto& p : splitList(v, ", "))
            if (!p.empty()) g_cfg.ports.insert((uint16_t)std::atoi(p.c_str()));
    } else if (k == "SPAN_WORKERS") g_cfg.workers = std::max(1, std::atoi(v.c_str()));
    else if (k == "SPAN_MAX_FLOWS") g_cfg.maxFlows = (size_t)std::max(256, std::atoi(v.c_str()));
    else if (k == "SPAN_IDLE_TIMEOUT") g_cfg.idleSec = std::max(10, std::atoi(v.c_str()));
    else if (k == "SPAN_REQ_TIMEOUT_MS") g_cfg.reqTimeoutMs = std::max(50, std::atoi(v.c_str()));
    else if (k == "SPAN_MAX_HEADER") g_cfg.maxHeader = (size_t)std::max(1024, std::atoi(v.c_str()));
    else if (k == "SPAN_MAX_BODY") g_cfg.maxBody = (size_t)std::max(1024, std::atoi(v.c_str()));
    else if (k == "SPAN_BLOCK_FILE") g_cfg.blockFile = v;
    else if (k == "SPAN_INJECT_IFACE") g_cfg.injectIface = v;
    else if (k == "SPAN_REALIP_HEADER") g_cfg.realipHeader = v;
    else if (k == "SPAN_ALERT_ACTION") g_cfg.alertAction = v;
    else if (k == "SPAN_VERBOSE") g_cfg.verbose = (v == "1");
}

bool loadConf(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f) return false;
    char line[1024];
    while (std::fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        if (s.empty() || s[0] == '#') continue;
        size_t eq = s.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(s.substr(0, eq));
        std::string v = unquote(trim(s.substr(eq + 1)));
        applyKey(k, v);
    }
    std::fclose(f);
    return true;
}

// ============================ 二层/三层解析 ============================
struct L4View {
    uint32_t srcIp = 0, dstIp = 0;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0, ackSeq = 0;
    uint8_t tcpFlags = 0;
    const uint8_t* payload = nullptr;
    size_t payloadLen = 0;
    bool hasEth = false;
    uint8_t srcMac[6] = {0};
    uint8_t dstMac[6] = {0};
};

// 以太（含 VLAN/QinQ）→ IPv4 → TCP；分片/非 TCP/非 IPv4 一律 false（旁路直接忽略）
bool parseFrame(const uint8_t* d, size_t n, L4View& out) {
    if (n < 14) return false;
    uint16_t ethertype = (uint16_t)((d[12] << 8) | d[13]);
    size_t off = 14;
    std::memcpy(out.dstMac, d, 6);
    std::memcpy(out.srcMac, d + 6, 6);
    out.hasEth = true;
    while (ethertype == 0x8100 || ethertype == 0x88A8 || ethertype == 0x9100) {
        if (n < off + 4) return false;
        ethertype = (uint16_t)((d[off + 2] << 8) | d[off + 3]);
        off += 4;
    }
    if (ethertype != 0x0800) return false;  // 仅 IPv4
    if (n < off + 20) return false;
    const uint8_t* ip = d + off;
    size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
    if (ihl < 20 || n < off + ihl) return false;
    if (ip[9] != 6) return false;  // 仅 TCP
    uint16_t frag = (uint16_t)((ip[6] << 8) | ip[7]);
    if ((frag & 0x1fff) != 0 || (frag & 0x2000) != 0) return false;  // 分片忽略
    uint16_t totLen = (uint16_t)((ip[2] << 8) | ip[3]);
    std::memcpy(&out.srcIp, ip + 12, 4);
    std::memcpy(&out.dstIp, ip + 16, 4);
    const uint8_t* tcp = ip + ihl;
    size_t avail = n - off - ihl;
    if (totLen >= ihl && totLen - ihl < avail) avail = totLen - ihl;  // 去掉以太填充
    if (avail < 20) return false;
    size_t thl = (size_t)(tcp[12] >> 4) * 4;
    if (thl < 20 || avail < thl) return false;
    out.sport = (uint16_t)((tcp[0] << 8) | tcp[1]);
    out.dport = (uint16_t)((tcp[2] << 8) | tcp[3]);
    out.seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
              ((uint32_t)tcp[6] << 8) | (uint32_t)tcp[7];
    out.ackSeq = ((uint32_t)tcp[8] << 24) | ((uint32_t)tcp[9] << 16) |
                 ((uint32_t)tcp[10] << 8) | (uint32_t)tcp[11];
    out.tcpFlags = tcp[13];
    out.payload = tcp + thl;
    out.payloadLen = avail - thl;
    return true;
}

// ============================ 流键与方向判定 ============================
struct FlowKey {
    uint32_t cIp = 0, sIp = 0;
    uint16_t cPort = 0, sPort = 0;
    bool operator==(const FlowKey& o) const {
        return cIp == o.cIp && sIp == o.sIp && cPort == o.cPort && sPort == o.sPort;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        size_t h = (size_t)k.cIp * 0x9E3779B1u;
        h ^= ((size_t)k.sIp + 0x7F4A7C15u + (h << 6) + (h >> 2));
        h ^= ((size_t)k.cPort << 16) ^ (size_t)k.sPort;
        return h;
    }
};

// 客户端方向判定：优先用配置的服务端口；未命中则按"端口大者为客户端"启发式。
// 返回 false 表示该包不属于受监控端口，直接丢弃（旁路只关心被保护服务）。
bool classify(const L4View& l4, FlowKey& key, bool& fromClient) {
    bool dSrv = g_cfg.ports.count(l4.dport) > 0;
    bool sSrv = g_cfg.ports.count(l4.sport) > 0;
    bool cliIsSrc;
    if (dSrv && !sSrv) cliIsSrc = true;
    else if (sSrv && !dSrv) cliIsSrc = false;
    else if (dSrv && sSrv) cliIsSrc = (l4.dport > l4.sport);  // 两侧都命中：端口大者为客户端
    else if (!g_cfg.ports.empty()) return false;              // 与受保护端口无关
    else cliIsSrc = (l4.sport > l4.dport);
    if (cliIsSrc) {
        key.cIp = l4.srcIp; key.sIp = l4.dstIp;
        key.cPort = l4.sport; key.sPort = l4.dport;
    } else {
        key.cIp = l4.dstIp; key.sIp = l4.srcIp;
        key.cPort = l4.dport; key.sPort = l4.sport;
    }
    fromClient = cliIsSrc;
    return true;
}

// 对称哈希：C→S 与 S→C 的哈希必须相同，才能保证落同一 Worker 完成双向重组
size_t symHash(const FlowKey& k) {
    size_t a = (size_t)k.cIp ^ ((size_t)k.cPort << 16);
    size_t b = (size_t)k.sIp ^ ((size_t)k.sPort << 16);
    size_t h = a + b * 0x9E3779B1u;
    h ^= (h >> 13);
    return h;
}

// ============================ TCP 单向重组 ============================
class StreamBuffer {
public:
    void unsync() {
        synced_ = false;
        pending_.clear();
        pendingBytes_ = 0;
    }

    template <typename Sink>
    void feed(uint32_t seq, const uint8_t* d, size_t n, Sink&& sink) {
        if (n == 0) return;
        if (!synced_) {
            synced_ = true;
            expected_ = seq;
        }
        int32_t diff = (int32_t)(seq - expected_);
        if (diff == 0) {
            sink(d, n);
            expected_ += (uint32_t)n;
            drain(sink);
        } else if (diff < 0) {  // 重传：裁掉已消费部分
            uint32_t back = (uint32_t)(-(int64_t)diff);
            if (back >= n) return;
            sink(d + back, n - back);
            expected_ += (uint32_t)(n - back);
            drain(sink);
        } else {  // 乱序：缓存等待空洞补齐
            if (pending_.size() > kMaxGap || pendingBytes_ + n > kMaxPending) {
                pending_.clear();
                pendingBytes_ = 0;
                g_stats.dropped.fetch_add(1, std::memory_order_relaxed);
                return;  // 空洞过大：放弃本段，等后续数据重新同步
            }
            if (pending_.find(seq) == pending_.end()) {
                pending_.emplace(seq, std::string((const char*)d, n));
                pendingBytes_ += n;
            }
        }
    }

private:
    template <typename Sink>
    void drain(Sink&& sink) {
        for (;;) {
            auto it = pending_.find(expected_);
            if (it == pending_.end()) break;
            sink((const uint8_t*)it->second.data(), it->second.size());
            expected_ += (uint32_t)it->second.size();
            pendingBytes_ -= it->second.size();
            pending_.erase(it);
        }
    }
    static constexpr size_t kMaxGap = 256;
    static constexpr size_t kMaxPending = 512 * 1024;
    bool synced_ = false;
    uint32_t expected_ = 0;
    std::map<uint32_t, std::string> pending_;
    size_t pendingBytes_ = 0;
};

// ============================ HTTP 增量解析 ============================
struct HttpMessage {
    std::string method, target, version, body;
    std::vector<std::pair<std::string, std::string>> headers;
    bool truncated = false;
};

bool isHttpMethodToken(const std::string& s) {
    static const char* kMethods[] = {"GET",    "POST",  "HEAD",  "PUT",   "DELETE",
                                     "OPTIONS", "PATCH", "TRACE", "CONNECT", "PROPFIND",
                                     "COPY",   "MOVE",  "PROPPATCH", "MKCOL", "LOCK",
                                     "UNLOCK", "REPORT", "SEARCH", "PRI"};
    for (const char* m : kMethods)
        if (s == m) return true;
    return false;
}

// 解析 "METHOD TARGET VERSION" + 头块（已去掉结尾空行）
bool parseHead(std::string_view head, HttpMessage& m) {
    size_t le = head.find('\n');
    std::string_view line = head.substr(0, le == std::string::npos ? head.size() : le);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    size_t s1 = line.find(' ');
    if (s1 == std::string_view::npos) return false;
    size_t s2 = line.find(' ', s1 + 1);
    if (s2 == std::string_view::npos) return false;
    m.method.assign(line.substr(0, s1));
    m.target.assign(line.substr(s1 + 1, s2 - s1 - 1));
    m.version.assign(line.substr(s2 + 1));
    if (!isHttpMethodToken(m.method)) return false;
    if (le == std::string_view::npos) return true;

    size_t pos = le + 1;
    while (pos < head.size()) {
        size_t e = head.find('\n', pos);
        std::string_view h = head.substr(pos, e == std::string_view::npos
                                                  ? std::string_view::npos
                                                  : e - pos);
        if (!h.empty() && h.back() == '\r') h.remove_suffix(1);
        if (!h.empty()) {
            size_t c = h.find(':');
            if (c != std::string_view::npos) {
                std::string name(h.substr(0, c));
                size_t vs = h.find_first_not_of(" \t", c + 1);
                std::string val = vs == std::string_view::npos
                                      ? std::string()
                                      : std::string(h.substr(vs));
                m.headers.emplace_back(std::move(name), std::move(val));
            }
        }
        if (e == std::string_view::npos) break;
        pos = e + 1;
    }
    return true;
}

std::string headerCi(const HttpMessage& m, const std::string& key) {
    for (const auto& kv : m.headers) {
        if (kv.first.size() != key.size()) continue;
        bool eq = true;
        for (size_t i = 0; i < key.size(); ++i)
            if (std::tolower((unsigned char)kv.first[i]) !=
                std::tolower((unsigned char)key[i])) {
                eq = false;
                break;
            }
        if (eq) return kv.second;
    }
    return {};
}

// 请求级增量状态机：Head →（FixedBody | ChunkBody）→ Head，支持 keep-alive 连续请求
class HttpParser {
public:
    void reset() {
        st_ = St::Head;
        buf_.clear();
        cur_ = HttpMessage();
        body_.clear();
        bodyNeed_ = 0;
        bodyGot_ = 0;
    }

    template <typename F>
    bool feed(const uint8_t* d, size_t n, F&& onReq) {
        if (st_ == St::Dead || n == 0) return st_ != St::Dead;
        if (buf_.size() + n > kMaxBuf) {  // 防内存放大：丢弃最旧一半
            buf_.erase(0, buf_.size() > kMaxBuf / 2 ? buf_.size() - kMaxBuf / 2 : 0);
            truncated_ = true;
        }
        buf_.append((const char*)d, n);
        parse(onReq);
        return st_ != St::Dead;
    }

    // 是否有尚未成型的请求数据（用于超时后"部分检测"）
    bool pending() const { return st_ == St::Head && !buf_.empty(); }

    bool takePartial(HttpMessage& m) {
        if (st_ != St::Head || buf_.empty()) return false;
        size_t he = buf_.find("\r\n\r\n");
        if (he == std::string::npos) he = buf_.find("\n\n");
        std::string_view head = he == std::string::npos
                                    ? std::string_view(buf_)
                                    : std::string_view(buf_).substr(0, he);
        if (!parseHead(head, m)) return false;
        m.truncated = truncated_ || he == std::string::npos;
        return true;
    }

    bool dead() const { return st_ == St::Dead; }

private:
    enum class St { Head, FixedBody, ChunkBody, Dead };
    static constexpr size_t kMaxBuf = 1024 * 1024;

    template <typename F>
    void parse(F&& onReq) {
        for (;;) {
            if (st_ == St::Dead) return;
            if (st_ == St::Head) {
                size_t he = buf_.find("\r\n\r\n");
                size_t sep = 4;
                if (he == std::string::npos) {
                    size_t alt = buf_.find("\n\n");
                    if (alt != std::string::npos) { he = alt; sep = 2; }
                }
                if (he == std::string::npos) {
                    // 前缀不像 HTTP（TLS/SSH/二进制）：整条流放弃解析，避免误判随机字节
                    if (buf_.size() >= 4) {
                        size_t sp = buf_.find(' ');
                        if (sp == std::string::npos || sp == 0 || sp > 16 ||
                            !isHttpMethodToken(buf_.substr(0, sp))) {
                            st_ = St::Dead;
                            buf_.clear();
                            g_stats.nonHttp.fetch_add(1, std::memory_order_relaxed);
                            return;
                        }
                    }
                    if (buf_.size() > g_cfg.maxHeader) {  // 头过大：按部分请求检测后放弃
                        HttpMessage m;
                        if (parseHead(buf_, m)) {
                            m.truncated = true;
                            onReq(m);
                        }
                        st_ = St::Dead;
                        buf_.clear();
                        g_stats.truncated.fetch_add(1, std::memory_order_relaxed);
                    }
                    return;
                }
                HttpMessage m;
                if (!parseHead(std::string_view(buf_).substr(0, he), m)) {
                    st_ = St::Dead;
                    buf_.clear();
                    g_stats.nonHttp.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                buf_.erase(0, he + sep);
                cur_ = std::move(m);
                body_.clear();
                bool chunked = false;
                size_t cl = 0;
                for (const auto& kv : cur_.headers) {
                    std::string k = toLower(kv.first);
                    if (k == "content-length") {
                        char* endp = nullptr;
                        unsigned long long v = std::strtoull(kv.second.c_str(), &endp, 10);
                        cl = (size_t)v;
                    } else if (k == "transfer-encoding" &&
                               toLower(kv.second).find("chunked") != std::string::npos) {
                        chunked = true;
                    }
                }
                if (!chunked && cl == 0) {
                    onReq(cur_);
                    cur_ = HttpMessage();
                    continue;
                }
                if (chunked) { st_ = St::ChunkBody; continue; }
                bodyNeed_ = std::min(cl, g_cfg.maxBody);
                bodyGot_ = 0;
                if (cl > g_cfg.maxBody) cur_.truncated = true;
                st_ = St::FixedBody;
                continue;
            }
            if (st_ == St::FixedBody) {
                size_t need = bodyNeed_ - bodyGot_;
                size_t take = std::min(need, buf_.size());
                if (take) {
                    body_.append(buf_, 0, take);
                    buf_.erase(0, take);
                    bodyGot_ += take;
                }
                if (bodyGot_ < bodyNeed_) return;  // 等待更多数据
                cur_.body = std::move(body_);
                onReq(cur_);
                cur_ = HttpMessage();
                st_ = St::Head;
                continue;
            }
            // ChunkBody
            size_t e = buf_.find("\r\n");
            if (e == std::string::npos) {
                if (buf_.size() > 128) { st_ = St::Dead; buf_.clear(); }
                return;
            }
            std::string szLine = buf_.substr(0, e);
            size_t semi = szLine.find(';');
            if (semi != std::string::npos) szLine.resize(semi);
            unsigned long long sz = std::strtoull(szLine.c_str(), nullptr, 16);
            if (sz == 0) {  // 结束块 + trailer
                size_t tr = buf_.find("\r\n", e + 2);
                if (tr == std::string::npos) return;
                buf_.erase(0, tr + 2);
                cur_.body = std::move(body_);
                onReq(cur_);
                cur_ = HttpMessage();
                st_ = St::Head;
                continue;
            }
            if (buf_.size() < e + 2 + sz + 2) {
                if (body_.size() + sz > g_cfg.maxBody) {  // 超限：截断后放弃该请求
                    cur_.truncated = true;
                    st_ = St::Dead;
                    buf_.clear();
                    cur_ = HttpMessage();
                    g_stats.truncated.fetch_add(1, std::memory_order_relaxed);
                }
                return;
            }
            body_.append(buf_, e + 2, (size_t)sz);
            buf_.erase(0, e + 2 + (size_t)sz + 2);
            if (body_.size() > g_cfg.maxBody) {
                cur_.truncated = true;
                st_ = St::Dead;
                buf_.clear();
                cur_ = HttpMessage();
                g_stats.truncated.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
    }

    St st_ = St::Head;
    std::string buf_;
    HttpMessage cur_;
    std::string body_;
    size_t bodyNeed_ = 0, bodyGot_ = 0;
    bool truncated_ = false;
};

// ============================ 联动阻断（默认 off） ============================
// 独立于引擎内建 FwBanPoster：旁路进程启动时以 NOVA_FW_BAN_DISABLE=1 禁掉内建联动，
// 只有本队列在开关打开时才写 novawaf:fw:ban，确保"默认只告警"。
class FwQueue {
public:
    FwQueue() {
        if (const char* t = std::getenv("NOVA_SPAN_FW_TTL")) ttl_ = std::max(10, std::atoi(t));
    }
    void start() { th_ = std::thread([this] { run(); }); }
    void join() {
        if (th_.joinable()) th_.join();
    }

    void enqueue(const std::string& ip, const std::string& ruleId) {
        if (ip.empty() || ip == "127.0.0.1" || ip == "::1") return;
        std::lock_guard<std::mutex> lk(mtx_);
        int64_t now = (int64_t)std::time(nullptr);
        auto it = last_.find(ip);
        if (it != last_.end() && now - it->second < 60) return;  // 同 IP 60s 去重
        last_[ip] = now;
        q_.push_back(ip + "|" + std::to_string(now) + "|SPAN|" + ruleId + "|1|" +
                     std::to_string(ttl_));
        g_stats.fw.fetch_add(1, std::memory_order_relaxed);
    }

private:
    void run() {
        novawaf::RedisClient r;
        bool connected = false;
        while (g_running.load()) {
            std::vector<std::string> batch;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (!q_.empty()) batch.swap(q_);
                int64_t now = (int64_t)std::time(nullptr);
                for (auto it = last_.begin(); it != last_.end();) {
                    if (now - it->second > 600) it = last_.erase(it);
                    else ++it;
                }
            }
            if (!batch.empty()) {
                if (!connected || !r.connected()) {
                    const char* rh = std::getenv("NOVA_REDIS_HOST");
                    if (rh && *rh) {
                        int port = std::getenv("NOVA_REDIS_PORT")
                                       ? std::atoi(std::getenv("NOVA_REDIS_PORT"))
                                       : 6379;
                        const char* pass = novawaf::redisPassword();
                        int db = std::getenv("NOVA_REDIS_DB")
                                     ? std::atoi(std::getenv("NOVA_REDIS_DB"))
                                     : 0;
                        connected = r.connect(rh, port, pass ? pass : "", db, 1000);
                    }
                }
                if (connected) {
                    if (!r.rpushMulti("novawaf:fw:ban", batch)) connected = false;
                }
            }
            for (int i = 0; i < 10 && g_running.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    int ttl_ = 120;
    std::mutex mtx_;
    std::vector<std::string> q_;
    std::unordered_map<std::string, int64_t> last_;
    std::thread th_;
};

FwQueue g_fwq;

uint16_t checksum16(const uint8_t* d, size_t n, uint32_t init) {
    uint32_t s = init;
    for (size_t i = 0; i + 1 < n; i += 2) s += ((uint16_t)d[i] << 8) | d[i + 1];
    if (n & 1) s += (uint16_t)d[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

int g_sendFd = -1;
int g_injectIfindex = -1;
uint8_t g_selfMac[6] = {0};

// 以 S→C 方向注入 RST：seq 取客户端最近一次 ACK（即客户端期望的服务端下一序号），
// 否则按 RFC 5961 会被对端丢弃。best-effort：镜像口通常只收不发，故默认关闭。
void injectRst(const FlowKey& k, const uint8_t cliMac[6], bool hasMac, uint32_t srvSeq) {
    if (g_sendFd < 0 || g_injectIfindex <= 0) return;
    uint8_t f[54];
    std::memset(f, 0, sizeof(f));
    if (hasMac) std::memcpy(f, cliMac, 6);
    else std::memset(f, 0xff, 6);
    std::memcpy(f + 6, g_selfMac, 6);
    f[12] = 0x08;
    f[13] = 0x00;
    uint8_t* ip = f + 14;
    ip[0] = 0x45;
    ip[2] = 0;
    ip[3] = 40;
    ip[8] = 64;
    ip[9] = 6;
    std::memcpy(ip + 12, &k.sIp, 4);
    std::memcpy(ip + 16, &k.cIp, 4);
    uint16_t ipc = checksum16(ip, 20, 0);
    ip[10] = (uint8_t)(ipc >> 8);
    ip[11] = (uint8_t)ipc;
    uint8_t* tcp = ip + 20;
    tcp[0] = (uint8_t)(k.sPort >> 8);
    tcp[1] = (uint8_t)k.sPort;
    tcp[2] = (uint8_t)(k.cPort >> 8);
    tcp[3] = (uint8_t)k.cPort;
    tcp[4] = (uint8_t)(srvSeq >> 24);
    tcp[5] = (uint8_t)(srvSeq >> 16);
    tcp[6] = (uint8_t)(srvSeq >> 8);
    tcp[7] = (uint8_t)srvSeq;
    tcp[12] = 5 << 4;
    tcp[13] = 0x14;  // RST|ACK
    uint8_t pseudo[12];
    std::memcpy(pseudo, ip + 12, 8);
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10] = 0;
    pseudo[11] = 20;
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < sizeof(pseudo); i += 2)
        s += ((uint16_t)pseudo[i] << 8) | pseudo[i + 1];
    uint16_t tc = checksum16(tcp, 20, s);
    tcp[16] = (uint8_t)(tc >> 8);
    tcp[17] = (uint8_t)tc;

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = g_injectIfindex;
    sll.sll_halen = 6;
    std::memcpy(sll.sll_addr, f, 6);
    if (::sendto(g_sendFd, f, sizeof(f), 0, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) > 0)
        g_stats.rst.fetch_add(1, std::memory_order_relaxed);
}

// ============================ 引擎对接 ============================
novawaf::DetectionPipeline& pipeline() {
    static novawaf::DetectionPipeline p;
    return p;
}

void parseQueryParams(const std::string& q, novawaf::HttpRequest& req) {
    size_t pos = 0;
    int guard = 0;
    while (pos < q.size() && guard++ < 128) {
        size_t amp = q.find('&', pos);
        std::string kv = q.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
        if (!kv.empty()) {
            size_t eq = kv.find('=');
            if (eq == std::string::npos) req.queryParams.emplace_back(kv, std::string());
            else req.queryParams.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
}

struct Flow;

// ============================ 流表（每 Worker 独立，无锁） ============================
struct Flow {
    StreamBuffer cbuf;   // 客户端→服务端（请求重组）
    StreamBuffer sbuf;   // 服务端→客户端（仅维护序号，用于 RST 定位）
    HttpParser http;
    int64_t lastMs = 0;
    int64_t lastDataMs = 0;
    uint32_t cliSeq = 0;
    uint32_t srvNext = 0;  // 客户端期望的服务端下一序号（取自客户端 ACK）
    bool haveSrvNext = false;
    uint8_t cliMac[6] = {0};
    bool haveCliMac = false;
    bool httpDead = false;
    bool rstSent = false;
    std::list<FlowKey>::iterator lru;
};

class FlowTable {
public:
    Flow& get(const FlowKey& k, bool& created) {
        auto it = map_.find(k);
        if (it != map_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second.lru);
            created = false;
            return it->second;
        }
        if (map_.size() >= g_cfg.maxFlows) evict();
        lru_.push_front(k);
        Flow& f = map_[k];
        f.lru = lru_.begin();
        created = true;
        return f;
    }

    void erase(const FlowKey& k) {
        auto it = map_.find(k);
        if (it == map_.end()) return;
        lru_.erase(it->second.lru);
        map_.erase(it);
    }

    template <typename F>
    void forEach(F&& fn) {
        for (auto& kv : map_) fn(kv.first, kv.second);
    }

    size_t size() const { return map_.size(); }

private:
    void evict() {
        if (lru_.empty()) return;
        map_.erase(lru_.back());
        lru_.pop_back();
    }
    std::unordered_map<FlowKey, Flow, FlowKeyHash> map_;
    std::list<FlowKey> lru_;
};

// ============================ 包事件与 Worker 队列 ============================
struct PacketEvent {
    FlowKey key;
    bool fromClient = false;
    uint32_t seq = 0, ack = 0;
    uint8_t flags = 0;
    uint8_t srcMac[6] = {0};
    bool hasEth = false;
    std::string payload;
};

class Worker {
public:
    explicit Worker(int id) : id_(id) {}

    void start() { th_ = std::thread([this] { run(); }); }

    void join() {
        if (th_.joinable()) th_.join();
    }

    void push(std::vector<PacketEvent>& batch) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            q_.insert(q_.end(), std::make_move_iterator(batch.begin()),
                      std::make_move_iterator(batch.end()));
        }
        batch.clear();
        cv_.notify_one();
    }

    uint64_t processed() const { return processed_.load(std::memory_order_relaxed); }
    size_t flows() const { return flows_.size(); }

private:
    void run() {
        std::vector<PacketEvent> batch;
        int64_t lastTick = nowMs();
        while (g_running.load()) {
            {
                std::unique_lock<std::mutex> lk(mtx_);
                cv_.wait_for(lk, std::chrono::milliseconds(50),
                             [this] { return !q_.empty() || !g_running.load(); });
                if (!q_.empty()) batch.swap(q_);
            }
            if (!batch.empty()) {
                for (auto& ev : batch) handle(ev);
                processed_.fetch_add(batch.size(), std::memory_order_relaxed);
                batch.clear();
            }
            int64_t now = nowMs();
            if (now - lastTick >= 100) {
                lastTick = now;
                tick();
            }
        }
    }

    void tick() {
        int64_t now = nowMs();
        std::vector<FlowKey> dead;
        flows_.forEach([&](const FlowKey& k, Flow& f) {
            // 请求迟迟拼不完整（慢速攻击/分片投递）：按已收前缀做部分检测
            if (f.http.pending() && now - f.lastDataMs >= g_cfg.reqTimeoutMs) {
                HttpMessage m;
                if (f.http.takePartial(m)) inspect(m, k, f);
                f.http.reset();
            }
            if (now - f.lastMs > (int64_t)g_cfg.idleSec * 1000) dead.push_back(k);
        });
        for (auto& k : dead) flows_.erase(k);
    }

    void handle(PacketEvent& ev) {
        bool created = false;
        Flow& f = flows_.get(ev.key, created);
        f.lastMs = nowMs();
        if (ev.payload.empty()) {
            if (ev.flags & 0x01) {  // FIN：把未完成的请求做部分检测后回收
                HttpMessage m;
                if (f.http.takePartial(m)) inspect(m, ev.key, f);
                flows_.erase(ev.key);
            } else if (ev.flags & 0x04) {  // RST
                flows_.erase(ev.key);
            } else if ((ev.flags & 0x02) && ev.fromClient) {  // 客户端 SYN：新连接
                f.cbuf.unsync();
                f.sbuf.unsync();
                f.http.reset();
                f.httpDead = false;
                f.rstSent = false;
            }
            return;
        }

        if (ev.fromClient) {
            if (!f.haveCliMac && ev.hasEth) {
                std::memcpy(f.cliMac, ev.srcMac, 6);
                f.haveCliMac = true;
            }
            f.cliSeq = ev.seq;
            if (ev.ack) {  // 客户端 ACK 即服务端下一期望序号
                f.srvNext = ev.ack;
                f.haveSrvNext = true;
            }
            if (!f.httpDead) {
                f.lastDataMs = f.lastMs;
                FlowKey key = ev.key;
                auto sink = [this, &key, &f](const uint8_t* d, size_t n) {
                    bool ok = f.http.feed(d, n, [this, &key, &f](const HttpMessage& m) {
                        inspect(m, key, f);
                    });
                    if (!ok) f.httpDead = true;
                };
                f.cbuf.feed(ev.seq, (const uint8_t*)ev.payload.data(), ev.payload.size(), sink);
            }
        } else {
            f.sbuf.feed(ev.seq, (const uint8_t*)ev.payload.data(), ev.payload.size(),
                        [](const uint8_t*, size_t) {});
        }
    }

    void inspect(const HttpMessage& m, const FlowKey& k, Flow& f) {
        g_stats.requests.fetch_add(1, std::memory_order_relaxed);
        novawaf::HttpRequest req;
        req.method = m.method;
        req.version = m.version;
        req.body = m.body;
        size_t q = m.target.find('?');
        if (q == std::string::npos) {
            req.path = m.target;
        } else {
            req.path = m.target.substr(0, q);
            req.query = m.target.substr(q + 1);
        }
        parseQueryParams(req.query, req);
        for (const auto& kv : m.headers) {
            auto it = req.headers.find(kv.first);
            if (it == req.headers.end()) req.headers.emplace(kv.first, kv.second);
            else it->second += ", " + kv.second;  // 重复头合并，避免漏检
        }
        req.clientIp = ipText(k.cIp);
        if (!g_cfg.realipHeader.empty()) {
            std::string v = headerCi(m, g_cfg.realipHeader);
            size_t comma = v.find(',');
            if (comma != std::string::npos) v.resize(comma);
            v = trim(v);
            in_addr a{};
            if (!v.empty() && ::inet_pton(AF_INET, v.c_str(), &a) == 1) req.clientIp = v;
        }

        novawaf::DetectionResult res = pipeline().detect(req);
        if (!res.isBlocked()) return;
        g_stats.hits.fetch_add(1, std::memory_order_relaxed);
        // 通用检测器只返回判定，告警由调用方投递（与透明网桥模式一致）；
        // IPS 模块内部已投递的同类告警会被 IpsAlertSink 的 ip|rule 去重吸收。
        novawaf::IpsAlertSink::instance().post(
            req.clientIp, "block", res.ruleId, res.score, req.path, headerCi(m, "Host"),
            res.matched.empty() ? req.query : res.matched);
        int mode = g_blockMode.load(std::memory_order_relaxed);
        if ((mode & 1) && !f.rstSent) {
            f.rstSent = true;
            if (f.haveSrvNext) injectRst(k, f.cliMac, f.haveCliMac, f.srvNext);
        }
        if (mode & 2) g_fwq.enqueue(req.clientIp, res.ruleId);
        if (g_cfg.verbose)
            std::fprintf(stderr, "[span] HIT %s:%u %s %s -> %s score=%d path=%s\n",
                         req.clientIp.c_str(), (unsigned)k.sPort, m.method.c_str(),
                         res.ruleId.c_str(), (mode ? "BLOCK-LINK" : "ALERT-ONLY"),
                         res.score, req.path.c_str());
    }

    int id_;
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<PacketEvent> q_;
    FlowTable flows_;
    std::atomic<uint64_t> processed_{0};
    std::thread th_;
};

std::vector<std::unique_ptr<Worker>> g_workers;

// ============================ 抓包线程 ============================
int openCaptureSocket(const std::string& ifname) {
    unsigned ix = ::if_nametoindex(ifname.c_str());
    if (ix == 0) return -1;
    int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) return -1;
    int sz = 16 * 1024 * 1024;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof(sz)) < 0)
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ix;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0) {
        ::close(fd);
        return -1;
    }
    packet_mreq mr{};
    mr.mr_ifindex = (int)ix;
    mr.mr_type = PACKET_MR_PROMISC;
    ::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
    return fd;
}

void captureLoop(std::string ifname, int fd) {
    if (g_cfg.verbose)
        std::fprintf(stderr, "[span] 抓包线程启动 iface=%s fd=%d\n", ifname.c_str(), fd);
    std::vector<uint8_t> buf(65536);
    std::vector<std::vector<PacketEvent>> batches(g_workers.size());
    int nw = (int)g_workers.size();
    while (g_running.load()) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 200);
        if (pr <= 0) continue;
        for (int round = 0; round < 64 && g_running.load(); ++round) {
            ssize_t n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) break;
            L4View l4;
            if (!parseFrame(buf.data(), (size_t)n, l4)) continue;
            FlowKey key;
            bool fromClient = false;
            if (!classify(l4, key, fromClient)) continue;
            g_stats.pkts.fetch_add(1, std::memory_order_relaxed);
            g_stats.bytes.fetch_add((uint64_t)n, std::memory_order_relaxed);
            int w = (int)(symHash(key) % (size_t)nw);
            PacketEvent ev;
            ev.key = key;
            ev.fromClient = fromClient;
            ev.seq = l4.seq;
            ev.ack = l4.ackSeq;
            ev.flags = l4.tcpFlags;
            ev.hasEth = l4.hasEth;
            if (l4.hasEth) std::memcpy(ev.srcMac, l4.srcMac, 6);
            if (l4.payloadLen) {
                ev.payload.assign((const char*)l4.payload, l4.payloadLen);
            } else if (!(l4.tcpFlags & (0x01 | 0x02 | 0x04))) {
                continue;  // 纯 ACK 无需交给 Worker
            }
            batches[(size_t)w].push_back(std::move(ev));
            if (batches[(size_t)w].size() >= 64) g_workers[(size_t)w]->push(batches[(size_t)w]);
        }
        for (int i = 0; i < nw; ++i)
            if (!batches[(size_t)i].empty()) g_workers[(size_t)i]->push(batches[(size_t)i]);
    }
    ::close(fd);
}

// ============================ 配置热更 / 联动开关 ============================
int parseBlockMode(const std::string& raw) {
    std::string s = toLower(trim(raw));
    int m = 0;
    if (s == "1" || s == "on" || s == "reset") m |= 1;
    if (s == "fw" || s == "ban" || s == "firewall") m |= 2;
    if (s == "both" || s == "all" || s == "on+fw") m = 3;
    if (s == "off" || s == "0" || s == "none" || s.empty()) m = 0;
    return m;
}

std::string describeMode(int m) {
    if (m == 0) return "off";
    if (m == 1) return "reset";
    if (m == 2) return "fw";
    return "both";
}

int64_t fileMtime(const std::string& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return -1;
    return (int64_t)st.st_mtime;
}

void applyBlockModeFile(bool force) {
    static int64_t lastMtime = -2;
    int64_t mt = fileMtime(g_cfg.blockFile);
    if (!force && mt == lastMtime) return;
    lastMtime = mt;
    int mode = 0;
    if (mt >= 0) {
        FILE* f = std::fopen(g_cfg.blockFile.c_str(), "r");
        if (f) {
            char line[64] = {0};
            if (std::fgets(line, sizeof(line), f)) mode = parseBlockMode(line);
            std::fclose(f);
        }
    }
    int old = g_blockMode.exchange(mode);
    // 告警动作标签随联动状态调整：无联动=alert（只告警），有联动=block（已处置）
    novawaf::IpsAlertSink::instance().setActionLabel(mode ? "block" : g_cfg.alertAction);
    if (old != mode)
        std::printf("[span] 联动阻断开关: %s -> %s\n", describeMode(old).c_str(),
                    describeMode(mode).c_str());
    std::fflush(stdout);
}

void onSignal(int sig) {
    if (sig == SIGHUP) {
        // 只重读联动开关文件：网卡/端口/线程数需重启进程（避免运行期状态错乱）
        applyBlockModeFile(true);
        std::printf("[span] 已重读联动开关（SIGHUP）\n");
        std::fflush(stdout);
        return;
    }
    g_running.store(false);
}

void usage() {
    std::fprintf(stderr,
                 "用法: novawaf-span --conf <span.conf> [--iface a,b] [--ports 80,443]\n"
                 "       [--workers N] [--inject-iface IF] [--block-mode off|reset|fw|both] [-v]\n"
                 "环境变量: NOVA_REDIS_HOST/PORT/DB、NOVA_SPAN_BLOCK_FILE、NOVA_SPAN_VERBOSE=1\n");
}

// 从 Redis 读取与控制台一致的 IPS 策略（失败则用内置默认，绝不阻塞启动）
void loadIpsPolicy() {
    novawaf::RedisClient r;
    const char* rh = std::getenv("NOVA_REDIS_HOST");
    if (!rh || !*rh) return;
    int port = std::getenv("NOVA_REDIS_PORT") ? std::atoi(std::getenv("NOVA_REDIS_PORT")) : 6379;
    const char* pass = novawaf::redisPassword();
    int db = std::getenv("NOVA_REDIS_DB") ? std::atoi(std::getenv("NOVA_REDIS_DB")) : 0;
    if (!r.connect(rh, port, pass ? pass : "", db, 1000)) return;
    if (auto blob = r.get("novawaf:ips:policy")) novawaf::IpsEngine::instance().loadPolicy(*blob);
}

}  // namespace

int main(int argc, char** argv) {
    // 第一遍：先定位 --conf 作为基线，再由命令行参数覆盖
    std::string conf;
    for (int i = 1; i + 1 < argc; ++i)
        if (std::string(argv[i]) == "--conf") conf = argv[i + 1];
    if (!conf.empty()) {
        g_cfg.confPath = conf;
        if (!loadConf(conf)) {
            std::fprintf(stderr, "[span] 配置读取失败: %s\n", conf.c_str());
            return 1;
        }
    }
    if (const char* bf = std::getenv("NOVA_SPAN_BLOCK_FILE")) g_cfg.blockFile = bf;
    if (std::getenv("NOVA_SPAN_VERBOSE") && *std::getenv("NOVA_SPAN_VERBOSE") == '1')
        g_cfg.verbose = true;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--iface" && i + 1 < argc) g_cfg.ifaces = splitList(argv[++i], ", ");
        else if (a == "--ports" && i + 1 < argc) {
            g_cfg.ports.clear();
            for (auto& p : splitList(argv[++i], ", "))
                if (!p.empty()) g_cfg.ports.insert((uint16_t)std::atoi(p.c_str()));
        } else if (a == "--workers" && i + 1 < argc) g_cfg.workers = std::max(1, std::atoi(argv[++i]));
        else if (a == "--inject-iface" && i + 1 < argc) g_cfg.injectIface = argv[++i];
        else if (a == "--block-mode" && i + 1 < argc) {
            int m = parseBlockMode(argv[++i]);
            FILE* f = std::fopen(g_cfg.blockFile.c_str(), "w");
            if (f) {
                std::fprintf(f, "%s\n", describeMode(m).c_str());
                std::fclose(f);
            }
        } else if (a == "--conf" && i + 1 < argc) { ++i; }  // 已处理
        else if (a == "-v" || a == "--verbose") g_cfg.verbose = true;
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { usage(); return 2; }
    }

    if (g_cfg.ifaces.empty()) {
        std::fprintf(stderr, "[span] 未指定抓包网卡（--iface 或 SPAN_IFACES）\n");
        return 1;
    }
    if (g_cfg.ports.empty())
        std::fprintf(stderr, "[span] 警告: 未配置 SPAN_PORTS，将按端口启发式判定客户端方向\n");

    if (::geteuid() != 0) {
        std::fprintf(stderr, "[span] 需要 root（AF_PACKET 混杂模式抓包）\n");
        return 1;
    }
    ::signal(SIGINT, onSignal);
    ::signal(SIGTERM, onSignal);
    ::signal(SIGHUP, onSignal);
    ::signal(SIGPIPE, SIG_IGN);

    if (g_cfg.workers > 32) g_cfg.workers = 32;
    if (g_cfg.maxFlows < 1024) g_cfg.maxFlows = 1024;

    // RST 注入出口：默认复用抓包口；读取本机 MAC 作为源 MAC
    std::string injIf = g_cfg.injectIface.empty() ? g_cfg.ifaces.front() : g_cfg.injectIface;
    g_injectIfindex = (int)::if_nametoindex(injIf.c_str());
    {
        char path[256];
        std::snprintf(path, sizeof(path), "/sys/class/net/%s/address", injIf.c_str());
        if (FILE* f = std::fopen(path, "r")) {
            unsigned m[6] = {0};
            if (std::fscanf(f, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6)
                for (int i = 0; i < 6; ++i) g_selfMac[i] = (uint8_t)m[i];
            std::fclose(f);
        }
    }
    g_sendFd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (g_sendFd < 0) std::fprintf(stderr, "[span] 警告: RST 注入套接字创建失败\n");

    // 打开所有抓包口（任一失败即退出：SPAN 无抓包口等于空转）
    std::vector<std::pair<std::string, int>> fds;
    for (auto& ifn : g_cfg.ifaces) {
        int fd = openCaptureSocket(ifn);
        if (fd < 0) {
            std::fprintf(stderr, "[span] 打开抓包口失败: %s (%s)\n", ifn.c_str(),
                         std::strerror(errno));
            return 1;
        }
        fds.emplace_back(ifn, fd);
    }

    loadIpsPolicy();
    novawaf::IpsAlertSink::instance().setActionLabel(g_cfg.alertAction);
    g_fwq.start();
    for (int i = 0; i < g_cfg.workers; ++i) {
        g_workers.push_back(std::make_unique<Worker>(i));
        g_workers.back()->start();
    }
    applyBlockModeFile(true);

    std::printf("[span] 就绪：iface=");
    for (auto& kv : fds) std::printf("%s ", kv.first.c_str());
    std::printf("| workers=%d | ports=", g_cfg.workers);
    for (uint16_t p : g_cfg.ports) std::printf("%u ", (unsigned)p);
    std::printf("| block=%s | inject=%s | mode=旁路只告警\n",
                describeMode(g_blockMode.load()).c_str(), injIf.c_str());
    std::printf("[span] 不串接链路：本进程不转发、不改路由、不配地址，仅复制流量做检测\n");
    std::fflush(stdout);

    std::vector<std::thread> caps;
    for (auto& kv : fds) caps.emplace_back(captureLoop, kv.first, kv.second);

    int64_t lastStat = nowMs();
    while (g_running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        applyBlockModeFile(false);
        int64_t now = nowMs();
        if (now - lastStat >= 5000) {
            lastStat = now;
            uint64_t flows = 0;
            for (auto& w : g_workers) flows += w->flows();
            std::printf(
                "[span] pkts=%llu bytes=%llu reqs=%llu hits=%llu alerts=%llu flows=%llu "
                "nonHttp=%llu trunc=%llu rst=%llu fw=%llu block=%s\n",
                (unsigned long long)g_stats.pkts.load(),
                (unsigned long long)g_stats.bytes.load(),
                (unsigned long long)g_stats.requests.load(),
                (unsigned long long)g_stats.hits.load(),
                (unsigned long long)novawaf::IpsAlertSink::instance().posted(),
                (unsigned long long)flows, (unsigned long long)g_stats.nonHttp.load(),
                (unsigned long long)g_stats.truncated.load(),
                (unsigned long long)g_stats.rst.load(), (unsigned long long)g_stats.fw.load(),
                describeMode(g_blockMode.load()).c_str());
            std::fflush(stdout);
        }
    }

    for (auto& t : caps)
        if (t.joinable()) t.join();
    for (auto& w : g_workers) w->join();
    g_fwq.join();
    // 给告警投递线程留一个批次的时间落盘，避免退出丢最后几条
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    std::printf("[span] 停止完成（累计告警 %llu 条）\n",
                (unsigned long long)novawaf::IpsAlertSink::instance().posted());
    std::fflush(stdout);
    return 0;
}
