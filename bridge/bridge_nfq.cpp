// NovaWAF - 透明网桥 NFQUEUE 用户态引擎
// 部署形态：二层串接（ip link add br0 type bridge），nftables `table bridge novawaf`
// 在 forward 钩子把业务端口 TCP 流量 queue 到本进程；本进程解出 HTTP 请求后
// 复用现有检测流水线（novawaf/detect/pipeline.h，与 8099 反代完全同一套检测器），
// 判定为攻击则 drop（可选 reject），并复用 IpsAlertSink 写 novawaf:ips:alerts。
//
// 设计要点：
//  - 零第三方依赖：直接走 NETLINK_NETFILTER 实现 NFQUEUE 协议（本机无 libnetfilter_queue）
//  - 先聚合后裁决：同一连接的首个请求在用户态“暂扣”至多 8 个包 / 16KB / 100ms，
//    凑齐请求行+头(+小 body) 再一次性放行或丢弃，避免“半截请求已到源站”的漏判
//  - fail-open 三重保障：nft 规则 `queue ... bypass`、非 HTTP 流量直接放行、进程退出前放行暂扣包
//  - 裁决三种出路：accept（放行）/ drop（默认阻断）/ reject（drop + 尽力注入 TCP RST）
//  - 热路径无阻塞：告警走 IpsAlertSink 异步队列；日志按秒聚合，不逐包打印
#include "novawaf/core/secrets.h"
#include "novawaf/detect/http_model.h"
#include "novawaf/detect/ips_engine.h"
#include "novawaf/detect/pipeline.h"

#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

// ---- netlink attribute 兼容层 ----
// 部分发行版 uapi 只暴露 nfnetlink_queue.h，不提供内核内部 NLA_* 宏，这里补齐
#ifndef NLA_ALIGNTO
#define NLA_ALIGNTO 4
#endif
#ifndef NLA_ALIGN
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))
#endif
#ifndef NLA_HDRLEN
#define NLA_HDRLEN ((int)NLA_ALIGN(sizeof(nlattr)))
#endif
#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK 0x3fff
#endif
static inline bool nla_ok(const nlattr* nla, int rem) {
    return rem >= (int)sizeof(nlattr) && nla->nla_len >= sizeof(nlattr) &&
           (int)nla->nla_len <= rem;
}
static inline nlattr* nla_next(const nlattr* nla, int& rem) {
    int tot = NLA_ALIGN(nla->nla_len);
    rem -= tot;
    return reinterpret_cast<nlattr*>(reinterpret_cast<char*>(const_cast<nlattr*>(nla)) + tot);
}
static inline void* nla_data(const nlattr* nla) {
    return reinterpret_cast<char*>(const_cast<nlattr*>(nla)) + NLA_HDRLEN;
}

std::atomic<bool> g_running{true};
int g_fd = -1;
uint32_t g_seq = 1;
uint16_t g_qnum = 1;
int g_maxHoldPkts = 8;          // 单个请求最多暂扣的包数
size_t g_maxHoldBytes = 16 * 1024;
int g_holdMs = 100;             // 暂扣超时（毫秒）
bool g_dryRun = false;          // 只记录不丢包（灰度上线用）
bool g_reject = false;          // 命中后写 nft blk 集合，让后续连接收到 RST
bool g_verbose = false;

// ---------------- 统计 ----------------
struct Stats {
    std::atomic<uint64_t> pkts{0}, inspected{0}, held{0}, dropped{0}, allowed{0},
        nonHttp{0}, bypass{0}, alerts{0};
    std::atomic<uint64_t> verdictFail{0};
};
Stats g_stats;

// ---------------- netlink 基础 ----------------
bool nlOpen() {
    g_fd = ::socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (g_fd < 0) {
        std::perror("[bridge] socket(NETLINK_NETFILTER)");
        return false;
    }
    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    sa.nl_pid = (uint32_t)::getpid();  // 每进程唯一端口号，避免与其它 NFQUEUE 使用者冲突
    if (::bind(g_fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) < 0) {
        std::perror("[bridge] bind(netlink)");
        ::close(g_fd);
        g_fd = -1;
        return false;
    }
    return true;
}

size_t putAttr(char* buf, size_t off, uint16_t type, const void* payload, uint16_t plen) {
    auto* a = reinterpret_cast<nlattr*>(buf + off);
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + plen);
    if (plen) std::memcpy(buf + off + NLA_HDRLEN, payload, plen);
    return off + NLA_ALIGN(a->nla_len);
}

// 发送并等待 ACK（用于 config 类消息）；成功返回 true
bool nlSendAck(nlmsghdr* nlh) {
    if (::send(g_fd, nlh, nlh->nlmsg_len, 0) < 0) return false;
    char rbuf[8192];
    for (;;) {
        ssize_t n = ::recv(g_fd, rbuf, sizeof(rbuf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        ssize_t rem = n;
        for (auto* h = reinterpret_cast<nlmsghdr*>(rbuf); NLMSG_OK(h, rem);
             h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != nlh->nlmsg_seq) continue;
            if (h->nlmsg_type == NLMSG_ERROR) {
                auto* e = reinterpret_cast<nlmsgerr*>(NLMSG_DATA(h));
                if (e->error != 0) {
                    std::fprintf(stderr, "[bridge] netlink ack error: %s\n",
                                 std::strerror(-e->error));
                    return false;
                }
                return true;
            }
        }
    }
}

// 队列绑定：AF_BRIDGE 的 PF_BIND 在 4.x+ 内核是 no-op，失败忽略；队列 BIND 必须成功
bool nfqBind(uint16_t qnum) {
    auto sendCfg = [&](uint8_t cmd, uint8_t family, uint16_t resId, bool withParams,
                       bool requireAck) -> bool {
        char buf[512];
        std::memset(buf, 0, sizeof(buf));
        auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
        nlh->nlmsg_len = NLMSG_LENGTH(sizeof(nfgenmsg));
        nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
        nlh->nlmsg_flags = NLM_F_REQUEST | (requireAck ? NLM_F_ACK : 0);
        nlh->nlmsg_seq = g_seq++;
        nlh->nlmsg_pid = (uint32_t)::getpid();
        auto* nfg = reinterpret_cast<nfgenmsg*>(NLMSG_DATA(nlh));
        nfg->nfgen_family = family;
        nfg->version = NFNETLINK_V0;
        nfg->res_id = htons(resId);
        size_t off = NLMSG_ALIGN(nlh->nlmsg_len);
        // 注意：NFQA_CFG_CMD 必须是 4 字节 struct nfqnl_msg_config_cmd（command/pad/pf），
        // 只发 1 字节 u8 会被内核策略校验拒绝并返回 -ERANGE（实测）。
        nfqnl_msg_config_cmd cmdAttr{};
        cmdAttr.command = cmd;
        cmdAttr.pf = htons(family);
        off = putAttr(buf, off, NFQA_CFG_CMD, &cmdAttr, sizeof(cmdAttr));
        if (withParams) {
            nfqnl_msg_config_params p{};
            p.copy_range = htonl(0xFFFB);  // 内核上界 NFQNL_MAX_COPY_RANGE = 0xffff - NLA_HDRLEN
            p.copy_mode = NFQNL_COPY_PACKET;
            off = putAttr(buf, off, NFQA_CFG_PARAMS, &p, sizeof(p));
            // 不发 NFQA_CFG_FLAGS：实测本内核单独设置 flags 返回 EINVAL（需配套 MASK）；
            // fail-open 由 nft 规则的 `queue ... bypass` 保证，无需队列级标志。
            uint32_t maxlen = htonl(4096);
            off = putAttr(buf, off, NFQA_CFG_QUEUE_MAXLEN, &maxlen, sizeof(maxlen));
        }
        nlh->nlmsg_len = (uint32_t)off;
        if (!requireAck) {
            return ::send(g_fd, nlh, nlh->nlmsg_len, 0) >= 0;
        }
        return nlSendAck(nlh);
    };

    // PF_UNBIND/PF_BIND（历史兼容，新内核 no-op）
    sendCfg(NFQNL_CFG_CMD_PF_UNBIND, AF_BRIDGE, 0, false, false);
    sendCfg(NFQNL_CFG_CMD_PF_BIND, AF_BRIDGE, 0, false, false);
    // 队列绑定
    return sendCfg(NFQNL_CFG_CMD_BIND, AF_UNSPEC, qnum, true, true);
}

// ---------------- 包解析 ----------------
struct VerdictPacket {
    uint32_t id = 0;
    uint16_t hwproto = 0;
    uint8_t hook = 0;
};

bool nfqVerdict(const VerdictPacket& vp, uint32_t verdict) {
    char buf[256];
    std::memset(buf, 0, sizeof(buf));
    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(nfgenmsg));
    nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = g_seq++;
    nlh->nlmsg_pid = (uint32_t)::getpid();
    auto* nfg = reinterpret_cast<nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_BRIDGE;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(g_qnum);
    size_t off = NLMSG_ALIGN(nlh->nlmsg_len);
    // 现代内核的裁决头是 8 字节 {verdict, id}（NFQA_VERDICT_HDR），
    // 只发 4 字节 verdict 会被内核丢弃，导致包永久滞留在队列（实测表现为业务全超时）。
    nfqnl_msg_verdict_hdr vh{};
    vh.verdict = htonl(verdict);
    vh.id = htonl(vp.id);
    off = putAttr(buf, off, NFQA_VERDICT_HDR, &vh, sizeof(vh));
    nlh->nlmsg_len = (uint32_t)off;
    if (::send(g_fd, nlh, nlh->nlmsg_len, 0) < 0) {
        g_stats.verdictFail.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    return true;
}

struct L4View {
    uint32_t srcIp = 0, dstIp = 0;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0;
    uint32_t ackSeq = 0;
    uint8_t tcpFlags = 0;
    const uint8_t* payload = nullptr;
    size_t payloadLen = 0;
};

// 以太 → IPv4 → TCP（仅首片；分片/非 TCP/非 IPv4 一律返回 false → 调用方放行）
// 注意：bridge 家族的 NFQUEUE 交付的是**纯 IP 包（无以太头）**，实测首字节即 0x45；
// 同时保留以太头解析以兼容 ip/inet 家族或不同内核行为。
bool parseFrame(const uint8_t* d, size_t n, L4View& out) {
    if (n < 20) return false;
    size_t off = 0;
    if ((d[0] >> 4) == 4) {
        off = 0;  // 已经是 IP 包
    } else {
        if (n < 14) return false;
        uint16_t ethertype = (uint16_t)((d[12] << 8) | d[13]);
        off = 14;
        while (ethertype == 0x8100 || ethertype == 0x88A8 || ethertype == 0x9100) {
            if (n < off + 4) return false;
            ethertype = (uint16_t)((d[off + 2] << 8) | d[off + 3]);
            off += 4;
        }
        if (ethertype != 0x0800) return false;  // 仅 IPv4
    }
    if (n < off + 20) return false;
    const uint8_t* ip = d + off;
    size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
    if (ihl < 20 || n < off + ihl) return false;
    if (ip[9] != 6) return false;  // 仅 TCP
    uint16_t frag = (uint16_t)((ip[6] << 8) | ip[7]);
    if ((frag & 0x1fff) != 0 || (frag & 0x2000) != 0) return false;  // 分片放行
    std::memcpy(&out.srcIp, ip + 12, 4);
    std::memcpy(&out.dstIp, ip + 16, 4);
    const uint8_t* tcp = ip + ihl;
    size_t avail = n - off - ihl;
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

// ---------------- HTTP 请求解析（仅需请求行/头/小 body；不做 chunked 解码） ----------------
struct HttpView {
    std::string method, target, version, body;
    std::vector<std::pair<std::string, std::string>> headers;
    bool complete = false;
    bool validLine = false;
};

bool isHttpMethodToken(const std::string& s) {
    static const char* kMethods[] = {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS",
                                     "PATCH", "TRACE", "CONNECT", "PROPFIND", "PRI"};
    for (const char* m : kMethods)
        if (s == m) return true;
    return false;
}

// 首包前几个字节快速判断是否 HTTP；非 HTTP（TLS/SSH/任意二进制）交给内核直通
bool looksHttpPrefix(const std::string& buf) {
    if (buf.size() < 4) return true;  // 数据太少，先等着
    size_t sp = buf.find(' ');
    if (sp == std::string::npos || sp == 0 || sp > 12) return false;
    return isHttpMethodToken(buf.substr(0, sp));
}

bool parseHttp(const std::string& buf, HttpView& v) {
    size_t hdrEnd = buf.find("\r\n\r\n");
    std::string head;
    size_t bodyOff = 0;
    if (hdrEnd == std::string::npos) {
        // 兼容只有 \n 的简化请求
        size_t alt = buf.find("\n\n");
        if (alt == std::string::npos) {
            head = buf;  // 未收全，先解析已有部分
        } else {
            head = buf.substr(0, alt);
            bodyOff = alt + 2;
        }
    } else {
        head = buf.substr(0, hdrEnd);
        bodyOff = hdrEnd + 4;
    }
    size_t lineEnd = head.find('\n');
    std::string line = head.substr(0, lineEnd == std::string::npos ? head.size() : lineEnd);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    size_t s1 = line.find(' ');
    size_t s2 = (s1 == std::string::npos) ? std::string::npos : line.find(' ', s1 + 1);
    if (s1 == std::string::npos || s2 == std::string::npos) return false;
    v.method = line.substr(0, s1);
    v.target = line.substr(s1 + 1, s2 - s1 - 1);
    v.version = line.substr(s2 + 1);
    v.validLine = true;
    if (lineEnd == std::string::npos) return true;  // 只有请求行

    size_t pos = lineEnd + 1;
    size_t contentLen = 0;
    bool hasLen = false;
    while (pos < head.size()) {
        size_t e = head.find('\n', pos);
        std::string h = head.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
        if (!h.empty() && h.back() == '\r') h.pop_back();
        if (!h.empty()) {
            size_t c = h.find(':');
            if (c != std::string::npos) {
                std::string name = h.substr(0, c);
                size_t vs = h.find_first_not_of(" \t", c + 1);
                std::string val = vs == std::string::npos ? "" : h.substr(vs);
                std::string lower;
                lower.reserve(name.size());
                for (char ch : name) lower.push_back((char)std::tolower((unsigned char)ch));
                if (lower == "content-length") {
                    contentLen = (size_t)std::strtoul(val.c_str(), nullptr, 10);
                    hasLen = true;
                }
                v.headers.emplace_back(std::move(name), std::move(val));
            }
        }
        if (e == std::string::npos) break;
        pos = e + 1;
    }
    size_t availBody = buf.size() > bodyOff ? buf.size() - bodyOff : 0;
    size_t take = hasLen ? std::min(contentLen, availBody) : std::min(availBody, (size_t)1024 * 1024);
    v.body.assign(buf, bodyOff, take);
    v.complete = (hdrEnd != std::string::npos) && (!hasLen || availBody >= contentLen);
    return true;
}

std::string headerCi(const HttpView& v, const std::string& key) {
    for (const auto& kv : v.headers) {
        if (kv.first.size() != key.size()) continue;
        bool eq = true;
        for (size_t i = 0; i < key.size(); ++i) {
            if (std::tolower((unsigned char)kv.first[i]) !=
                std::tolower((unsigned char)key[i])) {
                eq = false;
                break;
            }
        }
        if (eq) return kv.second;
    }
    return {};
}

std::string ipText(uint32_t beIp) {
    char b[INET_ADDRSTRLEN] = {0};
    in_addr a{};
    a.s_addr = beIp;
    ::inet_ntop(AF_INET, &a, b, sizeof(b));
    return b;
}

// 命中后向客户端注入 TCP RST（bridge 家族不支持 nft reject，用原始帧实现 reject 语义）
// 有以太头时交换 MAC 回收；只有 IP 包时（bridge 家族实测形态）用广播以太封装，客户端 IP 栈仍会接收。
void sendTcpRst(const uint8_t* frame, size_t frameLen, const L4View& l4, int ifindex) {
    if (ifindex <= 0 || frameLen < 20) return;
    uint8_t f[54];
    std::memset(f, 0, sizeof(f));
    bool hasEth = ((frame[0] >> 4) != 4) && frameLen >= 14;
    if (hasEth) {
        std::memcpy(f, frame + 6, 6);      // dst mac = 原 src
        std::memcpy(f + 6, frame, 6);      // src mac = 原 dst
    } else {
        std::memset(f, 0xff, 6);           // dst mac = 广播
        f[6] = 0x02; f[11] = 0x01;         // 本地管理源 MAC
    }
    f[12] = 0x08; f[13] = 0x00;
    uint8_t* ip = f + 14;
    std::memset(ip, 0, 20);
    ip[0] = 0x45; ip[3] = 40; ip[8] = 64; ip[9] = 6;
    uint32_t srcIp = l4.dstIp, dstIp = l4.srcIp;   // 反向：服务端 → 客户端
    std::memcpy(ip + 12, &srcIp, 4);
    std::memcpy(ip + 16, &dstIp, 4);
    auto csum = [](const uint8_t* d, size_t n, uint32_t init) {
        uint32_t s = init;
        for (size_t i = 0; i + 1 < n; i += 2) s += ((uint16_t)d[i] << 8) | d[i + 1];
        if (n & 1) s += (uint16_t)d[n - 1] << 8;
        while (s >> 16) s = (s & 0xffff) + (s >> 16);
        return (uint16_t)~s;
    };
    uint16_t ipc = csum(ip, 20, 0);
    ip[10] = (uint8_t)(ipc >> 8); ip[11] = (uint8_t)ipc;
    uint8_t* tcp = ip + 20;
    std::memset(tcp, 0, 20);
    tcp[0] = (uint8_t)(l4.dport >> 8); tcp[1] = (uint8_t)l4.dport;   // sport = 原 dport
    tcp[2] = (uint8_t)(l4.sport >> 8); tcp[3] = (uint8_t)l4.sport;   // dport = 原 sport
    // 反向 RST 的 seq 必须是客户端期望的“服务端下一个序号”，即本包的 ack_seq；
    // 否则客户端按 RFC 5961 丢弃（此前用 seq+len 导致 RST 无效、客户端挂到超时）。
    uint32_t seq = l4.ackSeq;
    uint32_t ack = l4.seq + (uint32_t)l4.payloadLen;
    tcp[4] = (uint8_t)(seq >> 24); tcp[5] = (uint8_t)(seq >> 16);
    tcp[6] = (uint8_t)(seq >> 8);  tcp[7] = (uint8_t)seq;
    tcp[8] = (uint8_t)(ack >> 24); tcp[9] = (uint8_t)(ack >> 16);
    tcp[10] = (uint8_t)(ack >> 8); tcp[11] = (uint8_t)ack;
    tcp[12] = 5 << 4;   // data offset 20
    tcp[13] = 0x14;     // RST | ACK
    uint8_t pseudo[12];
    std::memcpy(pseudo, ip + 12, 8);
    pseudo[8] = 0; pseudo[9] = 6; pseudo[10] = 0; pseudo[11] = 20;
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < sizeof(pseudo); i += 2) s += ((uint16_t)pseudo[i] << 8) | pseudo[i + 1];
    uint16_t tc = csum(tcp, 20, s);
    tcp[16] = (uint8_t)(tc >> 8); tcp[17] = (uint8_t)tc;

    // 发送目标：入端口 + 网桥所有业务口 + 桥设备本身（bridge 家族实测 NFQA_IFINDEX_INDEV 返回 br0，
    // 拿不到真实业务口，必须枚举 /sys/class/net/<br>/brif 才能保证 RST 回到客户端）。
    std::vector<int> targets;
    if (ifindex > 0) targets.push_back(ifindex);
    const char* br = std::getenv("NOVA_BRIDGE_NAME");
    if (!br || !*br) br = "br0";
    std::string brifDir = std::string("/sys/class/net/") + br + "/brif";
    if (DIR* d = ::opendir(brifDir.c_str())) {
        while (dirent* e = ::readdir(d)) {
            if (e->d_name[0] == '.') continue;
            int ix = (int)::if_nametoindex(e->d_name);
            if (ix > 0) targets.push_back(ix);
        }
        ::closedir(d);
    }
    if (int ix = (int)::if_nametoindex(br); ix > 0) targets.push_back(ix);

    int sfd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sfd < 0) return;
    if (g_verbose) {
        std::string names;
        for (int ix : targets) {
            char ifn[IFNAMSIZ] = {0};
            if_indextoname((unsigned)ix, ifn);
            names += std::string(ifn) + " ";
        }
        std::fprintf(stderr, "[bridge] RST -> %s:%u seq=%u ports=[%s]\n", ipText(dstIp).c_str(),
                     (unsigned)l4.sport, seq, names.c_str());
    }
    int sent = 0;
    for (int ix : targets) {
        sockaddr_ll sll{};
        sll.sll_family = AF_PACKET;
        sll.sll_ifindex = ix;
        sll.sll_halen = 6;
        std::memcpy(sll.sll_addr, f, 6);
        if (::sendto(sfd, f, sizeof(f), 0, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) > 0)
            ++sent;
    }
    ::close(sfd);
    if (g_verbose && sent == 0) std::fprintf(stderr, "[bridge] RST 发送失败（无可用端口）\n");
}

// ---------------- 流表 ----------------
struct FlowKey {
    uint32_t src = 0, dst = 0;
    uint16_t sport = 0, dport = 0;
    bool operator==(const FlowKey& o) const {
        return src == o.src && dst == o.dst && sport == o.sport && dport == o.dport;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        size_t h = (size_t)k.src * 1000003u ^ ((size_t)k.dst << 1);
        h ^= ((size_t)k.sport << 16) ^ (size_t)k.dport;
        return h;
    }
};

struct Flow {
    std::string buf;
    uint32_t nextSeq = 0;
    bool seqInit = false;
    bool allowed = false;
    bool blocked = false;
    bool http = false;   // 已确认是 HTTP 流（非 HTTP 流永不复检，避免误判随机字节）
    std::vector<VerdictPacket> held;
    int64_t firstHoldMs = 0;
    int64_t lastMs = 0;
};

std::unordered_map<FlowKey, Flow, FlowKeyHash> g_flows;

int64_t nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

novawaf::DetectionPipeline& pipeline() {
    static novawaf::DetectionPipeline p;
    return p;
}

void releaseHeld(Flow& f, uint32_t verdict) {
    for (const auto& vp : f.held) nfqVerdict(vp, verdict);
    f.held.clear();
    f.firstHoldMs = 0;
}

// 裁决：用已聚合的请求前缀跑现有检测流水线
void decide(FlowKey key, Flow& f, bool forcePartial, const uint8_t* frame = nullptr,
            size_t frameLen = 0, const L4View* l4 = nullptr, int ifindex = -1) {
    HttpView hv;
    bool parsed = parseHttp(f.buf, hv);
    if (!parsed || !hv.validLine) {
        // 解析不出请求行（极端分片/畸形）：fail-open
        if (forcePartial) {
            g_stats.bypass.fetch_add(1, std::memory_order_relaxed);
            releaseHeld(f, NF_ACCEPT);
            f.allowed = true;
        }
        return;
    }

    novawaf::HttpRequest req;
    req.method = hv.method;
    size_t q = hv.target.find('?');
    if (q == std::string::npos) {
        req.path = hv.target;
    } else {
        req.path = hv.target.substr(0, q);
        req.query = hv.target.substr(q + 1);
    }
    req.version = hv.version;
    req.body = hv.body;
    req.clientIp = ipText(key.src);
    for (const auto& kv : hv.headers) req.headers.emplace(kv.first, kv.second);

    auto res = pipeline().detect(req);
    g_stats.inspected.fetch_add(1, std::memory_order_relaxed);
    if (g_verbose)
        std::fprintf(stderr, "[bridge] INSPECT %s:%u target=%s -> %s %s\n", req.clientIp.c_str(),
                     (unsigned)key.dport, hv.target.c_str(), res.isBlocked() ? "BLOCK" : "PASS",
                     res.ruleId.c_str());

    if (res.isBlocked()) {
        g_stats.dropped.fetch_add(1, std::memory_order_relaxed);
        f.blocked = true;
        f.buf.clear();
        // 复用现有告警通道（novawaf:ips:alerts，异步批量写，同 IP+规则 30s 去重）
        std::string host = headerCi(hv, "Host");
        novawaf::IpsAlertSink::instance().post(req.clientIp, "block", res.ruleId, res.score,
                                              req.path, host, res.matched.size() ? res.matched
                                                                                 : req.query);
        g_stats.alerts.fetch_add(1, std::memory_order_relaxed);
        if (g_reject && frame && l4) sendTcpRst(frame, frameLen, *l4, ifindex);
        if (g_dryRun) {
            releaseHeld(f, NF_ACCEPT);  // 灰度：只告警不阻断
            f.blocked = false;
            f.allowed = true;
        } else {
            releaseHeld(f, NF_DROP);
            if (g_verbose)
                std::fprintf(stderr, "[bridge] DROP %s:%u %s rule=%s path=%s\n",
                             req.clientIp.c_str(), (unsigned)key.dport, hv.method.c_str(),
                             res.ruleId.c_str(), req.path.c_str());
        }
        return;
    }
    g_stats.allowed.fetch_add(1, std::memory_order_relaxed);
    f.allowed = true;
    f.buf.clear();
    releaseHeld(f, NF_ACCEPT);
}

// 载荷是否以 HTTP 方法名 + 空格开头（用于 keep-alive 连接上的新请求识别）
bool startsWithMethod(const uint8_t* d, size_t n) {
    if (n < 4) return false;
    size_t sp = 0;
    while (sp < n && sp < 12 && d[sp] != ' ') ++sp;
    if (sp == 0 || sp >= n || d[sp] != ' ') return false;
    return isHttpMethodToken(std::string(reinterpret_cast<const char*>(d), sp));
}

void handlePacket(const VerdictPacket& vp, const uint8_t* data, size_t len, int ifindex) {
    g_stats.pkts.fetch_add(1, std::memory_order_relaxed);
    L4View l4;
    if (!parseFrame(data, len, l4) || l4.payloadLen == 0) {
        if (g_verbose && (g_stats.pkts.load() % 50) == 1) {
            char hex[3 * 20 + 1] = {0};
            size_t n = std::min(len, (size_t)20);
            for (size_t i = 0; i < n; ++i) std::snprintf(hex + i * 3, 4, "%02x ", data[i]);
            std::fprintf(stderr, "[bridge] skip frame len=%zu ethertype=%04x hex=%s\n", len,
                         len >= 14 ? (unsigned)((data[12] << 8) | data[13]) : 0u, hex);
        }
        nfqVerdict(vp, NF_ACCEPT);
        return;
    }
    if (l4.tcpFlags & 0x04) {  // RST
        nfqVerdict(vp, NF_ACCEPT);
        return;
    }

    FlowKey key{l4.srcIp, l4.dstIp, l4.sport, l4.dport};
    Flow& f = g_flows[key];
    f.lastMs = nowMs();
    if (f.blocked) {
        if (g_dryRun) nfqVerdict(vp, NF_ACCEPT);
        else nfqVerdict(vp, NF_DROP);
        return;
    }
    // keep-alive 复用连接：放行过的 HTTP 流遇到新的请求起始行时重新进入检测，
    // 避免“首个请求干净 → 后续请求全部直通”的绕过。
    if (f.allowed && f.http && startsWithMethod(l4.payload, l4.payloadLen)) {
        f.allowed = false;
        f.buf.clear();
        f.nextSeq = l4.seq;
        f.seqInit = true;
    }
    if (f.allowed) {
        nfqVerdict(vp, NF_ACCEPT);
        return;
    }

    // 顺序重组（只处理首个请求，够了就放行）
    size_t off = 0;
    if (!f.seqInit) {
        f.nextSeq = l4.seq;
        f.seqInit = true;
    }
    if (l4.seq == f.nextSeq) {
        off = 0;
    } else if ((int32_t)(l4.seq - f.nextSeq) < 0) {
        uint32_t already = f.nextSeq - l4.seq;
        off = already >= l4.payloadLen ? l4.payloadLen : already;
    } else {
        f.buf.clear();  // 空洞：放弃重组，从新段开始（fail-open 优先）
        f.nextSeq = l4.seq;
        off = 0;
    }
    if (off < l4.payloadLen) {
        f.buf.append(reinterpret_cast<const char*>(l4.payload + off), l4.payloadLen - off);
        f.nextSeq = l4.seq + (uint32_t)l4.payloadLen;
    }

    if (f.held.empty()) f.firstHoldMs = nowMs();
    f.held.push_back(vp);
    g_stats.held.fetch_add(1, std::memory_order_relaxed);

    // 非 HTTP 流量（TLS/二进制）：立即放行整条流
    if (!looksHttpPrefix(f.buf)) {
        g_stats.nonHttp.fetch_add(1, std::memory_order_relaxed);
        f.allowed = true;
        releaseHeld(f, NF_ACCEPT);
        return;
    }
    f.http = true;
    if (f.buf.size() > 64 * 1024) {  // 超长请求（大上传）：放弃准确检测，放行
        g_stats.bypass.fetch_add(1, std::memory_order_relaxed);
        f.allowed = true;
        releaseHeld(f, NF_ACCEPT);
        return;
    }

    HttpView probe;
    bool parsed = parseHttp(f.buf, probe);
    if ((parsed && probe.complete) || f.buf.size() >= g_maxHoldBytes ||
        (int)f.held.size() >= g_maxHoldPkts) {
        decide(key, f, false, data, len, &l4, ifindex);
    }
}

// 超时未凑齐请求的暂扣包：按已收到的前缀裁决，避免无限挂起
void sweepHeld() {
    if (g_flows.empty()) return;
    int64_t now = nowMs();
    for (auto it = g_flows.begin(); it != g_flows.end();) {
        Flow& f = it->second;
        bool idle = now - f.lastMs > 120000;
        if (idle) {
            if (!f.held.empty()) releaseHeld(f, NF_ACCEPT);
            it = g_flows.erase(it);
            continue;
        }
        if (!f.held.empty() && f.firstHoldMs && now - f.firstHoldMs >= g_holdMs) {
            decide(it->first, f, true);
        }
        ++it;
    }
}

void onSignal(int) { g_running.store(false); }

void usage() {
    std::fprintf(stderr,
                 "用法: novawaf-bridge-nfq [--queue N] [--dry-run] [--reject] [-v]\n"
                 "环境变量: NOVA_BRIDGE_QUEUE(默认1) NOVA_BRIDGE_DRY_RUN=1 "
                 "NOVA_BRIDGE_REJECT=1（命中注入 TCP RST）NOVA_BRIDGE_VERBOSE=1\n");
}

}  // namespace

int main(int argc, char** argv) {
    const char* q = std::getenv("NOVA_BRIDGE_QUEUE");
    if (q && *q) g_qnum = (uint16_t)std::atoi(q);
    g_dryRun = std::getenv("NOVA_BRIDGE_DRY_RUN") && *std::getenv("NOVA_BRIDGE_DRY_RUN") == '1';
    g_reject = std::getenv("NOVA_BRIDGE_REJECT") && *std::getenv("NOVA_BRIDGE_REJECT") == '1';
    g_verbose = std::getenv("NOVA_BRIDGE_VERBOSE") && *std::getenv("NOVA_BRIDGE_VERBOSE") == '1';
    if (const char* h = std::getenv("NOVA_BRIDGE_HOLD_MS")) g_holdMs = std::max(10, std::atoi(h));
    if (const char* hp = std::getenv("NOVA_BRIDGE_HOLD_PKTS")) g_maxHoldPkts = std::max(1, std::atoi(hp));

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--queue" && i + 1 < argc) g_qnum = (uint16_t)std::atoi(argv[++i]);
        else if (a == "--dry-run") g_dryRun = true;
        else if (a == "--reject") g_reject = true;
        else if (a == "-v" || a == "--verbose") g_verbose = true;
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { usage(); return 2; }
    }

    if (::geteuid() != 0) {
        std::fprintf(stderr, "[bridge] 需要 root（NFQUEUE 绑定与 nft 操作）\n");
        return 1;
    }
    ::signal(SIGINT, onSignal);
    ::signal(SIGTERM, onSignal);
    ::signal(SIGPIPE, SIG_IGN);

    if (!nlOpen()) return 1;
    if (!nfqBind(g_qnum)) {
        std::fprintf(stderr, "[bridge] 队列 %u 绑定失败（是否已有实例占用同一队列？）\n",
                     (unsigned)g_qnum);
        return 1;
    }
    std::printf("[bridge] NFQUEUE 就绪 queue=%u dryRun=%d reject=%d hold=%dms/%d 包\n",
                (unsigned)g_qnum, (int)g_dryRun, (int)g_reject, g_holdMs, g_maxHoldPkts);
    std::fflush(stdout);

    char pbuf[65536];
    int64_t lastStat = nowMs();
    int64_t lastSweep = nowMs();
    while (g_running.load()) {
        pollfd pfd{};
        pfd.fd = g_fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 20);
        if (pr < 0) {
            if (errno == EINTR) continue;
            std::perror("[bridge] poll");
            break;
        }
        if (pr > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = ::recv(g_fd, pbuf, sizeof(pbuf), MSG_DONTWAIT);
            if (n <= 0 && errno != EAGAIN) {
                std::perror("[bridge] recv");
                break;
            }
            if (n > 0) {
                ssize_t rem = n;
                for (auto* h = reinterpret_cast<nlmsghdr*>(pbuf); NLMSG_OK(h, rem);
                     h = NLMSG_NEXT(h, rem)) {
                    uint16_t type = h->nlmsg_type & 0xff;
                    if (h->nlmsg_type >> 8 != NFNL_SUBSYS_QUEUE) continue;
                    if (type != NFQNL_MSG_PACKET) continue;
                    auto* nfg = reinterpret_cast<nfgenmsg*>(NLMSG_DATA(h));
                    int alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(nfgenmsg)));
                    if (alen <= 0) continue;
                    auto* a = reinterpret_cast<nlattr*>(reinterpret_cast<char*>(nfg) +
                                                        NLMSG_ALIGN(sizeof(nfgenmsg)));
                    VerdictPacket vp;
                    const uint8_t* payload = nullptr;
                    size_t plen = 0;
                    int ifindex = -1;
                    for (; nla_ok(a, alen); a = nla_next(a, alen)) {
                        uint16_t at = a->nla_type & NLA_TYPE_MASK;
                        if (at == NFQA_PACKET_HDR && a->nla_len >= NLA_HDRLEN + 7) {
                            nfqnl_msg_packet_hdr ph{};
                            std::memcpy(&ph, nla_data(a), 7);
                            vp.id = ntohl(ph.packet_id);
                            vp.hwproto = ntohs(ph.hw_protocol);
                            vp.hook = ph.hook;
                        } else if (at == NFQA_PAYLOAD) {
                            payload = reinterpret_cast<const uint8_t*>(nla_data(a));
                            plen = (size_t)(a->nla_len - NLA_HDRLEN);
                        } else if (at == NFQA_IFINDEX_INDEV && a->nla_len >= NLA_HDRLEN + 4) {
                            uint32_t v = 0;
                            std::memcpy(&v, nla_data(a), 4);
                            ifindex = (int)ntohl(v);
                        }
                    }
                    if (vp.id == 0 && !payload) continue;
                    if (!payload) {
                        nfqVerdict(vp, NF_ACCEPT);
                        continue;
                    }
                    handlePacket(vp, payload, plen, ifindex);
                }
            }
        }
        int64_t now = nowMs();
        if (now - lastSweep >= 20) {
            lastSweep = now;
            sweepHeld();
        }
        if (now - lastStat >= 10000) {
            lastStat = now;
            std::printf(
                "[bridge] pkts=%llu inspected=%llu allowed=%llu dropped=%llu alerts=%llu "
                "nonHttp=%llu bypass=%llu verdictFail=%llu flows=%zu\n",
                (unsigned long long)g_stats.pkts.load(), (unsigned long long)g_stats.inspected.load(),
                (unsigned long long)g_stats.allowed.load(), (unsigned long long)g_stats.dropped.load(),
                (unsigned long long)g_stats.alerts.load(), (unsigned long long)g_stats.nonHttp.load(),
                (unsigned long long)g_stats.bypass.load(),
                (unsigned long long)g_stats.verdictFail.load(), g_flows.size());
            std::fflush(stdout);
        }
    }
    // 退出前把仍暂扣的包全部放行，保证零中断
    for (auto& kv : g_flows) {
        if (!kv.second.held.empty()) releaseHeld(kv.second, NF_ACCEPT);
        kv.second.allowed = true;
    }
    std::printf("[bridge] 退出，已放行剩余暂扣包\n");
    return 0;
}
