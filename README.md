# NovaWAF

高性能 Web 应用防火墙（WAF）。C++20 自研检测引擎（多 Reactor + epoll），管理面含 C++(Drogon) 控制台与 Spring Boot 后端 + Vue 前端，XDP/eBPF 内核态前置过滤，Nginx 网关接入，检测数据与控制指令经 Redis 解耦。

## 架构

```
客户端 → Nginx 网关(TLS/反代) → C++ 检测引擎 → 回源业务
                ↑                    ↓ 事件/统计落 Redis
           管理控制台 / 管理后端(Vue+Spring Boot) ← 规则下发(热加载)
流量入口 → XDP/eBPF 内核态前置过滤(可选，线速丢黑名单/畸形包)
```

- **检测引擎（C++20）**：多 Reactor（epoll + SO_REUSEPORT）、无锁 MPMC 队列、线程池、零拷贝 Buffer、Aho-Corasick 多模式匹配、递归解码器、责任链检测流水线、令牌桶限流。纯逻辑核心平台无关。
- **硬件加速层（CPU SIMD + GPU/NPU）**：AVX2/AVX-512 Teddy 向量预筛（Intel/AMD CPU），OpenCL（Intel 核显/AMD/NVIDIA 通用）、CUDA（NVIDIA）、HIP/ROCm（AMD 与海光 DCU）、CANN（华为昇腾）多后端运行时探测、热开关与失败自动熔断降级；无 GPU 服务器零依赖、自动回退标量内核（**总开关默认关闭**，管理台热开启）。详见[硬件加速设计文档](docs/design/2026-10-16-gpu-acceleration-design.md)与[实测/验收报告](docs/2026-10-16-hardware-acceleration-report.md)。
- **异步反向代理**：上游连接池 + keep-alive 复用，支持普通响应、chunked 解码、以及 SSE/WebSocket 流式双向中继（边收边发，不缓冲断流）。
- **前置过滤（XDP/eBPF）**：网卡驱动层丢弃黑名单 IP / 畸形包，线速处理。
- **网关（Nginx）**：TLS 终结与反向代理，业务流量送检引擎。
- **管理面**：C++(Drogon) 控制台 + Spring Boot 后端（RBAC、JWT、操作审计）+ Vue3 前端大屏，规则/应用模式热更新，不碰数据面。

## 已实现功能

### 检测与防护
| 类别 | 能力 |
|---|---|
| 注入类 | SQLi、XSS、RCE/命令注入、SSTI、SSRF、路径遍历、XXE |
| 行为类 | CC 防护、Bot 行为识别、动态自适应屏蔽、JA4/HTTP 指纹 |
| 地理 | GeoIP 地理围栏（离线 CIDR→国家，黑/白名单，XFF 真实 IP） |
| 洪水 | DDoS/速率/并发限流、连接级防护、自动封禁联动 |
| 内容/文件 | YARA 规则扫描、OLE/Office 宏检测、勒索软件熵检测、ClamAV 流式杀毒 |
| 情报 | 威胁情报 IOC 匹配、外部情报富集 |
| LLM/AI | 规则结果二阶语义复核、可疑请求增强检测、Agentic Plan→取证→Reflect 研判；本地 vLLM/llama.cpp/TGI 或 OpenAI 兼容 API，异步缓存、调用预算与熔断降级 |
| 硬件加速 | AVX2/AVX-512 Teddy 预筛、OpenCL/CUDA/HIP/昇腾CANN 批量匹配、运行时探测+热开关+熔断降级、管理台设备识别 |

### 代理与可用性
- 反向代理 + 上游连接池 / keep-alive 复用
- **SSE / WebSocket(WSS) 流式双向中继**：长连接协议经 WAF 透传且受请求层防护
- **chunked 响应正确解码**：避免无 Content-Length 响应阻塞到超时
- 引擎故障 fail-open（不影响业务可用性）

### LLM / AI 深度审核（可选，默认关闭）
- **OpenAI 兼容接口**：`LlmClient` 可连接本地 vLLM、llama.cpp、TGI 或外部 Chat Completions API；模型服务不直接暴露在业务转发热路径。
- **二阶语义复核**：规则拦截后可由 AI 复核是否误报；规则放行但请求可疑时，可在增强模式追加 AI 检测，捕捉规则未覆盖的攻击变种。
- **Agentic 研判**：按 `Plan → ToolCall → Reflect` 先做确定性取证（多编码层数、结构偏离、香农熵、路径新颖度、令牌异常、Schema 一致性），证据达到阈值才调用 LLM，输出结构化 JSON 结论并保留审计轨迹。
- **非阻塞与稳定性**：AI 使用独立线程池、结果缓存、每分钟调用预算、连续失败熔断；缓存未命中时按规则结果立即响应，后台异步填充缓存，模型超时或不可用时维持规则判定。
- **数据边界**：可指向本机/内网模型端点；接入外部 API 前需确认请求字段脱敏与服务方数据策略。通过 `NOVAAI_ENABLE=1` 显式开启。

### 管理与运营
- 规则 CRUD + Redis 热加载（`novawaf:rules`），无需重启
- **CVE 定向漏洞规则库**（46 条 / 30 个 CVE·CNVD，分「国产组件 / 国际通用 / 通用攻击特征」三类），
  管理台按 CVE/组件/严重度检索与统计，权威源 `rules/cve_rules.json`
- 应用三模式：防护 / 观察 / 维护，热切换
- 安全态势大屏：攻击事件、流量统计、TopN 落 Redis + 统计 API
- RBAC 权限、JWT 鉴权、操作审计日志
- 防火墙（iptables/nftables）自动封禁联动

## 1.2.0-rc.28 更新亮点（2026-12-15）

本轮在既有反代、SPAN/TAP 与 XDP 能力基础上，完成并发改造、安全加固、检测质量与误报修复；完整说明见 [rc.28 发布说明](docs/2026-12-15-rc28-release-notes.md)。

- **并发与后台任务**：新增 `PeriodicScheduler` 定时调度器（有界工作池、防重入、优雅停止）；线程池支持 Future、队列上限与背压；IOC、YARA 等周期任务统一调度，不在请求热路径执行目录扫描和规则编译。
- **YARA 无锁热更新**：目录遍历由 `popen("ls ...")` 改为 `opendir/readdir`，消除 shell 注入面；采用不可变规则快照 + 原子指针替换（CoW Snapshot），请求检测只读取快照，后台定期编译刷新。
- **ML 异步推理**：Char3gram + LGBM 模型支持加载校验、规模/树结构检查与参数夹紧；模型指针原子化，打分进入独立有界线程池，队列满时丢弃并计数，避免拖慢业务转发。
- **LLM/AI 深度审核**：补齐 OpenAI 兼容客户端、规则二阶语义复核、可疑请求增强检测及 Agentic 取证研判说明；支持本地 vLLM/llama.cpp/TGI，异步缓存、调用预算与熔断保证模型故障不影响业务。
- **管理端并行与输入加固**：应用列表查询使用 `CompletableFuture` 并行 fan-out、保序 fan-in；分页与 limit 参数统一夹紧；静态资源路径拒绝绝对路径和 `..`。
- **检测规则增强**：XSS 增加标签/事件结构判定（`NOVA_XSS_TAG_STRUCT=0` 可关闭），SQLi 补充 `ORDER BY`、`/proc/self/` 等特征；移除会误伤正常文本的裸 `<script` 自定义规则。
- **可运营与可回滚**：保留规则/应用热加载、故障 fail-open、滚动部署与备份回滚机制；新增核心单测、训练脚本、模型产物与回归脚本。

## 目录结构

```
novawaf/
├── engine/          C++20 检测引擎 (核心)
├── xdp/             XDP/eBPF 内核态过滤器
├── gateway/         Nginx 网关配置示例
├── console/         C++(Drogon) 管理控制台
├── admin-server/    Spring Boot 管理后端 (RBAC/JWT/审计)
├── admin-web/       Vue3 管理前端 (大屏/规则/应用)
├── management/      早期 Spring Boot 管理后台 (保留)
├── rules/           默认规则
├── yara-rules/      YARA 规则
├── deploy/          Docker / systemd / 编排
└── scripts/         构建与部署脚本
```

## 快速开始

### 引擎构建（Linux，需 g++、libyara）
```bash
cd engine
g++ -std=c++20 -O2 -pthread -I include src/main.cpp -o novawaf-engine -lpthread -lyara
NOVA_REDIS_HOST=127.0.0.1 ./novawaf-engine 8099 4   # 端口 线程数
```
或 `bash scripts/build.sh`（CMake），`ctest --test-dir build` 跑单测。

### 管理后端
```bash
cd admin-server && mvn -DskipTests package
java -jar target/novawaf-admin.jar        # 默认 :18081
```

### 管理前端
```bash
cd admin-web && npm install && npm run build
# 产物 admin-web/dist 部署到 nginx 站点目录
```

### Docker 编排
```bash
cd deploy && docker compose up -d
```

## 配置（环境变量，节选）
| 变量 | 说明 |
|---|---|
| `NOVA_REDIS_HOST/PORT/PASS/DB` | Redis 连接（规则/事件/统计） |
| `NOVA_YARA_RULES` | YARA 规则目录 |
| `NOVA_YARA_REFRESH_SEC` | YARA 规则后台刷新周期（秒，默认 5） |
| `NOVA_YARA_DISABLE` | 设置即关闭 YARA 扫描 |
| `NOVA_ML_MODEL` | Char3gram/LGBM 模型路径；未设置时不加载模型 |
| `NOVA_ML_THRESHOLD` / `NOVA_ML_SAMPLE` | ML 告警阈值与采样百分比 |
| `NOVA_ML_THREADS` | ML 异步打分线程数（1–8，默认 1） |
| `NOVA_XSS_TAG_STRUCT` | XSS 标签/事件结构判定开关（默认开启，`0` 关闭） |
| `NOVA_GEO_BLOCK` / `NOVA_GEO_ALLOW` | 国家黑/白名单，逗号分隔 |
| `NOVAAI_ENABLE` | LLM/AI 深度审核总开关，`1` 开启；默认关闭 |
| `NOVAAI_ENDPOINT` | OpenAI 兼容 Chat Completions 地址，可为本地 vLLM/llama.cpp/TGI |
| `NOVAAI_APIKEY` / `NOVAAI_MODEL` | 模型 API Key 与模型名；本地服务可按需留空 Key |
| `NOVAAI_TIMEOUT_MS` | 单次 LLM 调用超时（默认 1500ms） |
| `NOVAAI_CACHE_TTL` / `NOVAAI_CACHE_MAX` | AI 结论缓存 TTL（默认 300s）与容量（默认 10000） |
| `NOVAAI_THREADS` | AI 异步工作线程数（默认 4） |
| `NOVA_IO_THREADS` | 上游异步转发线程数 |
| `NOVA_TRUSTED_PROXIES` | 可信反向代理 IP/CIDR（逗号分隔），仅命中才采信 `X-Forwarded-For/X-Real-IP`；网关与引擎同机时填 `127.0.0.1` |

## 源 IP 识别与网关 NAT

引擎默认以 **socket 真实对端 IP** 作为客户端源 IP；**仅当**直连对端命中 `NOVA_TRUSTED_PROXIES`（可信反向代理）时，才采信其 `X-Forwarded-For`（取最左）/`X-Real-IP`。其余情况一律忽略客户端自带的这两个头，杜绝伪造 XFF 冒充白名单、绕过 IP 封禁 / 限速 / 地理围栏（防绕过）。

**能否正确识别"外网真实源 IP"，取决于网关的 NAT 类型：**

| 网关 / NAT 形态 | 源 IP 是否保留 | 能否识别 |
|---|---|---|
| L3/L4 端口映射（DNAT，仅改写目的地址） | **保留**真实源 IP | ✅ 能。网关 `$remote_addr` 即真实客户端 IP |
| L7 反向代理 / ADC / 云 WAF（终结 TCP） | 被改写，但通常会注入 `X-Forwarded-For` | ✅ 能（前提：该代理注入了头，且其 IP 已加入 `NOVA_TRUSTED_PROXIES`） |
| L3/L4 且做了 SNAT（源地址被改写） | 丢失 | ❌ 无法恢复（该层信息已丢，需在上游设备侧改为透传真实 IP） |

### 接入要求（Nginx 示例）

1. 把网关自身地址加入可信代理（否则引擎忽略 XFF，只认 socket 对端）：
   ```bash
   NOVA_TRUSTED_PROXIES=127.0.0.1          # 网关与引擎同机；跨机则追加网关 IP/CIDR：127.0.0.1,192.168.100.10
   ```
2. 网关向引擎 **替换式**（而非追加式）透传真实 IP，防止客户端伪造：
   ```nginx
   proxy_set_header X-Real-IP       $remote_addr;
   proxy_set_header X-Forwarded-For $remote_addr;   # 切勿使用 $proxy_add_x_forwarded_for
   ```
   > `$proxy_add_x_forwarded_for` 会把客户端自带的 XFF **拼到最前**，而引擎取**最左** IP → 攻击者可伪装来源、栽赃他人。改用 `$remote_addr` 后仅保留网关看到的真实对端。
3. 引擎直连端口（默认 8099）应仅对内网/本机开放，避免绕过网关直接命中。

> 验证方法：在引擎落库的 `novawaf:traffic:*`（按应用隔离，含去重 IP 列表）或 `novawaf:access` 中核对客户端 IP：经网关应记为**真实客户端 IP**；伪造 `X-Forwarded-For` 不应改变记录值。

## 性能
实测经 WAF 转发较直连仅增加 **~2-3ms** 开销（chunked/普通/SSE 响应）。

### LLM 开启性能（rc.28，2026-12-18）

同机两个临时 rc.28 实例（4 worker），仅切换 LLM，ApacheBench 2.3 / keep-alive / 每档 400 请求；模型为本机 Ollama `qwen3.5:4b`（RTX 3050 4GB），关闭思考模式。生产配置未修改。

| 并发 | LLM 关闭 RPS | LLM 开启 RPS | 变化 | LLM 关闭均值 ms | LLM 开启均值 ms |
|---:|---:|---:|---:|---:|---:|
| 10 | 29,900 | 30,532 | +2.1% | 0.334 | 0.328 |
| 25 | 28,389 | 31,829 | +12.1% | 0.881 | 0.785 |
| 50 | 25,384 | 23,795 | −6.3% | 1.970 | 2.101 |
| 100 | 17,038 | 19,589 | +15.0% | 5.869 | 5.105 |
| 200 | 14,010 | 13,445 | −4.0% | 14.276 | 14.875 |

- **未观察到系统性退化**：差异在 −6.3%～+15.0% 间波动，方向不一致；200 并发下吞吐相差约 4%、平均延迟相差约 0.6ms。
- **冷调用不阻塞响应**：10 条唯一可疑请求全部 `403`，客户端平均 **0.930ms**、P95 **2.038ms**，LLM 在后台继续推理。
- **模型延迟与 WAF 延迟解耦**：热模型单次调用约 **1.10～1.60s**；`NOVAAI_TIMEOUT_MS=1500` 下慢请求会超时并维持规则结果。模型并发/调用预算需按模型服务能力配置。
- 完整方法、限制与原始结果见 [LLM 性能实测报告](docs/2026-12-18-llm-performance-report.md)。

硬件加速（i5-6200U / AVX2，2026-10-16 实测，[详见报告](docs/2026-10-16-hardware-acceleration-report.md)）：
- 模式匹配微基准：AVX2 Teddy 单核 **7.56×**、4 核聚合 **8.71×**（0.217→1.639 GB/s）；
- 短报文代理端到端四组矩阵（约 162 万请求、约 113 万攻击）：开/关加速 RPS 差异 **−0.8%/−0.9%（不劣化）**、P99 持平、**攻击零漏报**；该负载下瓶颈在网络/转发而非匹配（Amdahl），加速收益主要体现在大报文/高规则数/IOC 重建场景。

## 安全合规
- 管理面全接口认证 + RBAC + BCrypt + JWT
- 引擎故障 fail-open，规则热加载不重启、操作可审计
- 安全响应头（CSP / X-Frame-Options / nosniff 等）由网关与后端统一注入

## 开源协议
本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）**，详见 [LICENSE](./LICENSE)。强 copyleft：修改后必须开源；作为网络服务对外提供时同样需向用户提供修改后的源代码。

Copyright © 2026 NovaWAF Contributors.
