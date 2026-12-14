// NovaWAF - YARA 自建规则库检测器
// 链接 libyara，对上传文件体做 YARA 规则匹配；规则目录下 *.yar 按 mtime 热加载。
// 命中 -> BLOCK，记录命中规则名。可 NOVA_YARA_DISABLE 关闭。
//
// 并发模型（本次改造重点）：
//   - 热路径 detect() 无锁、无系统调用：只做一次 atomic<shared_ptr> 快照加载；
//   - 规则目录扫描 + 重新编译交给 PeriodicScheduler 的后台线程（每 NOVA_YARA_REFRESH_SEC 秒，
//     默认 5s，设 0 关闭后台监听），编译完成后原子替换快照（copy-on-write）；
//   - 原实现在每次上传请求里同步 opendir/stat 检查变更，属于把磁盘 IO 放在 reactor 热路径上，
//     高并发上传时所有连接都会被这一次目录扫描拖住。
// 设计模式：Strategy（IDetector 实现）+ Snapshot/CoW（不可变规则快照原子替换）
//           + Scheduler（后台刷新任务，见 core/periodic_scheduler.h）。
#pragma once

#include "novawaf/detect/detectors.h"
#include "novawaf/detect/http_model.h"
#include "novawaf/core/periodic_scheduler.h"

#include <yara.h>

#include <dirent.h>
#include <sys/stat.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace novawaf {

class YaraDetector : public IDetector {
public:
    YaraDetector() {
        disabled_ = std::getenv("NOVA_YARA_DISABLE") != nullptr;
        const char* d = std::getenv("NOVA_YARA_RULES");
        auto store = std::make_shared<RuleStore>(d ? d : "yara-rules");
        static std::once_flag initFlag;
        std::call_once(initFlag, []() { yr_initialize(); });
        store->refresh(true);            // 启动期同步编译一次（后续刷新全部异步）
        store_ = std::move(store);
        if (!disabled_) watchForChanges(store_);
    }
    ~YaraDetector() override = default;

    const char* name() const override { return "YARA"; }
    std::unique_ptr<IDetector> clone() const override {
        // 共享已编译规则快照与后台刷新任务（store_ 引用计数管理生命周期；clone 不重复编译/注册）
        return std::unique_ptr<YaraDetector>(new YaraDetector(*this));
    }

    DetectionResult detect(const HttpRequest& req) override {
        if (disabled_ || !store_) return {};
        std::string ct = getHeaderCi(req, "content-type");
        bool isUpload = ct.find("multipart") != std::string::npos ||
                        ct.find("octet-stream") != std::string::npos ||
                        req.body.find("filename=") != std::string::npos;
        if (!isUpload || req.body.empty()) return {};

        // 热路径：一次原子加载拿到不可变规则快照，之后扫描期间由 shared_ptr 保证其存活。
        // 不做目录扫描、不取锁，不阻塞同 reactor 上的其他连接。
        auto rules = store_->rules.load(std::memory_order_acquire);
        if (!rules) return {};
        // 对 multipart 取各 part 纯净内容扫描；否则整个 body
        for (auto& p : extractUploadPayloads(req, ct)) {
            if (p.empty()) continue;
            std::string hit;
            int rc = yr_rules_scan_mem(rules.get(), (const uint8_t*)p.data(), p.size(),
                                       0, &YaraDetector::cb, &hit, 1000);
            if (rc == ERROR_SUCCESS && !hit.empty())
                return {Action::BLOCK, "YARA-001", "Virus", "YARA matched: " + hit, hit};
        }
        return {};
    }

private:
    YaraDetector(const YaraDetector& o)
        : disabled_(o.disabled_), store_(o.store_) {}

    // 规则集共享状态：多个检测器实例（clone）共享同一份快照与刷新锁。
    struct RuleStore {
        explicit RuleStore(std::string d) : dir(std::move(d)) {}

        // 计算规则目录指纹：文件数 + 最大 mtime
        static uint64_t dirFingerprint(const std::string& dir, std::vector<std::string>& files) {
            files.clear();
            uint64_t fp = 0;
            int64_t maxM = 0;
            // 直接用目录 API 枚举，不再把目录名拼进 shell 命令：
            // 既消除 NOVA_YARA_RULES 含引号/分号时的命令注入面，也避免 ls 输出被换行文件名截断。
            DIR* d = opendir(dir.c_str());
            if (d) {
                while (dirent* e = readdir(d)) {
                    std::string name = e->d_name;
                    if (name.size() <= 4 || name.compare(name.size() - 4, 4, ".yar") != 0) continue;
                    if (name == "." || name == "..") continue;
                    std::string full = dir + "/" + name;
                    struct stat st{};
                    if (stat(full.c_str(), &st) == 0 && st.st_mtime > maxM) maxM = st.st_mtime;
                    files.push_back(std::move(full));
                }
                closedir(d);
            }
            fp = (uint64_t)files.size() * 1000003ULL + (uint64_t)maxM;
            return fp;
        }

        static std::shared_ptr<YR_RULES> compileFiles(const std::vector<std::string>& files) {
            YR_COMPILER* compiler = nullptr;
            if (yr_compiler_create(&compiler) != ERROR_SUCCESS) return nullptr;
            int errs = 0;
            for (auto& f : files) {
                std::FILE* fp = std::fopen(f.c_str(), "r");
                if (!fp) { std::fprintf(stderr, "[yara] cannot open %s\n", f.c_str()); continue; }
                int rc = yr_compiler_add_file(compiler, fp, nullptr, f.c_str());
                std::fclose(fp);
                if (rc != ERROR_SUCCESS) {
                    // 规则编译失败则标记，避免对带错误的 compiler 调用 get_rules（YARA 会 assert 崩溃）
                    std::fprintf(stderr, "[yara] rule compile error in %s (skipped)\n", f.c_str());
                    ++errs;
                }
            }
            std::shared_ptr<YR_RULES> out;
            YR_RULES* r = nullptr;
            if (errs == 0 && yr_compiler_get_rules(compiler, &r) == ERROR_SUCCESS) {
                out.reset(r, [](YR_RULES* p) { if (p) yr_rules_destroy(p); });
            } else if (errs) {
                std::fprintf(stderr, "[yara] %d rule file(s) failed; keeping previous ruleset\n", errs);
            }
            yr_compiler_destroy(compiler);
            return out;
        }

        // 规则变更检查 + 编译 + 原子替换。只在启动期或后台调度线程调用，不阻塞检测热路径。
        // 编译失败时保留上一份可用规则快照（与原先 "keeping previous ruleset" 语义一致）。
        bool refresh(bool force) {
            std::vector<std::string> files;
            uint64_t fp = dirFingerprint(dir, files);
            if (!force && fp == fingerprint.load(std::memory_order_acquire)) return false;
            std::lock_guard<std::mutex> lk(refreshMtx);   // 串行化刷新，避免并发重复编译
            if (!force && fp == fingerprint.load(std::memory_order_acquire)) return false;
            auto compiled = compileFiles(files);
            if (!compiled) return false;
            rules.store(std::move(compiled), std::memory_order_release);
            fingerprint.store(fp, std::memory_order_release);
            return true;
        }

        std::string dir;
        std::mutex refreshMtx;
        std::atomic<uint64_t> fingerprint{0};
        std::atomic<std::shared_ptr<YR_RULES>> rules{std::shared_ptr<YR_RULES>{}};
    };

    // 注册后台规则目录监听：同一进程只占用调度器的一个任务位，不新增常驻线程。
    static void watchForChanges(const std::shared_ptr<RuleStore>& store) {
        int sec = 5;
        if (const char* v = std::getenv("NOVA_YARA_REFRESH_SEC")) sec = std::atoi(v);
        if (sec <= 0) return;  // 显式关闭后台监听（只保留启动时编译的规则）
        {
            static std::mutex regMtx;
            static std::vector<std::weak_ptr<RuleStore>> watched;
            std::lock_guard<std::mutex> lk(regMtx);
            for (auto& w : watched)
                if (w.lock() == store) return;
            watched.push_back(store);
        }
        std::weak_ptr<RuleStore> weak = store;   // 弱引用：检测器销毁后任务自动空转，不悬挂
        PeriodicScheduler::global().schedule(
            "yara-rules-refresh",
            std::chrono::seconds(sec),
            [weak] {
                if (auto s = weak.lock()) s->refresh(false);
            },
            std::chrono::seconds(sec));
    }

    static int cb(YR_SCAN_CONTEXT*, int message, void* msg_data, void* user_data) {
        if (message == CALLBACK_MSG_RULE_MATCHING) {
            auto* rule = (YR_RULE*)msg_data;
            auto* hit = (std::string*)user_data;
            *hit = rule->identifier;
            return CALLBACK_ABORT;  // 命中即停
        }
        return CALLBACK_CONTINUE;
    }

    // 复用 multipart 拆包逻辑（与 ClamavDetector 一致）
    static std::vector<std::string> extractUploadPayloads(const HttpRequest& req, const std::string& ct) {
        std::vector<std::string> out;
        size_t bp = ct.find("boundary=");
        if (ct.find("multipart") != std::string::npos && bp != std::string::npos) {
            std::string boundary = ct.substr(bp + 9);
            size_t sc = boundary.find(';'); if (sc != std::string::npos) boundary.resize(sc);
            while (!boundary.empty() && (boundary.front()==' '||boundary.front()=='"')) boundary.erase(boundary.begin());
            while (!boundary.empty() && (boundary.back()==' '||boundary.back()=='"')) boundary.pop_back();
            if (boundary.empty()) { out.push_back(req.body); return out; }
            std::string delim = "--" + boundary;
            size_t pos = 0;
            while (true) {
                size_t s = req.body.find(delim, pos);
                if (s == std::string::npos) break;
                size_t start = s + delim.size();
                if (start + 2 <= req.body.size() && req.body.compare(start, 2, "--") == 0) break;
                if (start + 2 <= req.body.size() && req.body.compare(start, 2, "\r\n") == 0) start += 2;
                size_t e = req.body.find("\r\n" + delim, start);
                if (e == std::string::npos) break;
                std::string part = req.body.substr(start, e - start);
                size_t hb = part.find("\r\n\r\n");
                if (hb != std::string::npos) out.push_back(part.substr(hb + 4));
                pos = e + 2;
            }
            return out;
        }
        out.push_back(req.body);
        return out;
    }
    static std::string getHeaderCi(const HttpRequest& req, const std::string& key) {
        for (auto& kv : req.headers)
            if (kv.first.size() == key.size()) {
                bool eq = true;
                for (size_t i = 0; i < key.size(); ++i)
                    if (std::tolower((unsigned char)kv.first[i]) != std::tolower((unsigned char)key[i])) { eq = false; break; }
                if (eq) return kv.second;
            }
        return {};
    }

    bool disabled_ = false;
    std::shared_ptr<RuleStore> store_;
};

}  // namespace novawaf
