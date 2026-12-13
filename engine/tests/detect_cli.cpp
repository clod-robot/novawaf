// NovaWAF - 检测流水线命令行探针（回归/误报定位用）
//
// 用途：逐行读入样本（stdin），按与线上引擎一致的字段构造 HttpRequest
//      （GET /?q=<percent-encoded>），调用 DetectionPipeline::detect 并输出
//      PASS/BLOCK + 命中规则；用于快速判定误报来自哪个检测器，不依赖 HTTP 反代。
//
// 用法：
//   printf '1 or 2\n<hello>\n' | ./detect_cli
//   printf '1 or 2\n' | ./detect_cli --all     # 另打印每个检测器各自的结论
#include "novawaf/detect/detectors.h"
#include "novawaf/detect/http_model.h"
#include "novawaf/detect/pipeline.h"

#include <cstdio>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

// 与浏览器表单提交一致的百分号编码：仅保留 RFC 3986 unreserved 字符
std::string pctEncode(const std::string& s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3);
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back((char)c);
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0xf]);
        }
    }
    return out;
}

novawaf::HttpRequest makeRequest(const std::string& sample) {
    novawaf::HttpRequest req;
    req.method = "GET";
    req.path = "/";
    req.version = "HTTP/1.1";
    // 线上 nginx 以 ?q=<encoded> 透传，引擎解码后 path/query 即如下形态
    req.query = "q=" + pctEncode(sample);
    req.queryParams.emplace_back("q", sample);
    req.headers["Host"] = "bench.local";
    req.headers["User-Agent"] = "Mozilla/5.0 (NovaWAF regression)";
    req.clientIp = "127.0.0.1";
    return req;
}

}  // namespace

int main(int argc, char** argv) {
    bool all = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--all") all = true;
        else {
            std::fprintf(stderr, "用法: detect_cli [--all]  (stdin 每行一个样本)\n");
            return 2;
        }
    }
    novawaf::DetectionPipeline pipeline;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        novawaf::HttpRequest req = makeRequest(line);
        novawaf::DetectionResult r = pipeline.detect(req);
        std::printf("%s\t%s\n", r.isBlocked() ? "BLOCK" : "PASS", r.ruleId.c_str());
        if (all) {
            novawaf::DetectionPipeline::DetectorList list;
            list.push_back(std::make_unique<novawaf::SqlInjectionDetector>());
            list.push_back(std::make_unique<novawaf::XssDetector>());
            list.push_back(std::make_unique<novawaf::CommandInjectionDetector>());
            list.push_back(std::make_unique<novawaf::PathTraversalDetector>());
            list.push_back(std::make_unique<novawaf::SstiDetector>());
            list.push_back(std::make_unique<novawaf::XxeDetector>());
            list.push_back(std::make_unique<novawaf::SsrfDetector>());
            list.push_back(std::make_unique<novawaf::CrlfDetector>());
            for (auto& d : list) {
                novawaf::DetectionResult dr = d->detect(req);
                std::printf("    %-8s %s %s\n", d->name(), dr.isBlocked() ? "BLOCK" : "PASS",
                            dr.ruleId.c_str());
            }
        }
        std::fflush(stdout);
    }
    return 0;
}
