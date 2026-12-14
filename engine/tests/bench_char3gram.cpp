// NovaWAF - char3gram + LightGBM 数据面打分器：一致性校验 + 延迟微基准
//
// 目的：证明"轻量 ML 辅助打分"满足数据面毫秒级（单请求 CPU 百微秒），
//       并逐条校验 C++ 打分与 Python（sklearn/LightGBM）训练侧完全对齐。
//
// 用法：
//   bench_char3gram --parity models/char3gram_lgbm/model.nwm models/char3gram_lgbm/parity.tsv
//   bench_char3gram --bench  models/char3gram_lgbm/model.nwm models/char3gram_lgbm/parity.tsv 20000
#include "novawaf/ml/char3gram_lgbm.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <numeric>
#include <string>
#include <vector>

namespace {

bool readParity(const std::string& path, std::vector<float>& scores,
                std::vector<std::string>& texts) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        scores.push_back(std::strtof(line.substr(0, tab).c_str(), nullptr));
        texts.push_back(line.substr(tab + 1));
    }
    return !texts.empty();
}

int runParity(const std::string& model, const std::string& tsv) {
    novawaf::ml::Char3gramLgbm m;
    if (!m.load(model)) {
        std::fprintf(stderr, "模型加载失败: %s\n", model.c_str());
        return 2;
    }
    std::vector<float> want;
    std::vector<std::string> texts;
    if (!readParity(tsv, want, texts)) {
        std::fprintf(stderr, "校验集读取失败: %s\n", tsv.c_str());
        return 2;
    }
    double maxDiff = 0.0, sumDiff = 0.0;
    size_t bad = 0;
    for (size_t i = 0; i < texts.size(); ++i) {
        const float got = m.score(texts[i]);
        const double d = std::fabs(static_cast<double>(got) - want[i]);
        maxDiff = std::max(maxDiff, d);
        sumDiff += d;
        if (d > 1e-3) {
            if (bad < 5)
                std::printf("  MISMATCH want=%.6f got=%.6f text=%s\n", want[i], got,
                            texts[i].c_str());
            ++bad;
        }
    }
    std::printf("parity: n=%zu max_diff=%.3e mean_diff=%.3e mismatches=%zu\n",
                texts.size(), maxDiff, sumDiff / static_cast<double>(texts.size()), bad);
    return bad == 0 ? 0 : 1;
}

int runBench(const std::string& model, const std::string& tsv, int iters) {
    novawaf::ml::Char3gramLgbm m;
    if (!m.load(model)) {
        std::fprintf(stderr, "模型加载失败: %s\n", model.c_str());
        return 2;
    }
    std::vector<float> want;
    std::vector<std::string> texts;
    if (!readParity(tsv, want, texts)) return 2;
    std::printf("model: features=%u trees=%zu nodes=%zu\n",
                m.featureCount(), m.treeCount(), m.nodeCount());

    std::vector<double> us;
    us.reserve(static_cast<size_t>(iters));
    double sink = 0.0;
    for (int i = 0; i < iters; ++i) {
        const std::string& t = texts[static_cast<size_t>(i) % texts.size()];
        const auto t0 = std::chrono::steady_clock::now();
        sink += m.score(t);
        const auto t1 = std::chrono::steady_clock::now();
        us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    std::sort(us.begin(), us.end());
    const auto pct = [&](double p) { return us[static_cast<size_t>(p * (us.size() - 1))]; };
    std::printf("latency(us): p50=%.1f p90=%.1f p99=%.1f p999=%.1f max=%.1f mean=%.1f "
                "(sink=%.1f)\n",
                pct(0.50), pct(0.90), pct(0.99), pct(0.999), us.back(),
                std::accumulate(us.begin(), us.end(), 0.0) / static_cast<double>(us.size()),
                sink);
    std::printf("throughput: %.1f req/s/core\n",
                1e6 / (std::accumulate(us.begin(), us.end(), 0.0) /
                       static_cast<double>(us.size())));
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr,
                     "用法: bench_char3gram --parity <model.nwm> <parity.tsv>\n"
                     "       bench_char3gram --bench  <model.nwm> <parity.tsv> [iters]\n");
        return 2;
    }
    const std::string mode = argv[1], model = argv[2], tsv = argv[3];
    if (mode == "--parity") return runParity(model, tsv);
    if (mode == "--bench") return runBench(model, tsv, argc > 4 ? std::atoi(argv[4]) : 20000);
    std::fprintf(stderr, "未知模式: %s\n", mode.c_str());
    return 2;
}