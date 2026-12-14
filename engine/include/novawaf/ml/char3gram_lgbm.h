// NovaWAF - 字符 n-gram(2~4) + LightGBM 轻量打分器（数据面，毫秒级、零外部依赖）
//
// 定位（两层分离）：
//   控制面（离线）：scripts/train_char3gram_lgbm.py 用 CSIC2010 训练，
//                   导出 model.nwm（纯数据，无 Python/LightGBM 运行时）。
//   数据面（实时）：本头文件把 model.nwm 加载进引擎，只做"辅助打分"，
//                   不参与拦截决策（detection-only：分数进 observe 事件）。
//
// 与 sklearn 的逐位对齐（导出后由 engine/tests/bench_char3gram.cpp 断言）：
//   - 特征：Python str.lower() 后按"字符（UTF-8 codepoint）"取 3-gram；
//   - 哈希：sklearn.utils.murmurhash.murmurhash3_bytes_s32(gram_utf8, seed=0)，
//           索引 = abs(int32) % n_features（sklearn HashingVectorizer 口径）；
//   - 权重：tf = 1 + ln(count)，乘 IDF，再 L2 归一（TfidfTransformer(sublinear_tf)）；
//   - 树：LightGBM dump 的 <= 判定；raw = Σleaf，p = sigmoid(raw)。
//
// 性能：特征以稀疏 (index, weight) 保存并按 index 排序，树遍历用二分查找，
//       避免每次请求 memset 1MB 稠密向量（26 万桶），单请求百微秒量级。
#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace novawaf {
namespace ml {

// MurmurHash3 x86 32-bit（与 sklearn.utils.murmurhash 同实现，seed=0）
inline uint32_t murmur3_32(const char* key, size_t len, uint32_t seed) {
    const uint32_t c1 = 0xcc9e2d51u, c2 = 0x1b873593u;
    uint32_t h = seed;
    size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        uint32_t k;
        std::memcpy(&k, key + i, 4);  // 小端平台：x86_64 / aarch64
        k *= c1;
        k = (k << 15) | (k >> 17);
        k *= c2;
        h ^= k;
        h = (h << 13) | (h >> 19);
        h = h * 5u + 0xe6546b64u;
    }
    uint32_t k = 0;
    const size_t tail = len - i;
    if (tail >= 3) k ^= static_cast<uint32_t>(static_cast<unsigned char>(key[i + 2])) << 16;
    if (tail >= 2) k ^= static_cast<uint32_t>(static_cast<unsigned char>(key[i + 1])) << 8;
    if (tail >= 1) {
        k ^= static_cast<uint32_t>(static_cast<unsigned char>(key[i]));
        k *= c1;
        k = (k << 15) | (k >> 17);
        k *= c2;
        h ^= k;
    }
    h ^= static_cast<uint32_t>(len);
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

class Char3gramLgbm {
public:
    struct Tree {
        std::vector<int32_t> feature;  // -1 = 叶子
        std::vector<float> threshold;
        std::vector<int32_t> left;
        std::vector<int32_t> right;
        std::vector<float> value;
    };

    template <typename T>
    static bool readExact(std::ifstream& f, T* dst, size_t count) {
        if (count == 0) return true;
        const auto bytes = static_cast<std::streamsize>(sizeof(T) * count);
        f.read(reinterpret_cast<char*>(dst), bytes);
        return f.gcount() == bytes;
    }

    bool load(const std::string& path) {
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        char magic[8] = {0};
        if (!readExact(f, magic, 8)) return false;
        if (std::memcmp(magic, "NWC3G2\0\0", 8) != 0) return false;
        uint32_t head[5] = {0, 0, 0, 0, 0};
        if (!readExact(f, head, 5)) return false;
        nFeatures_ = head[0];
        ngramMin_ = head[1];
        ngramMax_ = head[2];
        seed_ = head[3];
        const uint32_t nTrees = head[4];
        // 上限校验：损坏/恶意模型文件不得在启动阶段造成超大内存分配。
        if (nFeatures_ == 0 || nFeatures_ > (1u << 24) ||
            ngramMin_ == 0 || ngramMax_ < ngramMin_ || ngramMax_ > 16 ||
            nTrees == 0 || nTrees > (1u << 16))
            return false;
        idf_.resize(nFeatures_);
        if (!readExact(f, idf_.data(), nFeatures_)) return false;
        for (float& v : idf_)
            if (!std::isfinite(v) || v < 0.0f) return false;
        trees_.clear();
        trees_.reserve(nTrees);
        for (uint32_t t = 0; t < nTrees; ++t) {
            uint32_t nNodes = 0;
            if (!readExact(f, &nNodes, 1)) return false;
            if (nNodes == 0 || nNodes > (1u << 20)) return false;
            Tree tree;
            tree.feature.resize(nNodes);
            tree.threshold.resize(nNodes);
            tree.left.resize(nNodes);
            tree.right.resize(nNodes);
            tree.value.resize(nNodes);
            if (!readExact(f, tree.feature.data(), nNodes) ||
                !readExact(f, tree.threshold.data(), nNodes) ||
                !readExact(f, tree.left.data(), nNodes) ||
                !readExact(f, tree.right.data(), nNodes) ||
                !readExact(f, tree.value.data(), nNodes))
                return false;
            trees_.push_back(std::move(tree));
        }
        // 文件读完后尚有尾随数据说明格式不匹配，拒绝加载而不是静默忽略。
        if (f.peek() != std::char_traits<char>::eof()) return false;
        if (!validateTrees()) return false;
        ok_ = true;
        return true;
    }

    // 校验树结构：叶子/内部节点字段合法、索引在界内且子节点编号大于父节点（前序导出），
    // 防止损坏模型在 score() 中越界访问或形成环导致无限循环。
    bool validateTrees() const {
        for (const auto& t : trees_) {
            const size_t n = t.feature.size();
            if (n == 0) return false;
            for (size_t i = 0; i < n; ++i) {
                const int32_t fi = t.feature[i];
                const int32_t l = t.left[i];
                const int32_t r = t.right[i];
                if (!std::isfinite(t.threshold[i]) || !std::isfinite(t.value[i])) return false;
                if (fi == -1) {
                    if (l != -1 || r != -1) return false;  // 叶子必须无子节点
                    continue;
                }
                if (fi < 0 || static_cast<uint32_t>(fi) >= nFeatures_) return false;
                if (l < 0 || r < 0 || static_cast<size_t>(l) >= n ||
                    static_cast<size_t>(r) >= n) return false;
                if (static_cast<size_t>(l) <= i || static_cast<size_t>(r) <= i) return false;
            }
        }
        return true;
    }

    bool ready() const { return ok_; }
    uint32_t featureCount() const { return nFeatures_; }
    uint32_t ngramMin() const { return ngramMin_; }
    uint32_t ngramMax() const { return ngramMax_; }
    size_t treeCount() const { return trees_.size(); }
    size_t nodeCount() const {
        size_t n = 0;
        for (auto& t : trees_) n += t.feature.size();
        return n;
    }

    // 单条请求打分：返回攻击概率 [0,1]（detection-only，调用方只记分不拦截）
    float score(std::string_view text) const {
        if (!ok_ || text.empty()) return 0.0f;
        std::vector<uint32_t> idx;
        features(text, idx);
        if (idx.empty()) return rawToProb(0.0f);
        // 合并同一桶的计数 → tf-idf 权重 → L2 归一
        std::sort(idx.begin(), idx.end());
        std::vector<std::pair<uint32_t, float>> w;
        w.reserve(idx.size());
        for (size_t i = 0; i < idx.size();) {
            size_t j = i;
            while (j < idx.size() && idx[j] == idx[i]) ++j;
            float tf = 1.0f + std::log(static_cast<float>(j - i));  // sublinear_tf
            w.emplace_back(idx[i], tf * idf_[idx[i]]);
            i = j;
        }
        float norm = 0.0f;
        for (auto& kv : w) norm += kv.second * kv.second;
        norm = std::sqrt(norm);
        if (norm > 0.0f)
            for (auto& kv : w) kv.second /= norm;
        return rawToProb(scoreSparse(w));
    }

    // 稠密打分（仅测试用：与 Python 的 CSR 行逐位比对）
    float scoreDense(const std::vector<float>& x) const {
        float raw = 0.0f;
        for (auto& t : trees_) {
            int32_t n = 0;
            while (t.feature[n] >= 0) {
                const int32_t fi = t.feature[n];
                const float v = fi < static_cast<int32_t>(x.size()) ? x[fi] : 0.0f;
                n = (v <= t.threshold[n]) ? t.left[n] : t.right[n];
            }
            raw += t.value[n];
        }
        return rawToProb(raw);
    }

private:
    static float rawToProb(float raw) { return 1.0f / (1.0f + std::exp(-raw)); }

    // 生成字符 n-gram 哈希桶（按 UTF-8 codepoint 切分，与 Python len(str) 语义一致）。
    // 阶数为 [ngramMin, ngramMax]：2~4 阶同时覆盖短关键字（or/on/=）与长短语，
    // 冷启动（未见模板）AUC 比纯 3 阶高约 0.14。
    void features(std::string_view text, std::vector<uint32_t>& out) const {
        // ASCII 小写（与 str.lower() 在 ASCII 区间等价；非 ASCII 保持原样）
        std::string low(text);
        for (char& c : low)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        // codepoint 边界
        std::vector<size_t> bounds;
        bounds.reserve(low.size() + 1);
        for (size_t i = 0; i < low.size();) {
            const unsigned char c = static_cast<unsigned char>(low[i]);
            size_t len = 1;
            if (c >= 0xF0) len = 4;
            else if (c >= 0xE0) len = 3;
            else if (c >= 0xC0) len = 2;
            if (i + len > low.size()) len = 1;
            bounds.push_back(i);
            i += len;
        }
        bounds.push_back(low.size());
        const size_t cps = bounds.size() - 1;
        if (cps < ngramMin_) return;
        out.reserve(cps * (ngramMax_ - ngramMin_ + 1));
        for (size_t s = 0; s < cps; ++s) {
            const uint32_t maxN = static_cast<uint32_t>(
                std::min<size_t>(ngramMax_, cps - s));
            for (uint32_t n = ngramMin_; n <= maxN; ++n) {
                const size_t b = bounds[s];
                const size_t e = bounds[s + n];
                const uint32_t h = murmur3_32(low.data() + b, e - b, seed_);
                const int32_t s32 = static_cast<int32_t>(h);
                const uint32_t a = s32 < 0 ? static_cast<uint32_t>(-static_cast<int64_t>(s32))
                                           : static_cast<uint32_t>(s32);
                out.push_back(a % nFeatures_);
            }
        }
    }

    float scoreSparse(const std::vector<std::pair<uint32_t, float>>& w) const {
        float raw = 0.0f;
        for (auto& t : trees_) {
            int32_t n = 0;
            while (t.feature[n] >= 0) {
                const float v = lookup(w, static_cast<uint32_t>(t.feature[n]));
                n = (v <= t.threshold[n]) ? t.left[n] : t.right[n];
            }
            raw += t.value[n];
        }
        return raw;
    }

    static float lookup(const std::vector<std::pair<uint32_t, float>>& w, uint32_t idx) {
        size_t lo = 0, hi = w.size();
        while (lo < hi) {
            const size_t mid = (lo + hi) >> 1;
            if (w[mid].first < idx) lo = mid + 1;
            else hi = mid;
        }
        return (lo < w.size() && w[lo].first == idx) ? w[lo].second : 0.0f;
    }

    bool ok_ = false;
    uint32_t nFeatures_ = 0, ngramMin_ = 0, ngramMax_ = 0, seed_ = 0;
    std::vector<float> idf_;
    std::vector<Tree> trees_;
};

}  // namespace ml
}  // namespace novawaf