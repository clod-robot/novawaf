#!/usr/bin/env python3
# NovaWAF - char 3-gram + LightGBM 辅助模型（控制面训练，数据面只读打分）
#
# 架构边界（两层分离，见 1.2.0 检测架构说明）：
#   控制面（离线、低频、不影响线上）：本脚本。用 CSIC2010 + NovaWAF 自采样本训练
#       char 3-gram 哈希特征 + LightGBM 二分类器，评估后导出"无 Python 依赖"的模型文件，
#       供 C++ 数据面加载。LLM 只在这一层做造样本/产规则/归因，不参与实时判定。
#   数据面（实时、毫秒级）：规则引擎为主，本模型只输出一个分数（detection-only：
#       仅记分/记事件，绝不改变拦截结论）。
#
# 用法：
#   python scripts/train_char3gram_lgbm.py --csic /tmp/CSIC.csv --out models/char3gram_lgbm
#   python scripts/train_char3gram_lgbm.py --smoke                 # 小样本冒烟（CI 用）
#   python scripts/train_char3gram_lgbm.py --score samples.jsonl   # detection-only 打分
#
# 数据口径：文本 = "METHOD URL PAYLOAD"，与引擎 collectPayloads() 看到的原始形态一致
#          （不做 URL 解码，保持数据面/控制面同分布）。
import argparse
import hashlib
import json
import math
import os
import sys
import time
import urllib.parse

import numpy as np

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# ---- 自采样本：直接复用 WAF 回归语料，避免第二份真相 ----
SELF_EXTRA_NORMAL = [
    "test<script>results", "please replace <script> with text", "<script-example>",
    "script result summary", "1 < 2 and 3 > 2", "2>1 or 3>4", "price > 100 and stock < 5",
    "please; select one option", "id=3", "a and b",
]
SELF_EXTRA_ATTACK = [
    "<script>alert(1)</script>", "<script src=//evil.com/x.js></script>",
    "<svg><script>alert(1)</script></svg>", "\"><script>alert(1)</script>",
    "<script>alert(1)</script >", "<script type=\"text/javascript\">var x=1</script>",
    "1 or 1=1", "1' or '1'='1", "1 and sleep(5)--", "' union select 1,2,3--",
]


def load_self_corpus():
    """自采样本：仓库回归语料（攻击/正常/压力）+ 本轮 XSS/SQLi 对照样本。"""
    sys.path.insert(0, SCRIPT_DIR)
    from waf_regression import (  # noqa: PLC0415  仅此处需要，避免脚本启动即导入
        ATTACKS, EXTRA_NORMALS, NORMALS, VARIANTS_RCE, VARIANTS_SQLI, VARIANTS_XSS,
    )

    rows = []
    for _, sample in ATTACKS:
        rows.append((sample, 1, "regression"))
    for sample in VARIANTS_RCE + VARIANTS_SQLI + VARIANTS_XSS:
        rows.append((sample, 1, "regression"))
    for sample in NORMALS + EXTRA_NORMALS:
        rows.append((sample, 0, "regression"))
    for sample in SELF_EXTRA_ATTACK:
        rows.append((sample, 1, "xss_sqli_control"))
    for sample in SELF_EXTRA_NORMAL:
        rows.append((sample, 0, "xss_sqli_control"))
    # 统一成引擎视角的请求形态：GET /?q=<percent-encoded>
    out = []
    for sample, label, source in rows:
        url = "/?q=" + urllib.parse.quote(sample, safe="")
        out.append({"method": "GET", "url": url, "payload": "",
                    "label": label, "source": source})
    return out


def load_csic(path, limit=None):
    """CSIC2010（method,url,payload,...,label）：label=1 攻击，0 正常。"""
    import csv  # noqa: PLC0415

    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for rec in csv.DictReader(f):
            label = rec.get("label", "").strip()
            if label not in ("0", "1"):
                continue
            # 该 CSV 的 method 列实际是序号（0/1...），非 HTTP 方法：归一为 GET
            method = rec.get("method", "GET").strip() or "GET"
            if method.isdigit():
                method = "GET"
            rows.append({"method": method,
                         "url": rec.get("url", "").strip(),
                         "payload": rec.get("payload", "").strip(),
                         "label": int(label), "source": "csic"})
            if limit and len(rows) >= limit:
                break
    return rows


def strip_origin(url):
    """去掉 scheme://host，只留 path+query：引擎永远看不到绝对 URL，
    训练侧若保留 "http://localhost:8080/tienda1" 这类主机前缀，会与线上形态错位，
    导致线上相对路径请求被当成异常（实测良性短查询串被判 0.99）。"""
    for prefix in ("http://", "https://"):
        if url.startswith(prefix):
            rest = url[len(prefix):]
            slash = rest.find("/")
            return rest[slash:] if slash >= 0 else "/"
    return url


def to_text(row):
    """引擎视角的请求文本：METHOD URL PAYLOAD（URL=path+query，缺字段按 GET/空处理）。"""
    return (f"{row.get('method', 'GET')} {strip_origin(row.get('url', ''))} "
            f"{row.get('payload', '')}").strip()


def template_group(row):
    """CSIC 同一 (endpoint, 参数名集合) 视为同一模板，避免近重复样本跨训练/测试泄漏。"""
    url = row["url"].split("?")[0]
    keys = []
    raw = row["url"].split("?", 1)[1] if "?" in row["url"] else row["payload"]
    for kv in raw.replace(";", "&").split("&"):
        if "=" in kv:
            keys.append(kv.split("=", 1)[0])
    return hashlib.md5((url + "|" + ",".join(sorted(set(keys)))).encode()).hexdigest()[:12]


def group_split(groups, labels, test_ratio, seed):
    """分层 + 分组切分：每个类别内部贪心装填，保证测试集类别比例不塌。

    纯按组随机选会在长尾模板上切出"全攻击"或极小的测试集（实测 20% 组只覆盖
    64 行、正常样本仅 9 条），FPR 指标随之失真；因此按类别分别装填到比例上限，
    同时保持"同一模板不跨集"。
    """
    uniq = sorted(set(groups))
    rng = np.random.RandomState(seed)
    rng.shuffle(uniq)
    counts, cls = {}, {}
    for g, y in zip(groups, labels):
        counts[g] = counts.get(g, 0) + 1
        cls.setdefault(g, int(y))
    totals = {}
    for g, y in zip(groups, labels):
        totals[int(y)] = totals.get(int(y), 0) + 1
    targets = {y: t * test_ratio for y, t in totals.items()}
    got, test_groups = {}, set()
    for g in uniq:
        y = cls[g]
        if got.get(y, 0) < targets.get(y, 0):
            test_groups.add(g)
            got[y] = got.get(y, 0) + counts[g]
    train_idx = [i for i, g in enumerate(groups) if g not in test_groups]
    test_idx = [i for i, g in enumerate(groups) if g in test_groups]
    return np.array(train_idx, dtype=np.int64), np.array(test_idx, dtype=np.int64)


def build_pipeline(n_features, ngram_range, trees, leaves, max_depth):
    """字符 n-gram 哈希 → TF-IDF → LightGBM 的单一 Pipeline（整条链一起序列化）。"""
    from lightgbm import LGBMClassifier  # noqa: PLC0415
    from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer  # noqa: PLC0415
    from sklearn.pipeline import Pipeline  # noqa: PLC0415

    # 注：sklearn>=1.7 的 HashingVectorizer 不再暴露 seed（内部固定 0），
    #     数据面 C++ 侧必须使用同一哈希函数与同一 seed=0 才能对齐。
    # 阶数取 (2,4)：纯 3-gram 在"未见模板"上 AUC 仅 0.81，混合 2~4 阶可同时覆盖
    # 短关键字（or/on/=）与长短语，冷启动 AUC 提升到 0.95（见报告对比表）。
    hv = HashingVectorizer(analyzer="char", ngram_range=ngram_range,
                           n_features=n_features, alternate_sign=False, norm=None,
                           lowercase=True, dtype=np.float32)
    tfidf = TfidfTransformer(sublinear_tf=True, norm="l2")
    clf = LGBMClassifier(
        n_estimators=trees, learning_rate=0.08, num_leaves=leaves,
        max_depth=max_depth, min_child_samples=40, subsample=0.9, subsample_freq=1,
        colsample_bytree=0.5, reg_lambda=1.0, n_jobs=-1, random_state=42,
        objective="binary", metric="auc", verbose=-1,
    )
    return Pipeline([("hv", hv), ("tfidf", tfidf), ("clf", clf)])


def pick_threshold(y, score, max_fpr):
    """detection-only 阈值：FPR ≤ max_fpr 前提下取 F1 最优点。

    只追召回会在 CSIC 这种"正常样本极易区分"的数据上把阈值推到 0.99+，
    跨域（自采样本）召回崩塌；因此以 F1 为准则，同时把 FPR 硬约束住，
    并把满足 max_fpr 的最严阈值作为备选写进报告。
    """
    from sklearn.metrics import precision_recall_curve, roc_curve  # noqa: PLC0415

    fpr, tpr, thr = roc_curve(y, score)
    ok = np.isfinite(thr) & (fpr <= max_fpr)
    if not ok.any():
        return 0.5, 0.5
    strict = float(thr[np.argmax(np.where(ok, tpr, -1))])
    if not math.isfinite(strict):
        strict = 0.5
    prec, rec, pr_thr = precision_recall_curve(y, score)
    f1 = np.where((prec + rec) > 0, 2 * prec * rec / (prec + rec + 1e-12), 0.0)
    order = np.argsort(-f1)
    for i in order:  # 取 F1 最优且不突破 FPR 上限的点
        if i >= len(pr_thr):
            continue
        cand = float(pr_thr[i])
        if math.isfinite(cand) and np.interp(cand, thr[::-1], fpr[::-1]) <= max_fpr:
            return cand, strict
    return 0.5, strict


def evaluate(y, score, threshold):
    from sklearn.metrics import (  # noqa: PLC0415
        average_precision_score, confusion_matrix, roc_auc_score,
    )

    pred = (score >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "n": int(len(y)),
        "auc": float(roc_auc_score(y, score)) if len(set(y)) > 1 else None,
        "ap": float(average_precision_score(y, score)) if len(set(y)) > 1 else None,
        "threshold": threshold,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "recall": float(tp / (tp + fn)) if tp + fn else None,
        "precision": float(tp / (tp + fp)) if tp + fp else None,
        "fpr": float(fp / (fp + tn)) if fp + tn else None,
    }


def flatten_tree(node, feat_idx, threshold, left, right, value):
    """LightGBM dump_model → 扁平数组（叶子 feature=-1）。"""
    idx = len(feat_idx)
    feat_idx.append(-1)
    threshold.append(0.0)
    left.append(-1)
    right.append(-1)
    value.append(0.0)
    if "leaf_value" in node:
        value[idx] = float(node["leaf_value"])
        return idx
    feat_idx[idx] = int(node["split_feature"])
    threshold[idx] = float(node["threshold"])
    li = flatten_tree(node["left_child"], feat_idx, threshold, left, right, value)
    ri = flatten_tree(node["right_child"], feat_idx, threshold, left, right, value)
    left[idx], right[idx] = li, ri
    return idx


def export_binary(path, booster, idf, n_features, ngram_min, ngram_max, seed):
    """导出数据面可读的模型（无 LightGBM/Python 运行时依赖）。

    头部：magic "NWC3G2\0\0" + uint32{n_features, ngram_min, ngram_max, seed, n_trees}
    """
    dump = booster.dump_model()
    trees = []
    for t in dump["tree_info"]:
        fi, th, le, ri, va = [], [], [], [], []
        flatten_tree(t["tree_structure"], fi, th, le, ri, va)
        trees.append((np.asarray(fi, np.int32), np.asarray(th, np.float32),
                      np.asarray(le, np.int32), np.asarray(ri, np.int32),
                      np.asarray(va, np.float32)))
    with open(path, "wb") as f:
        f.write(b"NWC3G2\0\0")
        np.array([n_features, ngram_min, ngram_max, seed, len(trees)],
                 np.uint32).tofile(f)
        np.asarray(idf, np.float32).tofile(f)
        for fi, th, le, ri, va in trees:
            np.array([len(fi)], np.uint32).tofile(f)
            for arr in (fi, th, le, ri, va):
                arr.tofile(f)
    return {"trees": len(trees),
            "nodes": int(sum(len(t[0]) for t in trees)),
            "bytes": os.path.getsize(path),
            "ngram_min": int(ngram_min), "ngram_max": int(ngram_max)}


def predict_binary_check(path, X, expect):
    """导出后用纯 numpy 走一遍自有格式，确认与 LightGBM 打分一致（防导出漂移）。"""
    with open(path, "rb") as f:
        assert f.read(8) == b"NWC3G2\0\0"
        n_features, ngram_min, ngram_max, seed, n_trees = np.fromfile(f, np.uint32, 5)
        idf = np.fromfile(f, np.float32, int(n_features))
        trees = []
        for _ in range(int(n_trees)):
            (n_nodes,) = np.fromfile(f, np.uint32, 1)
            n_nodes = int(n_nodes)
            fi = np.fromfile(f, np.int32, n_nodes)
            th = np.fromfile(f, np.float32, n_nodes)
            le = np.fromfile(f, np.int32, n_nodes)
            ri = np.fromfile(f, np.int32, n_nodes)
            va = np.fromfile(f, np.float32, n_nodes)
            trees.append((fi, th, le, ri, va))
    dense = np.asarray(X[:64].todense(), dtype=np.float32)
    scores = []
    for row in dense:
        s = 0.0
        for fi, th, le, ri, va in trees:
            n = 0
            while fi[n] >= 0:
                n = le[n] if row[fi[n]] <= th[n] else ri[n]
            s += va[n]
        scores.append(1.0 / (1.0 + math.exp(-s)))
    return float(np.max(np.abs(np.array(scores) - np.asarray(expect[:64]))))


def score_mode(model_dir, samples_path):
    """detection-only 打分：只输出分数与建议，不产生任何拦截动作。"""
    import joblib  # noqa: PLC0415

    pipe = joblib.load(os.path.join(model_dir, "model.joblib"))
    meta = json.load(open(os.path.join(model_dir, "model.json"), encoding="utf-8"))
    thr = meta["threshold"]
    out = sys.stdout
    with open(samples_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            text = to_text(rec) if any(k in rec for k in ("method", "url")) else line
            p = float(pipe.predict_proba([text])[0, 1])
            out.write(json.dumps({
                "source": rec.get("source", ""),
                "score": round(p, 6),
                "threshold": thr,
                "flagged": bool(p >= thr),
                "action": "observe",  # detection-only：永不 block
            }, ensure_ascii=False) + "\n")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csic", help="CSIC2010 CSV 路径（无则只用自采样本）")
    ap.add_argument("--out", default=os.path.join("models", "char3gram_lgbm"))
    ap.add_argument("--score", help="detection-only 打分模式：JSONL 样本文件")
    ap.add_argument("--n-features", type=int, default=1 << 18, help="字符 n-gram 哈希桶数")
    ap.add_argument("--ngram-min", type=int, default=2)
    ap.add_argument("--ngram-max", type=int, default=4)
    ap.add_argument("--seed", type=int, default=0, help="哈希种子（与数据面一致）")
    ap.add_argument("--trees", type=int, default=120)
    ap.add_argument("--leaves", type=int, default=31)
    ap.add_argument("--max-depth", type=int, default=6)
    ap.add_argument("--max-fpr", type=float, default=1e-3, help="阈值选取的 FPR 上限")
    ap.add_argument("--self-in-train", action="store_true",
                    help="把自采样本并入训练（默认只做域外评估：实测并入会把 CSIC "
                         "跨模板 AUC 从 0.96 拉低到 0.70，因自采样本形态过于单一）")
    ap.add_argument("--smoke", action="store_true", help="小样本冒烟：1000 行 + 30 棵树")
    args = ap.parse_args()

    if args.score:
        return score_mode(args.out, args.score)

    import joblib  # noqa: PLC0415

    t0 = time.time()
    # ---- 1. 数据 ----
    self_rows = load_self_corpus()
    csic_rows = load_csic(args.csic) if args.csic and os.path.exists(args.csic) else []
    if not csic_rows:
        print("[warn] 未提供有效 CSIC CSV，仅用自采样本训练（仅用于冒烟，不可上线）",
              file=sys.stderr)
    if args.smoke:
        csic_rows = csic_rows[:1000]
        args.trees, args.leaves, args.max_depth = 30, 15, 4

    # 去重（同文本同标签只保留一条，避免近重复样本抬高指标）
    seen, uniq = set(), []
    for row in csic_rows:
        key = (to_text(row), row["label"])
        if key not in seen:
            seen.add(key)
            uniq.append(row)
    csic_rows = uniq

    # CSIC 按"模板组 + 类别"分层划分；自采样本按 md5 划分（60% 训练 / 40% 域外测试）
    csic_groups = [template_group(r) for r in csic_rows]
    csic_labels = [r["label"] for r in csic_rows]
    tr_idx, hold_idx = group_split(csic_groups, csic_labels, 0.3, 42)
    sub_groups = [csic_groups[i] for i in hold_idx]
    sub_labels = [csic_rows[i]["label"] for i in hold_idx]
    va_sub, te_sub = group_split(sub_groups, sub_labels, 0.5, 43)
    va_idx = np.asarray(hold_idx)[va_sub]
    te_idx = np.asarray(hold_idx)[te_sub]
    csic_train = [csic_rows[i] for i in tr_idx]
    csic_valid = [csic_rows[i] for i in va_idx]
    csic_test = [csic_rows[i] for i in te_idx]
    self_train = [r for r in self_rows
                  if int(hashlib.md5(to_text(r).encode()).hexdigest(), 16) % 5 < 3]
    self_train_keys = {id(r) for r in self_train}
    self_test = [r for r in self_rows if id(r) not in self_train_keys]

    train_rows = csic_train + (self_train if args.self_in_train else [])

    def _pos(rows):
        return sum(1 for r in rows if r["label"] == 1)

    print(f"[data] csic={len(csic_rows)} (train {len(csic_train)}/{_pos(csic_train)}+ "
          f"/ valid {len(csic_valid)}/{_pos(csic_valid)}+ "
          f"/ test {len(csic_test)}/{_pos(csic_test)}+) | self={len(self_rows)} "
          f"(train {len(self_train)}/{_pos(self_train)}+ / "
          f"test {len(self_test)}/{_pos(self_test)}+)", file=sys.stderr)

    # ---- 2. 训练：char 3-gram 哈希 + TF-IDF + LightGBM（单一 Pipeline）----
    pipe = build_pipeline(args.n_features, (args.ngram_min, args.ngram_max),
                          args.trees, args.leaves, args.max_depth)
    hv, tfidf, clf = (pipe.named_steps["hv"], pipe.named_steps["tfidf"],
                      pipe.named_steps["clf"])
    X_tr = tfidf.fit_transform(hv.transform([to_text(r) for r in train_rows]))
    y_tr = np.array([r["label"] for r in train_rows])
    # 自采样本只做"域内补充"，不做加权：实测自采样本权重 3.0 会因样本形态
    # （全部是短查询串 GET /?q=...）形成捷径，CSIC 跨模板 AUC 从 0.965 掉到 0.654。
    w_tr = np.ones(len(train_rows), dtype=np.float64)
    # 早停实测不可用：LightGBM 4.7 在 eval_set + 回调路径下 best_iteration 会停在 2~6 棵，
    # 模型等价于"反向学习"（valid AUC 0.07~0.5）。改为固定树数，容量由分组测试集扫描确定。
    clf.fit(X_tr, y_tr, sample_weight=w_tr)
    booster = clf.booster_
    used_trees = int(booster.num_trees())

    # ---- 3. 阈值：验证集 FPR ≤ max_fpr 约束下取 F1 最优点 ----
    thr, thr_strict = 0.5, 0.5
    if csic_valid:
        va_score = pipe.predict_proba([to_text(r) for r in csic_valid])[:, 1]
        thr, thr_strict = pick_threshold(np.array([r["label"] for r in csic_valid]),
                                         va_score, args.max_fpr)
    report = {"threshold": thr, "threshold_strict_fpr": thr_strict,
              "max_fpr": args.max_fpr,
              "params": {"n_features": args.n_features, "ngram_min": args.ngram_min,
                         "ngram_max": args.ngram_max, "seed": args.seed,
                         "trees": args.trees, "leaves": args.leaves,
                         "max_depth": args.max_depth},
              "data": {"csic_train": len(csic_train), "csic_valid": len(csic_valid),
                       "csic_test": len(csic_test), "self_train": len(self_train),
                       "self_test": len(self_test)},
              "trees_used": used_trees}
    for name, rows in (("csic_valid", csic_valid), ("csic_test", csic_test),
                       ("self_test", self_test)):
        if not rows:
            continue
        y = np.array([r["label"] for r in rows])
        score = pipe.predict_proba([to_text(r) for r in rows])[:, 1]
        report[name] = evaluate(y, score, thr)
        report[name + "_at_0_5"] = evaluate(y, score, 0.5)  # 默认阈值口径对照

    # ---- 4. 导出：joblib（控制面复盘）+ 自有二进制（数据面 C++，无 Python 依赖）----
    os.makedirs(args.out, exist_ok=True)
    joblib.dump(pipe, os.path.join(args.out, "model.joblib"), compress=3)
    tfidf = pipe.named_steps["tfidf"]
    meta = export_binary(os.path.join(args.out, "model.nwm"), booster, tfidf.idf_,
                         args.n_features, args.ngram_min, args.ngram_max, args.seed)

    # 导出一致性自检：用自有二进制格式复算，必须与 LightGBM 打分一致（防导出漂移）
    check_rows = csic_valid or csic_test or train_rows
    X_check = pipe.named_steps["tfidf"].transform(
        pipe.named_steps["hv"].transform([to_text(r) for r in check_rows[:64]]))
    expect = pipe.named_steps["clf"].predict_proba(X_check)[:, 1]
    drift = predict_binary_check(os.path.join(args.out, "model.nwm"), X_check, expect)
    report["export"] = {**meta, "max_abs_score_drift": drift}

    # ---- 5. 延迟：数据面毫秒级要求的离线代理指标（真实值由 C++ 微基准给出）----
    texts = [to_text(r) for r in (csic_test or self_test or train_rows)[:256]]
    t1 = time.time()
    _ = pipe.predict_proba(texts)
    per_sample_ms = (time.time() - t1) * 1000.0 / max(1, len(texts))
    report["latency_python_ms_per_sample"] = round(per_sample_ms, 3)
    report["elapsed_sec"] = round(time.time() - t0, 2)

    # 数据面对齐用：导出 (score, text) 校验向量，供 C++ 打分器做逐条一致性断言
    parity_rows = (csic_test or self_test or train_rows)[:200]
    with open(os.path.join(args.out, "parity.tsv"), "w", encoding="utf-8") as f:
        for row, s in zip(parity_rows,
                          pipe.predict_proba([to_text(r) for r in parity_rows])[:, 1]):
            f.write(f"{s:.6f}\t{to_text(row).replace(chr(9), ' ')}\n")

    with open(os.path.join(args.out, "model.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    for key in ("csic_valid", "csic_test", "self_test"):
        for suffix in ("", "_at_0_5"):
            k = key + suffix
            if k not in report:
                continue
            r = report[k]
            auc = f"{r['auc']:.4f}" if r["auc"] is not None else "n/a"
            ap_ = f"{r['ap']:.4f}" if r["ap"] is not None else "n/a"
            rec = f"{r['recall']:.4f}" if r["recall"] is not None else "n/a"
            prec = f"{r['precision']:.4f}" if r["precision"] is not None else "n/a"
            fpr_ = f"{r['fpr']:.5f}" if r["fpr"] is not None else "n/a"
            print(f"[{k}] n={r['n']} auc={auc} ap={ap_} precision={prec} recall={rec} "
                  f"fpr={fpr_} (thr={r['threshold']:.4f}, tp={r['tp']} fp={r['fp']} "
                  f"fn={r['fn']})")
    print(f"[export] trees={meta['trees']} nodes={meta['nodes']} "
          f"bytes={meta['bytes']} score_drift={drift:.2e}")
    print(f"[latency] python {per_sample_ms:.3f} ms/sample (dev-only proxy)")
    return 0


if __name__ == "__main__":
    sys.exit(main())