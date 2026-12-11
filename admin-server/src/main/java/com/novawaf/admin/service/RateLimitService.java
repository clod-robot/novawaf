package com.novawaf.admin.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.novawaf.admin.common.BusinessException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.*;

/**
 * 端点分级限流阈值管理：policy 读写（novawaf:ratelimit:policy + version 触发引擎热加载）、
 * 采集分布与运行指标查询（引擎每分钟上报 novawaf:ratelimit:dist:* / metrics）。
 * 五类端点配额独立：static 只记账不限速；auth 按用户名+IP 双维度（引擎侧实现）。
 * 上线阶段 stage：0 monitor-only → 1 auth enforce → 2 +read/write/upload → 3 +封禁阶梯(仅到 L2)。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class RateLimitService {
    private final StringRedisTemplate redis;
    private final ObjectMapper om = new ObjectMapper();

    public static final String K_POLICY = "novawaf:ratelimit:policy";
    public static final String K_VERSION = "novawaf:ratelimit:version";
    public static final String K_METRICS = "novawaf:ratelimit:metrics";
    public static final String K_DIST_PREFIX = "novawaf:ratelimit:dist:";
    public static final String K_AUDIT = "novawaf:ratelimit:adjustments";
    public static final String K_AUTO_STATE = "novawaf:ratelimit:auto:state";
    public static final List<String> CLASSES = List.of("read", "write", "upload", "auth", "static");
    static final long SAMPLE_MINUTES = 60;
    static final long DOWN_STABLE_MINUTES = 3 * 24 * 60;
    static final long UP_COOLDOWN_SEC = 3600;
    static final long DOWN_COOLDOWN_SEC = 86400;
    static final int RECOVER_NORMAL_MINUTES = 10;

    record Calibration(String action, double qps, int burst) {}

    /** 默认策略：与引擎 EndpointRateGuard::defaultPolicy 保持一致（「中」档，stage=0） */
    public Map<String, Object> defaultPolicy() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("stage", 0);
        p.put("banStrikes", 3);
        p.put("banSec", 300);
        Map<String, Object> cls = new LinkedHashMap<>();
        cls.put("read",   Map.of("qps", 20,  "burst", 40, "minQps", 20,  "enabled", true, "auto", false));
        cls.put("write",  Map.of("qps", 5,   "burst", 10, "minQps", 5,   "enabled", true, "auto", false));
        cls.put("upload", Map.of("qps", 2,   "burst", 4,  "minQps", 2,   "enabled", true, "auto", false));
        cls.put("auth",   Map.of("qps", 0.1, "burst", 3,  "minQps", 0.1, "enabled", true, "auto", false));
        cls.put("static", Map.of("qps", 0,   "burst", 0,  "minQps", 0,   "enabled", true, "auto", false));
        p.put("classes", cls);
        p.put("autoTune", Map.of("enabled", false, "anomalyProtect", true, "freezeOnAttack", true));
        p.put("authPaths", List.of("/api/auth/login", "/api/auth/captcha", "/api/auth/mfa"));
        p.put("uploadPaths", List.of("/api/upload", "/api/files"));
        return p;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> get() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policy", currentPolicy());
        String ver = redis.opsForValue().get(K_VERSION);
        out.put("version", ver == null ? "0" : ver);
        out.put("metrics", parse(redis.opsForValue().get(K_METRICS)));
        Map<String, Object> dist = new LinkedHashMap<>();
        for (String c : CLASSES) dist.put(c, parse(redis.opsForValue().get(K_DIST_PREFIX + c)));
        out.put("dist", dist);
        out.put("autoState", parse(redis.opsForValue().get(K_AUTO_STATE)));
        return out;
    }

    private Object parse(String s) {
        if (s == null) return null;
        try { return om.readValue(s, Object.class); } catch (Exception e) { return s; }
    }

    /** 校验并下发：字段级合并当前配置，INCR 版本号触发引擎 3s 内热加载 */
    @SuppressWarnings("unchecked")
    public synchronized String update(Map<String, Object> req) {
        if (req == null) throw new BusinessException(400, "配置不能为空");
        long stage = asLong(req.get("stage"), 0);
        if (stage < 0 || stage > 3) throw new BusinessException(400, "stage 取值 0-3");
        long banStrikes = asLong(req.get("banStrikes"), 3);
        if (banStrikes < 1 || banStrikes > 100) throw new BusinessException(400, "banStrikes 取值 1-100");
        long banSec = asLong(req.get("banSec"), 300);
        if (banSec < 10 || banSec > 86400) throw new BusinessException(400, "banSec 取值 10-86400");

        Object curObj = parse(redis.opsForValue().get(K_POLICY));
        Map<String, Object> cfg = new LinkedHashMap<>(
                curObj instanceof Map ? (Map<String, Object>) curObj : defaultPolicy());
        cfg.put("stage", stage);
        cfg.put("banStrikes", banStrikes);
        cfg.put("banSec", banSec);

        Object clsReq = req.get("classes");
        Map<String, Object> clsCur = cfg.get("classes") instanceof Map
                ? new LinkedHashMap<>((Map<String, Object>) cfg.get("classes")) : new LinkedHashMap<>();
        if (clsReq instanceof Map) {
            Map<String, Object> cr = (Map<String, Object>) clsReq;
            for (String c : CLASSES) {
                if (!(cr.get(c) instanceof Map)) continue;
                Map<String, Object> in = (Map<String, Object>) cr.get(c);
                Map<String, Object> merged = new LinkedHashMap<>(
                        clsCur.get(c) instanceof Map ? (Map<String, Object>) clsCur.get(c) : Map.of());
                double qps = asDouble(in.get("qps"), asDouble(merged.get("qps"), 0));
                long burst = asLong(in.get("burst"), asLong(merged.get("burst"), 0));
                double minQps = asDouble(in.get("minQps"), asDouble(merged.get("minQps"), 0));
                if (qps < 0 || qps > 100000) throw new BusinessException(400, c + ".qps 取值 0-100000");
                if (burst < 0 || burst > 1000000) throw new BusinessException(400, c + ".burst 取值 0-1000000");
                boolean enabled = in.containsKey("enabled")
                        ? Boolean.TRUE.equals(in.get("enabled")) : asBoolean(merged.get("enabled"), true);
                if (!"static".equals(c) && enabled && qps <= 0)
                    throw new BusinessException(400, c + " 启用时 qps 必须 > 0");
                merged.put("qps", qps);
                merged.put("burst", burst);
                merged.put("minQps", minQps);
                merged.put("enabled", enabled);
                merged.put("auto", asBoolean(in.get("auto"), asBoolean(merged.get("auto"), false)));
                clsCur.put(c, merged);
            }
            cfg.put("classes", clsCur);
        }
        if (req.get("authPaths") instanceof List) cfg.put("authPaths", strList(req.get("authPaths"), 64));
        if (req.get("uploadPaths") instanceof List) cfg.put("uploadPaths", strList(req.get("uploadPaths"), 64));
        if (req.get("autoTune") instanceof Map) {
            Map<String, Object> in = (Map<String, Object>) req.get("autoTune");
            Map<String, Object> merged = cfg.get("autoTune") instanceof Map
                    ? new LinkedHashMap<>((Map<String, Object>) cfg.get("autoTune")) : new LinkedHashMap<>();
            merged.put("enabled", asBoolean(in.get("enabled"), asBoolean(merged.get("enabled"), false)));
            merged.put("anomalyProtect", asBoolean(in.get("anomalyProtect"), asBoolean(merged.get("anomalyProtect"), true)));
            merged.put("freezeOnAttack", asBoolean(in.get("freezeOnAttack"), asBoolean(merged.get("freezeOnAttack"), true)));
            cfg.put("autoTune", merged);
        }
        cfg.put("updatedAt", System.currentTimeMillis() / 1000);

        try {
            redis.opsForValue().set(K_POLICY, om.writeValueAsString(cfg));
            redis.opsForValue().increment(K_VERSION);
        } catch (Exception e) {
            throw new BusinessException(500, "下发限流策略失败: " + e.getMessage());
        }
        String[] stageName = {"monitor-only 采集", "auth 限流", "read/write/upload 限流", "封禁阶梯(L2)"};
        return "策略已下发，当前阶段 " + stage + "（" + stageName[(int) stage] + "），引擎 3 秒内热生效";
    }

    /** 一键采纳当前建议值。手工采纳按建议值执行，自动标定另受 AIMD 单步幅度约束。 */
    public synchronized String adopt(String cls, String actor) {
        requireDynamicClass(cls);
        Map<String, Object> cfg = currentPolicy();
        Map<String, Object> d = asMap(parse(redis.opsForValue().get(K_DIST_PREFIX + cls)));
        if (d == null || asLong(d.get("keys"), 0) <= 0 || asDouble(d.get("suggestQps"), 0) <= 0)
            throw new BusinessException(409, cls + " 样本不足，暂不能采纳建议值");
        if (System.currentTimeMillis() / 1000 - asLong(d.get("ts"), 0) > 600)
            throw new BusinessException(409, cls + " 采集数据已过期，请先刷新");
        Map<String, Object> cc = mutableClass(cfg, cls);
        double oldQps = asDouble(cc.get("qps"), 0);
        int oldBurst = (int) asLong(cc.get("burst"), 0);
        double newQps = Math.max(asDouble(d.get("suggestQps"), 0), asDouble(cc.get("minQps"), 0));
        // 与引擎同一口径：burst 至少 3 个令牌并覆盖 3 秒连续流量，避免低流量时段
        // 观测峰值只有 1 时把桶容量砍到 1，导致正常突发直接被 429（旧数据也能兜住）。
        long newBurst = Math.max(Math.max(asLong(d.get("suggestBurst"), oldBurst),
                (long) Math.ceil(newQps * 3)), 3);
        if (newQps > 100000 || newBurst > 1000000) throw new BusinessException(400, "建议值超出允许范围");
        cc.put("qps", newQps);
        cc.put("burst", (int) newBurst);
        long now = System.currentTimeMillis() / 1000;
        publish(cfg, List.of(adjustment(actor, cls, "adopt", "一键采纳 P99 建议值", now,
                oldQps, oldBurst, newQps, (int) newBurst, d)));
        return cls + " 已采纳建议值：QPS " + newQps + "，Burst " + newBurst;
    }

    /** 最近阈值调整审计，倒序返回。 */
    public List<Object> adjustments(int limit) {
        int n = Math.min(Math.max(limit, 1), 500);
        List<String> raw = redis.opsForList().range(K_AUDIT, -n, -1);
        List<Object> out = new ArrayList<>();
        if (raw != null) {
            for (int i = raw.size() - 1; i >= 0; --i) out.add(parse(raw.get(i)));
        }
        return out;
    }

    /** 按单次调整记录恢复旧值；回滚本身也形成可审计记录。 */
    public synchronized String rollback(String id, String actor) {
        if (id == null || id.isBlank()) throw new BusinessException(400, "调整记录 ID 不能为空");
        List<String> raw = redis.opsForList().range(K_AUDIT, 0, -1);
        Map<String, Object> found = null;
        if (raw != null) for (String s : raw) {
            Map<String, Object> e = asMap(parse(s));
            if (e != null && id.equals(String.valueOf(e.get("id")))) { found = e; break; }
        }
        if (found == null) throw new BusinessException(404, "调整记录不存在");
        String cls = String.valueOf(found.get("cls"));
        requireDynamicClass(cls);
        double restoreQps = asDouble(found.get("oldQps"), -1);
        int restoreBurst = (int) asLong(found.get("oldBurst"), -1);
        if (restoreQps <= 0 || restoreQps > 100000 || restoreBurst < 0 || restoreBurst > 1000000)
            throw new BusinessException(409, "该记录缺少可恢复的旧阈值");

        Map<String, Object> cfg = currentPolicy();
        Map<String, Object> cc = mutableClass(cfg, cls);
        double oldQps = asDouble(cc.get("qps"), 0);
        int oldBurst = (int) asLong(cc.get("burst"), 0);
        cc.put("qps", restoreQps);
        cc.put("burst", restoreBurst);
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> audit = adjustment(actor, cls, "rollback", "回滚调整 " + id, now,
                oldQps, oldBurst, restoreQps, restoreBurst, null);
        audit.put("rollbackOf", id);
        publish(cfg, List.of(audit));

        Map<String, Object> state = currentState();
        Map<String, Object> st = stateFor(state, cls);
        st.put("tightened", false);
        st.put("normalMinutes", 0);
        st.put("stableLowMinutes", 0);
        st.put("lastCalibrateAt", now);
        saveState(state);
        return cls + " 已回滚到 QPS " + restoreQps + "，Burst " + restoreBurst;
    }

    @Scheduled(fixedDelayString = "${novawaf.ratelimit.autotune-interval-ms:60000}", initialDelay = 75000)
    public void scheduledAutoTune() {
        try { autoTuneOnce(System.currentTimeMillis() / 1000); }
        catch (Exception e) { log.warn("端点限流自动调整失败: {}", e.getMessage()); }
    }

    /**
     * 每分钟状态机：异常收紧优先；收紧期间不标定；恢复/标定只写当前 policy，
     * 状态独立持久化，进程重启后仍能回弹。攻击期直接跳过，防止污染标定依据。
     */
    @SuppressWarnings("unchecked")
    public synchronized int autoTuneOnce(long now) {
        Map<String, Object> cfg = currentPolicy();
        Map<String, Object> auto = asMap(cfg.get("autoTune"));
        if (auto == null || !asBoolean(auto.get("enabled"), false)) return 0;
        Map<String, Object> metrics = asMap(parse(redis.opsForValue().get(K_METRICS)));
        boolean attack = metrics != null && asBoolean(metrics.get("attackActive"), false);
        if (attack && asBoolean(auto.get("freezeOnAttack"), true)) return 0;

        Map<String, Object> state = currentState();
        List<Map<String, Object>> audits = new ArrayList<>();
        boolean changed = false;
        for (String cls : CLASSES) {
            if ("static".equals(cls)) continue;
            Map<String, Object> current = asMap(asMap(cfg.get("classes")).get(cls));
            if (current == null || !asBoolean(current.get("auto"), false)
                    || !asBoolean(current.get("enabled"), true)) continue;
            Map<String, Object> d = asMap(parse(redis.opsForValue().get(K_DIST_PREFIX + cls)));
            if (d == null || asLong(d.get("keys"), 0) <= 0 || now - asLong(d.get("ts"), 0) > 180) continue;
            Map<String, Object> st = stateFor(state, cls);
            Map<String, Object> cc = mutableClass(cfg, cls);
            double oldQps = asDouble(cc.get("qps"), 0);
            int oldBurst = (int) asLong(cc.get("burst"), 0);
            double minQps = asDouble(cc.get("minQps"), 0);
            boolean anomaly = asBoolean(d.get("anomaly"), false);

            if (asBoolean(st.get("tightened"), false)) {
                int normal = anomaly ? 0 : (int) asLong(st.get("normalMinutes"), 0) + 1;
                st.put("normalMinutes", normal);
                if (normal >= RECOVER_NORMAL_MINUTES) {
                    double tightenedQps = asDouble(st.get("tightenedQps"), -1);
                    int tightenedBurst = (int) asLong(st.get("tightenedBurst"), -1);
                    // 收紧期间若运维手工改值，不覆盖其新配置，只退出收紧状态。
                    if (Math.abs(oldQps - tightenedQps) < 0.000001 && oldBurst == tightenedBurst) {
                        double restoreQps = asDouble(st.get("restoreQps"), oldQps);
                        int restoreBurst = (int) asLong(st.get("restoreBurst"), oldBurst);
                        cc.put("qps", restoreQps);
                        cc.put("burst", restoreBurst);
                        audits.add(adjustment("auto", cls, "rebound", "连续 10 分钟正常，自动回弹", now,
                                oldQps, oldBurst, restoreQps, restoreBurst, d));
                        changed = true;
                    }
                    st.put("tightened", false);
                    st.put("normalMinutes", 0);
                    st.put("lastCalibrateAt", now);
                }
                continue;
            }

            if (anomaly && asBoolean(auto.get("anomalyProtect"), true)) {
                double newQps = Math.max(minQps, oldQps * 0.5);
                int newBurst = Math.max(1, oldBurst / 2);
                if (newQps < oldQps - 0.000001 || newBurst < oldBurst) {
                    cc.put("qps", newQps);
                    cc.put("burst", newBurst);
                    st.put("tightened", true);
                    st.put("restoreQps", oldQps);
                    st.put("restoreBurst", oldBurst);
                    st.put("tightenedQps", newQps);
                    st.put("tightenedBurst", newBurst);
                    st.put("normalMinutes", 0);
                    audits.add(adjustment("auto", cls, "tighten", "端点 EWMA+CUSUM 异常，临时收紧 50%", now,
                            oldQps, oldBurst, newQps, newBurst, d));
                    changed = true;
                    continue;
                }
            }

            Long size = redis.opsForList().size(K_DIST_PREFIX + cls + ":hist");
            long history = size == null ? 0 : size;
            if (history < SAMPLE_MINUTES) continue;
            double suggested = Math.max(asDouble(d.get("suggestQps"), 0), minQps);
            long stable = asLong(st.get("stableLowMinutes"), 0);
            stable = suggested < oldQps * 0.5 ? stable + 1 : 0;
            st.put("stableLowMinutes", stable);
            Optional<Calibration> decision = calibrationDecision(oldQps, oldBurst, minQps,
                    suggested, (int) asLong(d.get("suggestBurst"), oldBurst), history,
                    stable, asLong(st.get("lastCalibrateAt"), 0), now);
            if (decision.isEmpty()) continue;
            Calibration target = decision.get();
            cc.put("qps", target.qps());
            cc.put("burst", target.burst());
            st.put("lastCalibrateAt", now);
            String reason = "up".equals(target.action())
                    ? "样本充分且建议值偏差超过 30%，AIMD 快速上调"
                    : "连续 3 天低于当前阈值 50%，AIMD 缓慢下调";
            audits.add(adjustment("auto", cls, "calibrate-" + target.action(), reason, now,
                    oldQps, oldBurst, target.qps(), target.burst(), d));
            changed = true;
        }
        if (changed) publish(cfg, audits);
        saveState(state);
        return audits.size();
    }

    /** 自动标定纯决策：上调快、下调慢，任何单步都不超过 ±20%。 */
    static Optional<Calibration> calibrationDecision(double currentQps, int currentBurst, double minQps,
                                                      double suggestedQps, int suggestedBurst,
                                                      long historyMinutes, long stableLowMinutes,
                                                      long lastCalibrateAt, long now) {
        if (historyMinutes < SAMPLE_MINUTES || currentQps <= 0) return Optional.empty();
        double target = Math.max(suggestedQps, minQps);
        if (target > currentQps) {
            if (target / currentQps <= 1.3 || now - lastCalibrateAt < UP_COOLDOWN_SEC)
                return Optional.empty();
            double qps = Math.min(target, currentQps * 1.2);
            return Optional.of(new Calibration("up", qps, cappedBurst(currentBurst, suggestedBurst, true)));
        }
        if (target < currentQps * 0.5 && stableLowMinutes >= DOWN_STABLE_MINUTES
                && now - lastCalibrateAt >= DOWN_COOLDOWN_SEC) {
            double qps = Math.max(minQps, Math.max(target, currentQps * 0.8));
            if (qps >= currentQps - 0.000001) return Optional.empty();
            return Optional.of(new Calibration("down", qps, cappedBurst(currentBurst, suggestedBurst, false)));
        }
        return Optional.empty();
    }

    private static int cappedBurst(int current, int suggested, boolean up) {
        if (suggested <= 0) return Math.max(1, current);
        double bounded = up ? Math.min(suggested, current * 1.2) : Math.max(suggested, current * 0.8);
        return Math.max(1, (int) Math.round(bounded));
    }

    /**
     * 当前策略 = 内置默认值 ← Redis 已存值（逐类合并）。
     * 旧版本写入的策略没有 autoTune / classes.auto 字段，这里补齐后，
     * 前端能稳定渲染“自动调参关闭”，自动状态机也不会把缺失字段当异常。
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> currentPolicy() {
        Map<String, Object> base = defaultPolicy();
        Map<String, Object> parsed = asMap(parse(redis.opsForValue().get(K_POLICY)));
        if (parsed == null) return base;

        Map<String, Object> cfg = new LinkedHashMap<>(base);
        cfg.putAll(parsed);
        Map<String, Object> classes = new LinkedHashMap<>();
        Map<String, Object> baseClasses = asMap(base.get("classes"));
        for (Map.Entry<String, Object> e : baseClasses.entrySet())
            classes.put(e.getKey(), new LinkedHashMap<>(asMap(e.getValue())));
        Map<String, Object> stored = asMap(parsed.get("classes"));
        if (stored != null) for (Map.Entry<String, Object> e : stored.entrySet()) {
            Map<String, Object> merged = classes.containsKey(e.getKey())
                    ? new LinkedHashMap<>(asMap(classes.get(e.getKey()))) : new LinkedHashMap<>();
            if (e.getValue() instanceof Map) merged.putAll(asMap(e.getValue()));
            classes.put(e.getKey(), merged);
        }
        cfg.put("classes", classes);
        Map<String, Object> auto = new LinkedHashMap<>(asMap(base.get("autoTune")));
        if (parsed.get("autoTune") instanceof Map) auto.putAll(asMap(parsed.get("autoTune")));
        cfg.put("autoTune", auto);
        return cfg;
    }

    private Map<String, Object> mutableClass(Map<String, Object> cfg, String cls) {
        Map<String, Object> classes = asMap(cfg.get("classes"));
        Map<String, Object> cc = asMap(classes.get(cls));
        Map<String, Object> out = cc == null ? new LinkedHashMap<>() : new LinkedHashMap<>(cc);
        classes.put(cls, out);
        return out;
    }

    private Map<String, Object> currentState() {
        Map<String, Object> state = asMap(parse(redis.opsForValue().get(K_AUTO_STATE)));
        return state == null ? new LinkedHashMap<>() : new LinkedHashMap<>(state);
    }

    private Map<String, Object> stateFor(Map<String, Object> state, String cls) {
        Map<String, Object> st = asMap(state.get(cls));
        Map<String, Object> out = st == null ? new LinkedHashMap<>() : new LinkedHashMap<>(st);
        state.put(cls, out);
        return out;
    }

    private Map<String, Object> adjustment(String actor, String cls, String action, String reason, long now,
                                           double oldQps, int oldBurst, double newQps, int newBurst,
                                           Map<String, Object> d) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("id", UUID.randomUUID().toString());
        e.put("ts", now);
        e.put("actor", actor == null || actor.isBlank() ? "system" : actor);
        e.put("cls", cls);
        e.put("action", action);
        e.put("reason", reason);
        e.put("oldQps", oldQps);
        e.put("oldBurst", oldBurst);
        e.put("newQps", newQps);
        e.put("newBurst", newBurst);
        if (d != null) {
            e.put("p99", asDouble(d.get("p99"), 0));
            e.put("suggestQps", asDouble(d.get("suggestQps"), 0));
            e.put("baselineMean", asDouble(d.get("baselineMean"), 0));
            e.put("baselineThreshold", asDouble(d.get("baselineThreshold"), 0));
        }
        return e;
    }

    private void publish(Map<String, Object> cfg, List<Map<String, Object>> audits) {
        try {
            cfg.put("updatedAt", System.currentTimeMillis() / 1000);
            redis.opsForValue().set(K_POLICY, om.writeValueAsString(cfg));
            redis.opsForValue().increment(K_VERSION);
            for (Map<String, Object> audit : audits)
                redis.opsForList().rightPush(K_AUDIT, om.writeValueAsString(audit));
            if (!audits.isEmpty()) redis.opsForList().trim(K_AUDIT, -500, -1);
        } catch (Exception e) {
            throw new BusinessException(500, "发布自动调整失败: " + e.getMessage());
        }
    }

    private void saveState(Map<String, Object> state) {
        try { redis.opsForValue().set(K_AUTO_STATE, om.writeValueAsString(state)); }
        catch (Exception e) { throw new BusinessException(500, "保存自动调整状态失败: " + e.getMessage()); }
    }

    private static void requireDynamicClass(String cls) {
        if (!CLASSES.contains(cls) || "static".equals(cls))
            throw new BusinessException(400, "仅支持 read/write/upload/auth 类别");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    /** 某类别的分钟级分布历史（默认最近 240 条 = 4 小时） */
    public List<Object> distHistory(String cls, int limit) {
        if (!CLASSES.contains(cls)) throw new BusinessException(400, "非法类别: " + cls);
        int n = Math.min(Math.max(limit, 1), 1440);
        List<String> raw = redis.opsForList().range(K_DIST_PREFIX + cls + ":hist", -n, -1);
        List<Object> out = new ArrayList<>();
        if (raw != null) for (String s : raw) out.add(parse(s));
        return out;
    }

    private static long asLong(Object v, long dft) {
        if (v == null) return dft;
        try { return Long.parseLong(String.valueOf(v)); } catch (Exception e) { return dft; }
    }
    private static double asDouble(Object v, double dft) {
        if (v == null) return dft;
        try { return Double.parseDouble(String.valueOf(v)); } catch (Exception e) { return dft; }
    }
    private static boolean asBoolean(Object v, boolean dft) {
        if (v == null) return dft;
        if (v instanceof Boolean b) return b;
        String s = String.valueOf(v);
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }
    private static List<String> strList(Object v, int max) {
        List<String> out = new ArrayList<>();
        for (Object o : (List<?>) v) {
            String s = String.valueOf(o).trim();
            if (s.startsWith("/") && s.length() <= 128 && !s.contains("*")) out.add(s);
            if (out.size() >= max) break;
        }
        return out;
    }
}
