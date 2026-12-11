package com.novawaf.admin.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.ListOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class RateLimitServiceTest {
    private static final long NOW = 10_000_000L;
    private final ObjectMapper om = new ObjectMapper();
    private StringRedisTemplate redis;
    private ValueOperations<String, String> valueOps;
    private ListOperations<String, String> listOps;
    private RateLimitService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        listOps = mock(ListOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(redis.opsForList()).thenReturn(listOps);
        service = new RateLimitService(redis);
    }

    @Test
    void calibrationRaisesQuicklyButCapsEveryStepAtTwentyPercent() {
        Optional<RateLimitService.Calibration> r = RateLimitService.calibrationDecision(
                10, 20, 1, 20, 40, 60, 0, 0, NOW);
        assertTrue(r.isPresent());
        assertEquals("up", r.get().action());
        assertEquals(12, r.get().qps(), 0.0001);
        assertEquals(24, r.get().burst());
    }

    @Test
    void calibrationIgnoresSmallDeviationAndInsufficientSamples() {
        assertTrue(RateLimitService.calibrationDecision(
                10, 20, 1, 12, 24, 60, 0, 0, NOW).isEmpty());
        assertTrue(RateLimitService.calibrationDecision(
                10, 20, 1, 20, 40, 59, 0, 0, NOW).isEmpty());
    }

    @Test
    void calibrationRequiresThreeStableDaysBeforeLowering() {
        assertTrue(RateLimitService.calibrationDecision(
                20, 40, 1, 5, 10, 60, 4319, 0, NOW).isEmpty());
        Optional<RateLimitService.Calibration> r = RateLimitService.calibrationDecision(
                20, 40, 1, 5, 10, 60, 4320, 0, NOW);
        assertTrue(r.isPresent());
        assertEquals("down", r.get().action());
        assertEquals(16, r.get().qps(), 0.0001);
        assertEquals(32, r.get().burst());
    }

    @Test
    void calibrationNeverCrossesBusinessFloorAndUsesSlowDownCooldown() {
        Optional<RateLimitService.Calibration> floor = RateLimitService.calibrationDecision(
                2, 4, 2, 0.1, 1, 60, 4320, 0, NOW);
        assertTrue(floor.isEmpty());
        assertTrue(RateLimitService.calibrationDecision(
                20, 40, 1, 5, 10, 60, 5000, NOW - 3600, NOW).isEmpty());
    }

    @Test
    void automaticModeIsOffByDefaultAndAttackFreezesChanges() throws Exception {
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(service.defaultPolicy()));
        assertEquals(0, service.autoTuneOnce(NOW));
        verify(valueOps, never()).set(anyString(), anyString());

        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(autoPolicy()));
        when(valueOps.get(RateLimitService.K_METRICS)).thenReturn(json(Map.of("attackActive", true)));
        assertEquals(0, service.autoTuneOnce(NOW));
        verify(valueOps, never()).set(anyString(), anyString());
    }

    @Test
    void anomalyTightensHalfAndWritesAudit() throws Exception {
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(autoPolicy()));
        when(valueOps.get(RateLimitService.K_DIST_PREFIX + "read")).thenReturn(json(dist(true)));
        assertEquals(1, service.autoTuneOnce(NOW));
        Map<String, Object> published = publishedPolicy();
        Map<String, Object> read = readClass(published);
        assertEquals(10, ((Number) read.get("qps")).doubleValue(), 0.0001, published.toString());
        assertEquals(20, ((Number) read.get("burst")).intValue());
        assertEquals("tighten", publishedAudit().get("action"));

        ArgumentCaptor<String> stateJson = ArgumentCaptor.forClass(String.class);
        verify(valueOps).set(eq(RateLimitService.K_AUTO_STATE), stateJson.capture());
        Map<String, Object> state = asMap(om.readValue(stateJson.getValue(), Map.class));
        Map<String, Object> readState = asMap(state.get("read"));
        assertEquals(true, readState.get("tightened"));
        assertEquals(20, ((Number) readState.get("restoreQps")).doubleValue(), 0.0001);
    }

    @Test
    void recoveryRestoresOriginalThresholdAfterTenNormalMinutes() throws Exception {
        Map<String, Object> policy = autoPolicy();
        Map<String, Object> read = asMap(asMap(policy.get("classes")).get("read"));
        read.put("qps", 10);
        read.put("burst", 20);
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(policy));
        when(valueOps.get(RateLimitService.K_DIST_PREFIX + "read")).thenReturn(json(dist(false)));
        Map<String, Object> readState = new LinkedHashMap<>(Map.of(
                "tightened", true, "normalMinutes", 9, "restoreQps", 20, "restoreBurst", 40,
                "tightenedQps", 10, "tightenedBurst", 20));
        when(valueOps.get(RateLimitService.K_AUTO_STATE)).thenReturn(json(Map.of("read", readState)));
        assertEquals(1, service.autoTuneOnce(NOW));
        Map<String, Object> restored = readClass(publishedPolicy());
        assertEquals(20, ((Number) restored.get("qps")).doubleValue(), 0.0001);
        assertEquals(40, ((Number) restored.get("burst")).intValue());
        assertEquals("rebound", publishedAudit().get("action"));
    }

    @Test
    void adoptKeepsBurstAtLeastThreeSecondCapacityAndThreeTokens() throws Exception {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> suggestion = new LinkedHashMap<>();
        suggestion.put("ts", now);
        suggestion.put("keys", 1);
        suggestion.put("suggestQps", 0.1);   // auth 低流量：P99.9 峰值只有 1 个
        suggestion.put("suggestBurst", 1);
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(service.defaultPolicy()));
        when(valueOps.get(RateLimitService.K_DIST_PREFIX + "auth")).thenReturn(json(suggestion));
        service.adopt("auth", "tester");
        Map<String, Object> auth = asMap(asMap(publishedPolicy().get("classes")).get("auth"));
        assertEquals(0.1, ((Number) auth.get("qps")).doubleValue(), 0.0001);
        assertEquals(3, ((Number) auth.get("burst")).intValue(), "低流量不得把桶容量压到 1");
    }

    @Test
    void adoptUsesSuggestedValuesAndRollbackRestoresOnlyTargetClass() throws Exception {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> suggestion = new LinkedHashMap<>(dist(false));
        suggestion.put("ts", now);
        suggestion.put("suggestQps", 30);
        suggestion.put("suggestBurst", 60);
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(service.defaultPolicy()));
        when(valueOps.get(RateLimitService.K_DIST_PREFIX + "read")).thenReturn(json(suggestion));
        service.adopt("read", "tester");
        Map<String, Object> adopted = readClass(publishedPolicy());
        assertEquals(30, ((Number) adopted.get("qps")).doubleValue(), 0.0001);
        assertEquals(90, ((Number) adopted.get("burst")).intValue());

        reset(valueOps, listOps);
        Map<String, Object> tightened = autoPolicy();
        Map<String, Object> read = asMap(asMap(tightened.get("classes")).get("read"));
        read.put("qps", 10);
        read.put("burst", 20);
        when(valueOps.get(RateLimitService.K_POLICY)).thenReturn(json(tightened));
        Map<String, Object> audit = new LinkedHashMap<>(Map.of(
                "id", "a1", "cls", "read", "action", "tighten", "oldQps", 20, "oldBurst", 40,
                "newQps", 10, "newBurst", 20));
        when(listOps.range(RateLimitService.K_AUDIT, 0, -1)).thenReturn(List.of(json(audit)));
        service.rollback("a1", "tester");
        Map<String, Object> restoredPolicy = publishedPolicy();
        assertEquals(20, ((Number) readClass(restoredPolicy).get("qps")).doubleValue(), 0.0001);
        assertEquals(5, ((Number) asMap(asMap(restoredPolicy.get("classes")).get("write")).get("qps")).doubleValue(), 0.0001);
        assertEquals("rollback", publishedAudit().get("action"));
    }

    private Map<String, Object> autoPolicy() {
        Map<String, Object> p = service.defaultPolicy();
        p.put("autoTune", Map.of("enabled", true, "anomalyProtect", true, "freezeOnAttack", true));
        Map<String, Object> read = new LinkedHashMap<>(asMap(asMap(p.get("classes")).get("read")));
        read.put("auto", true);
        read.put("minQps", 1);
        asMap(p.get("classes")).put("read", read);
        return p;
    }

    private static Map<String, Object> dist(boolean anomaly) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("ts", NOW);
        d.put("keys", 2);
        d.put("p99", 100);
        d.put("suggestQps", 300);
        d.put("suggestBurst", 200);
        d.put("anomaly", anomaly);
        return d;
    }

    private Map<String, Object> publishedPolicy() throws Exception {
        ArgumentCaptor<String> json = ArgumentCaptor.forClass(String.class);
        verify(valueOps).set(eq(RateLimitService.K_POLICY), json.capture());
        return om.readValue(json.getValue(), Map.class);
    }

    private Map<String, Object> publishedAudit() throws Exception {
        ArgumentCaptor<String> json = ArgumentCaptor.forClass(String.class);
        verify(listOps).rightPush(eq(RateLimitService.K_AUDIT), json.capture());
        return om.readValue(json.getValue(), Map.class);
    }

    private Map<String, Object> readClass(Map<String, Object> policy) {
        return asMap(asMap(policy.get("classes")).get("read"));
    }

    private String json(Object v) throws Exception { return om.writeValueAsString(v); }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object v) { return (Map<String, Object>) v; }
}
