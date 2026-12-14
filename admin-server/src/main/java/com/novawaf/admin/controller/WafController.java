package com.novawaf.admin.controller;

import com.novawaf.admin.common.Result;
import com.novawaf.admin.security.RequirePerms;
import com.novawaf.admin.security.UserContext;
import com.novawaf.admin.service.AuditService;
import com.novawaf.admin.service.GeoService;
import com.novawaf.admin.service.IpListService;
import com.novawaf.admin.service.SseStreamService;
import com.novawaf.admin.service.SyslogService;
import com.novawaf.admin.service.WafRedisService;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.List;
import java.util.Map;

/** WAF 业务数据: 日志/规则/统计/IOC (数据源为引擎 Redis) */
@RestController
@RequestMapping("/api/waf")
@RequiredArgsConstructor
public class WafController {
    private final WafRedisService waf;
    private final AuditService audit;
    private final SseStreamService sse;
    private final SyslogService syslog;
    private final IpListService iplist;
    private final GeoService geo;

    // ---------- 日志 ----------
    @RequirePerms("waf:log:list")
    @GetMapping("/logs")
    public Result<Map<String, Object>> logs(@RequestParam(defaultValue = "1") int page,
                                            @RequestParam(defaultValue = "20") int size,
                                            @RequestParam(required = false) String keyword) {
        // 同时约束上下界：负值会让分页偏移量变成负数并触发 500。
        if (page < 1) page = 1;
        if (size < 1) size = 1;
        if (size > 200) size = 200;            // 防一次拉太多
        return Result.ok(waf.logs(page, size, keyword));
    }

    @RequirePerms("waf:log:list")
    @GetMapping("/events")
    public Result<List<Object>> events(@RequestParam(defaultValue = "50") int limit) {
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;
        return Result.ok(waf.events(limit));
    }

    // ---------- 统计(仪表盘) ----------
    @RequirePerms("dashboard")
    @GetMapping("/stats")
    public Result<Object> stats() {
        return Result.ok(waf.stats());
    }

    @RequirePerms("dashboard")
    @GetMapping("/dashboard")
    public Result<Map<String, Object>> dashboard() {
        return Result.ok(waf.dashboard());
    }

    // ---------- 防护应用 ----------
    @RequirePerms("waf:app:list")
    @GetMapping("/apps")
    public Result<List<Map<String, Object>>> apps() {
        return Result.ok(waf.apps());
    }

    @RequirePerms("waf:app:edit")
    @PostMapping("/apps")
    public Result<Void> addApp(@RequestBody Map<String, Object> req) {
        waf.addApp(req);
        audit.record(UserContext.get().getUsername(), "waf", "新增防护应用", "POST", null, 1, String.valueOf(req.get("host")), 0);
        return Result.ok();
    }

    @RequirePerms("waf:app:edit")
    @DeleteMapping("/apps/{id}")
    public Result<Void> deleteApp(@PathVariable String id) {
        waf.deleteApp(id);
        audit.record(UserContext.get().getUsername(), "waf", "删除防护应用", "DELETE", null, 1, "id=" + id, 0);
        return Result.ok();
    }

    @RequirePerms("waf:app:edit")
    @PutMapping("/apps/{id}")
    public Result<Void> updateApp(@PathVariable String id, @RequestBody Map<String, Object> req) {
        waf.updateApp(id, req);
        audit.record(UserContext.get().getUsername(), "waf", "修改防护应用", "PUT", null, 1, "id=" + id + ",host=" + req.get("host"), 0);
        return Result.ok();
    }

    @RequirePerms("waf:app:edit")
    @PostMapping("/apps/{id}/mode")
    public Result<Void> setAppMode(@PathVariable String id, @RequestBody Map<String, Object> req) {
        waf.setAppMode(id, String.valueOf(req.get("mode")));
        audit.record(UserContext.get().getUsername(), "waf", "切换运行模式", "POST", null, 1, "id=" + id + ",mode=" + req.get("mode"), 0);
        return Result.ok();
    }

    // ---------- 规则 ----------
    @RequirePerms("waf:rule:list")
    @GetMapping("/rules")
    public Result<Object> rules() { return Result.ok(waf.rules()); }

    @Data
    public static class RulesReq { private String json; }

    @RequirePerms("waf:rule:list")
    @PostMapping("/rules")
    public Result<Void> saveRules(@RequestBody RulesReq req) {
        waf.setRules(req.getJson());
        audit.record(UserContext.get().getUsername(), "waf", "更新规则集", "POST", null, 1, null, 0);
        return Result.ok();
    }

    @RequirePerms("waf:rule:list")
    @PostMapping("/rules/reload")
    public Result<Void> reload() {
        waf.bumpRulesVersion();
        return Result.ok();
    }

    // ---------- CVE 虚拟补丁(应急漏洞热防护, 复用规则权限) ----------
    @RequirePerms("waf:rule:list")
    @GetMapping("/cve-patch")
    public Result<Map<String, Object>> cvePatch() {
        return Result.ok(waf.cvePatch());
    }

    @RequirePerms("waf:rule:list")
    @PostMapping("/cve-patch")
    public Result<Map<String, Object>> saveCvePatch(@RequestBody RulesReq req) {
        waf.saveCvePatch(req.getJson());
        audit.record(UserContext.get().getUsername(), "waf", "下发CVE虚拟补丁", "POST", null, 1, null, 0);
        return Result.ok(waf.cvePatch());
    }

    @RequirePerms("waf:rule:list")
    @PostMapping("/cve-patch/reload")
    public Result<Void> reloadCvePatch() {
        waf.bumpCvePatchVersion();
        return Result.ok();
    }

    // ---------- 正则虚拟补丁(复杂指纹, 与字面量补丁互补) ----------
    @RequirePerms("waf:rule:list")
    @GetMapping("/regex-patch")
    public Result<Map<String, Object>> regexPatch() {
        return Result.ok(waf.regexPatch());
    }

    @RequirePerms("waf:rule:list")
    @PostMapping("/regex-patch")
    public Result<Map<String, Object>> saveRegexPatch(@RequestBody RulesReq req) {
        waf.saveRegexPatch(req.getJson());
        audit.record(UserContext.get().getUsername(), "waf", "下发正则虚拟补丁", "POST", null, 1, null, 0);
        return Result.ok(waf.regexPatch());
    }

    @RequirePerms("waf:rule:list")
    @PostMapping("/regex-patch/reload")
    public Result<Void> reloadRegexPatch() {
        waf.bumpRegexPatchVersion();
        return Result.ok();
    }

    // ---------- IOC ----------
    @RequirePerms("waf:ioc:list")
    @GetMapping("/ioc")
    public Result<Object> ioc() {
        return Result.ok(Map.of("ioc", waf.ioc() == null ? List.of() : waf.ioc(),
                "meta", waf.iocMeta() == null ? Map.of() : waf.iocMeta()));
    }

    // ---------- 黑白名单(联动 GeoIP) ----------
    @RequirePerms("waf:iplist:list")
    @GetMapping("/iplist")
    public Result<List<Map<String, Object>>> ipList(@RequestParam(defaultValue = "black") String type,
                                                    @RequestParam(required = false) String q) {
        return Result.ok(iplist.list(type, q));
    }

    @Data
    public static class IpReq { private String ip; private String type; private String note; private String source; }

    @RequirePerms("waf:iplist:edit")
    @PostMapping("/iplist")
    public Result<Map<String, Object>> addIp(@RequestBody IpReq req) {
        String by = UserContext.get() == null ? "system" : UserContext.get().getUsername();
        Map<String, Object> e = iplist.add(req.getType(), req.getIp(), req.getNote(), req.getSource(), by);
        audit.record(by, "waf", "新增" + ("white".equals(req.getType()) ? "白" : "黑") + "名单", "POST", null, 1,
                "ip=" + req.getIp(), 0);
        return Result.ok(e);
    }

    @RequirePerms("waf:iplist:edit")
    @DeleteMapping("/iplist")
    public Result<Void> delIp(@RequestParam String type, @RequestParam String ip) {
        iplist.remove(type, ip);
        audit.record(UserContext.get().getUsername(), "waf", "删除名单IP", "DELETE", null, 1, "ip=" + ip, 0);
        return Result.ok();
    }

    @RequirePerms("waf:iplist:edit")
    @PostMapping("/iplist/toggle")
    public Result<Void> toggleIp(@RequestBody IpReq req) {
        iplist.toggle(req.getType(), req.getIp());
        return Result.ok();
    }

    @RequirePerms("waf:iplist:edit")
    @DeleteMapping("/iplist/all")
    public Result<Void> clearIp(@RequestParam String type) {
        iplist.clear(type);
        return Result.ok();
    }

    @GetMapping("/iplist/geo/{ip}")
    public Result<Map<String, String>> geoOf(@PathVariable String ip) {
        return Result.ok(geo.resolve(ip));
    }

    // ---------- 实时推送 SSE ----------
    // 浏览器 EventSource 无法带 Authorization 头，鉴权走 ?token=（SessionService 已兼容）
    @GetMapping("/stream")
    public SseEmitter stream() {
        return sse.subscribe();
    }

    @RequirePerms("dashboard")
    @GetMapping("/stream/status")
    public Result<Map<String, Object>> streamStatus() {
        return Result.ok(sse.status());
    }

    // ---------- Syslog 外发 ----------
    @RequirePerms("waf:log:list")
    @GetMapping("/syslog")
    public Result<Map<String, Object>> syslogStatus() {
        return Result.ok(syslog.status());
    }

    @RequirePerms("waf:log:list")
    @PutMapping("/syslog")
    public Result<Void> saveSyslog(@RequestBody SyslogService.Cfg cfg) {
        syslog.saveCfg(cfg);
        audit.record(UserContext.get().getUsername(), "waf", "更新 Syslog 外发配置", "PUT", null, 1,
                "host=" + cfg.getHost() + ":" + cfg.getPort() + " enabled=" + cfg.isEnabled(), 0);
        return Result.ok();
    }

    @RequirePerms("waf:log:list")
    @PostMapping("/syslog/test")
    public Result<Map<String, Object>> testSyslog(@RequestBody(required = false) SyslogService.Cfg cfg) {
        return Result.ok(syslog.test(cfg));
    }
}
