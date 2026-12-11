import axios from 'axios'
import qs from 'qs'
import { ElMessage } from 'element-plus'
import router from '../router'

const http = axios.create({
  baseURL: '/api',
  timeout: 15000,
  withCredentials: true,   // 会话走 HttpOnly Cookie，防 XSS 窃取令牌
  // 参数序列化统一走 qs (数组带重复键、日期格式化)
  paramsSerializer: (p) => qs.stringify(p, { arrayFormat: 'repeat' })
})

http.interceptors.request.use((cfg) => {
  // 令牌已存 HttpOnly Cookie，由浏览器自动携带；这里不再从 localStorage 读取注入
  return cfg
})

// ===== 会话失效统一治理 =====
// 一旦判定过期就锁定：不重复提示、不重复跳转；并通知所有页面停止轮询/SSE，
// 避免过期后定时器与 EventSource 继续请求导致控制台刷屏、主线程卡死。
let sessionExpired = false
let redirectTimer = null
const sessionListeners = new Set()

/** 页面注册会话失效回调（用于清理自己的定时器/SSE），返回注销函数 */
export function onSessionExpired(fn) {
  sessionListeners.add(fn)
  return () => sessionListeners.delete(fn)
}
export function isSessionExpired() { return sessionExpired }
export function resetSession() {
  sessionExpired = false
  if (redirectTimer) { clearTimeout(redirectTimer); redirectTimer = null }
}

function handle401(msg) {
  if (sessionExpired) return Promise.reject(new Error('401 session expired'))
  sessionExpired = true
  localStorage.removeItem('nova_authed')
  // 立即通知各页面停掉轮询与 SSE 重连，再跳转
  sessionListeners.forEach(fn => { try { fn() } catch { /* 忽略单个清理失败 */ } })
  sessionListeners.clear()
  ElMessage.warning(msg || '登录已过期, 请重新登录')
  redirectTimer = setTimeout(() => {
    redirectTimer = null
    // 用 replace 且带标志，避免与路由守卫互相回踢造成死循环
    if (router.currentRoute.value.path !== '/login') {
      router.replace({ path: '/login', query: { expired: '1' } }).catch(() => {})
    }
  }, 400)
  return Promise.reject(new Error('401 redirect'))
}

http.interceptors.response.use(
  (resp) => {
    const body = resp.data
    // 登录接口成功即视为新会话，清除过期锁（用 URL 判断，避免依赖业务字段）
    if (String(resp.config?.url || '').includes('/auth/login')) resetSession()
    if (body && typeof body === 'object' && 'code' in body) {
      if (body.code === 200) return body.data
      if (body.code === 401) return handle401(body.msg)
      ElMessage.error(body.msg || '请求失败')
      return Promise.reject(body)
    }
    return body
  },
  (err) => {
    if (err.response?.status === 401) return handle401(err.response?.data?.msg)
    ElMessage.error(err.response?.data?.msg || err.message || '网络错误')
    return Promise.reject(err)
  }
)

export const api = {
  login: (d) => http.post('/auth/login', d),
  logout: () => http.post('/auth/logout'),
  info: () => http.get('/auth/info'),
  wafLogs: (p) => http.get('/waf/logs', { params: p }),
  wafEvents: (p) => http.get('/waf/events', { params: p }),
  wafStats: () => http.get('/waf/stats'),
  dashboard: () => http.get('/waf/dashboard'),
  wafApps: () => http.get('/waf/apps'),
  addApp: (d) => http.post('/waf/apps', d),
  updateApp: (id, d) => http.put('/waf/apps/' + id, d),
  setAppMode: (id, mode) => http.post('/waf/apps/' + id + '/mode', { mode }),
  delApp: (id) => http.delete('/waf/apps/' + id),
  wafRules: () => http.get('/waf/rules'),
  saveRules: (json) => http.post('/waf/rules', { json }),
  reloadRules: () => http.post('/waf/rules/reload'),
  // CVE 虚拟补丁：应急漏洞热防护，引擎 60s 内热加载
  cvePatchGet: () => http.get('/waf/cve-patch'),
  cvePatchSave: (json) => http.post('/waf/cve-patch', { json }),
  cvePatchReload: () => http.post('/waf/cve-patch/reload'),
  // 正则虚拟补丁：复杂指纹，ECMAScript 正则，同通道热加载
  regexPatchGet: () => http.get('/waf/regex-patch'),
  regexPatchSave: (json) => http.post('/waf/regex-patch', { json }),
  regexPatchReload: () => http.post('/waf/regex-patch/reload'),
  wafIoc: () => http.get('/waf/ioc'),
  // 黑白名单(联动 GeoIP)
  ipList: (type, q) => http.get('/waf/iplist', { params: { type, q } }),
  addIp: (d) => http.post('/waf/iplist', d),
  delIp: (type, ip) => http.delete('/waf/iplist', { params: { type, ip } }),
  toggleIp: (type, ip) => http.post('/waf/iplist/toggle', { type, ip }),
  clearIp: (type) => http.delete('/waf/iplist/all', { params: { type } }),
  syslogStatus: () => http.get('/waf/syslog'),
  saveSyslog: (cfg) => http.put('/waf/syslog', cfg),
  testSyslog: (cfg) => http.post('/waf/syslog/test', cfg || {}),
  wafEvents2: (p) => http.get('/waf/events', { params: p }),
  // SSE 实时流：同源 EventSource 自动携带 HttpOnly 会话 Cookie，无需在 URL 暴露令牌
  streamUrl: () => {
    const base = (import.meta.env && import.meta.env.VITE_API_BASE) || '/api'
    return `${base}/waf/stream`
  },
  // API 路径级防护策略：block 拦截 / log 仅记录 / pass 跳过WAF检测，保存即发布
  apiPolicyList: () => http.get('/waf/api-policy/list'),
  apiPolicyCreate: (d) => http.post('/waf/api-policy', d),
  apiPolicyUpdate: (d) => http.put('/waf/api-policy', d),
  apiPolicyToggle: (id, enabled) => http.put('/waf/api-policy/' + id + '/enabled', { enabled }),
  apiPolicyDelete: (id) => http.delete('/waf/api-policy/' + id),
  // 批量导入（CSV：序号,请求格式,API接口,动作,所属应用,策略名称,备注）与模板下载
  apiPolicyImport: (fd) => http.post('/waf/api-policy/import', fd, { headers: { 'Content-Type': 'multipart/form-data' } }),
  apiPolicyTemplate: () => http.get('/waf/api-policy/template', { responseType: 'blob' }),
  // 通用设置-部署方式：网络类型探测(nat)与 HA 配置读写
  deployGet: () => http.get('/system/deploy'),
  deploySave: (d) => http.put('/system/deploy', d),
  deployDetectNat: () => http.post('/system/deploy/nat/detect'),
  // 通用设置-IP 组：组管理 + GeoIP 地域策略
  ipGroupList: () => http.get('/waf/ipgroup/list'),
  ipGroupCreate: (d) => http.post('/waf/ipgroup', d),
  ipGroupUpdate: (id, d) => http.put('/waf/ipgroup/' + id, d),
  ipGroupDelete: (id) => http.delete('/waf/ipgroup/' + id),
  ipGroupEntries: (id, p) => http.get('/waf/ipgroup/' + id + '/entries', { params: p }),
  ipGroupAddEntry: (id, value) => http.post('/waf/ipgroup/' + id + '/entries', { value }),
  ipGroupImport: (id, text) => http.post('/waf/ipgroup/' + id + '/import', { text }),
  ipGroupDelEntry: (id, value) => http.delete('/waf/ipgroup/' + id + '/entries', { data: { value } }),
  ipGroupClear: (id) => http.put('/waf/ipgroup/' + id + '/entries/clear'),
  ipGroupUpdateRun: (id) => http.post('/waf/ipgroup/' + id + '/update'),
  ipGroupTask: (id) => http.get('/waf/ipgroup/' + id + '/task'),
  geoStats: () => http.get('/waf/ipgroup/geo/stats'),
  geoPolicyGet: () => http.get('/waf/ipgroup/geo/policy'),
  geoPolicySave: (d) => http.put('/waf/ipgroup/geo/policy', d),
  users: (p) => http.get('/system/users', { params: p }),
  addUser: (d) => http.post('/system/users', d),
  updUser: (id, d) => http.put('/system/users/' + id, d),
  delUser: (id) => http.delete('/system/users/' + id),
  resetPwd: (id, password) => http.post('/system/users/' + id + '/password', { password }),
  operLogs: (p) => http.get('/system/logs', { params: p }),
  // 通用设置-硬件加速：CPU SIMD/GPU/NPU 设备与后端状态查询、配置下发、自检
  accelGet: () => http.get('/system/accel'),
  accelSave: (d) => http.put('/system/accel', d),
  accelSelftest: () => http.post('/system/accel/selftest'),
  // 网页防篡改：基线页面/配置下发/基线清除/引擎统计
  tamperPages: () => http.get('/tamper/pages'),
  tamperConfig: () => http.get('/tamper/config'),
  tamperStats: () => http.get('/tamper/stats'),
  tamperSaveConfig: (d) => http.post('/tamper/config', d),
  tamperPurge: (id) => http.post('/tamper/purge', { id }),
  // 攻击溯源分析：攻击源 IP 排行 + 单 IP 攻击链时间线 + API 维度统计
  traceSummary: (limit) => http.get('/trace/summary', { params: { limit } }),
  traceIp: (ip, from, to) => http.get('/trace/ip/' + encodeURIComponent(ip), { params: { from, to } }),
  traceUriStats: (from, to, limit) => http.get('/trace/uri-stats', { params: { from, to, limit } }),
  // 系统设置：全局防护模式（WAF 指纹三态）+ 检测规则版本 + 拟态防御
  settingsWafModeGet: () => http.get('/settings/waf-mode'),
  settingsWafModeSave: (mode) => http.put('/settings/waf-mode', { mode }),
  settingsRulesVersion: () => http.get('/settings/rules-version'),
  settingsMimicGet: () => http.get('/settings/mimic'),
  settingsMimicSave: (d) => http.put('/settings/mimic', d),
  settingsMimicRotateSalt: () => http.post('/settings/mimic/rotate-salt'),
  // 阈值管理：端点分级限流策略（monitor→enforce 分阶段）+ 采集分布
  rateLimitGet: () => http.get('/settings/ratelimit'),
  rateLimitSave: (d) => http.put('/settings/ratelimit', d),
  rateLimitDist: (cls, limit) => http.get('/settings/ratelimit/dist/' + cls, { params: { limit } }),
  rateLimitAdopt: (cls) => http.post('/settings/ratelimit/adopt/' + cls),
  rateLimitAdjustments: (limit = 100) => http.get('/settings/ratelimit/adjustments', { params: { limit } }),
  rateLimitRollback: (id) => http.post('/settings/ratelimit/rollback/' + id),
  // API 资产自动发现：目录(影子/僵尸)、概览、登记清单 CRUD、一键登记、CSV 导入
  apiAssetList: (p) => http.get('/waf/api-assets/list', { params: p }),
  apiAssetStats: () => http.get('/waf/api-assets/stats'),
  apiAssetInventory: () => http.get('/waf/api-assets/inventory'),
  apiAssetAdd: (d) => http.post('/waf/api-assets/inventory', d),
  apiAssetUpdate: (d) => http.put('/waf/api-assets/inventory', d),
  apiAssetToggle: (id, enabled) => http.put('/waf/api-assets/inventory/' + id + '/enabled', { enabled }),
  apiAssetDelete: (id) => http.delete('/waf/api-assets/inventory/' + id),
  apiAssetPromote: (items) => http.post('/waf/api-assets/inventory/promote', items),
  apiAssetImport: (fd) => http.post('/waf/api-assets/inventory/import', fd, { headers: { 'Content-Type': 'multipart/form-data' } }),
  apiAssetTemplate: () => http.get('/waf/api-assets/inventory/template', { responseType: 'blob' }),
  // API 级别防护：限流策略 / 全局配置(Token校验+脱敏) / 令牌白名单
  apiGuardList: () => http.get('/waf/api-guard/list'),
  apiGuardCreate: (d) => http.post('/waf/api-guard', d),
  apiGuardUpdate: (d) => http.put('/waf/api-guard', d),
  apiGuardToggle: (id, enabled) => http.put('/waf/api-guard/' + id + '/enabled', { enabled }),
  apiGuardDelete: (id) => http.delete('/waf/api-guard/' + id),
  apiGuardConfig: () => http.get('/waf/api-guard/config'),
  apiGuardSaveConfig: (d) => http.put('/waf/api-guard/config', d),
  apiGuardStats: () => http.get('/waf/api-guard/stats'),
  apiGuardTokens: () => http.get('/waf/api-guard/tokens'),
  apiGuardAddToken: (d) => http.post('/waf/api-guard/tokens', d),
  apiGuardUpdateToken: (d) => http.put('/waf/api-guard/tokens', d),
  apiGuardToggleToken: (id, enabled) => http.put('/waf/api-guard/tokens/' + id + '/enabled', { enabled }),
  apiGuardDeleteToken: (id) => http.delete('/waf/api-guard/tokens/' + id),
  // 系统维护：引擎在线一键升级 / 版本回退 / 零停机滚动重启（升级回退最长 120s，放宽超时）
  sysOpsGet: () => http.get('/system/ops'),
  sysOpsUpload: (fd) => http.post('/system/ops/upload', fd, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 300000 }),
  sysOpsUpgrade: (version) => http.post('/system/ops/upgrade', { version }, { timeout: 150000 }),
  sysOpsRollback: () => http.post('/system/ops/rollback', {}, { timeout: 150000 }),
  sysOpsRestart: () => http.post('/system/ops/restart', {}, { timeout: 150000 }),
  // Agentic AI 引擎：配置下发 + 研判轨迹
  agenticConfig: () => http.get('/waf/agentic/config'),
  agenticSaveConfig: (d) => http.put('/waf/agentic/config', d),
  agenticTraces: (limit) => http.get('/waf/agentic/traces', { params: { limit } }),
  agenticClearTraces: () => http.delete('/waf/agentic/traces')
}
export default http
