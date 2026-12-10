<template>
  <div class="dash">
    <!-- 顶部指标卡 -->
    <div class="kpis">
      <div v-for="k in kpis" :key="k.label" class="mecha-panel kpi">
        <div class="kpi-top"><span class="hud-title">{{ k.label }}</span><el-icon class="ic"><component :is="k.icon" /></el-icon></div>
        <div class="kpi-num" :style="{ color: k.color }">{{ fmtBig(k.val) }}</div>
      </div>
    </div>

    <!-- 错误率 / QPS 行 -->
    <div class="row2">
      <div class="mecha-panel mini" v-for="e in errCards" :key="e.label">
        <div class="hud-title">{{ e.label }}</div>
        <div class="mini-big" :style="{color:e.color}">{{ fmtBig(e.val) }}</div>
        <div class="mini-sub">{{ e.sub }}</div>
      </div>
      <div class="mecha-panel mini qps">
        <div class="hud-title">实时 QPS</div>
        <div class="mini-big glow-cyan">{{ fmtBig(d.traffic?.qps ?? 0) }}</div>
        <div ref="qpsEl" class="qps-chart"></div>
      </div>
    </div>

    <!-- 主区 -->
    <div class="main-grid">
      <div class="mecha-panel span2">
        <div class="hud-title">攻击拦截趋势 · 今日 00:00-24:00</div>
        <div ref="trendEl" class="chart big"></div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">攻击类型分布</div>
        <div ref="catEl" class="chart"></div>
      </div>

      <div class="mecha-panel">
        <div class="hud-title">
          攻击源 IP · TOP
          <el-tooltip placement="top" effect="dark" :show-after="80"
                      content="该 IP 当日累计触发的攻击/拦截次数。数据来自引擎按天分桶的持久计数（不封顶、不会被高频攻击源挤占），跨天自动清零。低频攻击源也会真实呈现。">
            <el-icon class="tip-ic"><QuestionFilled /></el-icon>
          </el-tooltip>
        </div>
        <div class="rank">
          <div v-for="(r,i) in d.topIps" :key="r.name" class="rank-row">
            <span class="rk" :class="'rk'+(i+1)">{{ i+1 }}</span>
            <span class="rname">{{ r.name }}</span>
            <div class="rbar"><div class="rfill" :style="{width: pct(r.value, maxIp)+'%'}"></div></div>
            <el-tooltip placement="left" effect="dark" :content="r.name + ' 当日累计攻击/拦截 ' + fmtBig(r.value) + ' 次'">
              <span class="rval">{{ fmtBig(r.value) }}</span>
            </el-tooltip>
          </div>
          <div v-if="!d.topIps || !d.topIps.length" class="empty">暂无数据</div>
        </div>
      </div>

      <div class="mecha-panel span2 live">
        <div class="hud-title">实时拦截事件 · LIVE</div>
        <div class="feed">
          <div v-for="(e,i) in d.events" :key="i" class="feed-row">
            <el-tag size="small" :type="tagType(e.action)" effect="dark">{{ e.action || 'block' }}</el-tag>
            <span class="fcat">{{ e.category }}</span>
            <span class="fip">{{ e.ip }}</span>
            <span class="frule">{{ e.ruleId }}</span>
            <span class="fmatch">{{ short(e.matched) }}</span>
            <span class="ftime">{{ fmt(e.ts) }}</span>
          </div>
          <div v-if="!d.events || !d.events.length" class="empty">暂无事件</div>
        </div>
      </div>

      <div class="mecha-panel">
        <div class="hud-title">拦截动作分布</div>
        <div ref="actEl" class="chart"></div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">规则命中分布</div>
        <div class="rank">
          <div v-for="r in ruleList" :key="r.name" class="rank-row">
            <span class="rname">{{ r.name }}</span>
            <div class="rbar"><div class="rfill rule" :style="{width: pct(r.value, maxRule)+'%'}"></div></div>
            <span class="rval">{{ fmtBig(r.value) }}</span>
          </div>
          <div v-if="!ruleList.length" class="empty">暂无数据</div>
        </div>
      </div>
    </div>

    <!-- 访问分析：客户端 / 状态 / 地理 / 来源 -->
    <div class="main-grid">
      <div class="mecha-panel">
        <div class="hud-title">响应状态码分布</div>
        <div ref="statusEl" class="chart"></div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">客户端 · 浏览器</div>
        <div ref="browserEl" class="chart"></div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">操作系统分布</div>
        <div ref="osEl" class="chart"></div>
      </div>

      <div class="mecha-panel">
        <div class="hud-title">地理位置分布</div>
        <div class="rank">
          <div v-for="(r,i) in d.byCountry" :key="r.name" class="rank-row">
            <span class="rname wide">{{ r.name }}</span>
            <div class="rbar"><div class="rfill geo" :style="{width: pct(r.value, maxCountry)+'%'}"></div></div>
            <span class="rval">{{ fmtBig(r.value) }}</span>
          </div>
          <div v-if="!arr(d.byCountry)" class="empty">暂无数据</div>
        </div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">来源域名 TOP</div>
        <div class="rank">
          <div v-for="r in d.byReferer" :key="r.name" class="rank-row">
            <span class="rname wide">{{ r.name }}</span>
            <div class="rbar"><div class="rfill ref" :style="{width: pct(r.value, maxRef)+'%'}"></div></div>
            <span class="rval">{{ fmtBig(r.value) }}</span>
          </div>
          <div v-if="!arr(d.byReferer)" class="empty">暂无数据</div>
        </div>
      </div>
      <div class="mecha-panel">
        <div class="hud-title">受访域名 TOP</div>
        <div class="rank">
          <div v-for="r in d.byHost" :key="r.name" class="rank-row">
            <span class="rname wide">{{ r.name }}</span>
            <div class="rbar"><div class="rfill host" :style="{width: pct(r.value, maxHost)+'%'}"></div></div>
            <span class="rval">{{ fmtBig(r.value) }}</span>
          </div>
          <div v-if="!arr(d.byHost)" class="empty">暂无数据</div>
        </div>
      </div>
    </div>

    <!-- 受访页面 TOP -->
    <div class="mecha-panel page-panel">
      <div class="hud-title">受访页面 · TOP</div>
      <div class="rank">
        <div v-for="r in d.topPages" :key="r.name" class="rank-row">
          <span class="rname page">{{ r.name }}</span>
          <div class="rbar"><div class="rfill page" :style="{width: pct(r.value, maxPage)+'%'}"></div></div>
          <span class="rval">{{ fmtBig(r.value) }}</span>
        </div>
        <div v-if="!arr(d.topPages)" class="empty">暂无数据</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, onBeforeUnmount, ref } from 'vue'
import * as echarts from 'echarts'
import { api, onSessionExpired, isSessionExpired } from '../api'
import { fmtBig } from '../utils/format'

const d = ref({ traffic: {}, byCategory: {}, topIps: [], trend: [], events: [], byAction: {}, byRule: {}, byStatus: [], byCountry: [], byBrowser: [], byOs: [], byHost: [], byReferer: [], topPages: [] })
const trendEl = ref(), catEl = ref(), actEl = ref(), qpsEl = ref()
const statusEl = ref(), browserEl = ref(), osEl = ref()
// 图表实例池：每个 DOM 只 init 一次，快照刷新仅 setOption 复用。
// 原实现每次 redraw 都 echarts.init 新实例且旧实例不销毁，SSE 快照每 3s 一次，
// 实例与 charts 数组无限增长（1 小时约 8400 个），最终内存爆掉、主线程卡死。
const chartHolders = {}
function ensureChart(el, key) {
  let c = chartHolders[key]
  if (!c || c.isDisposed()) {
    c = echarts.init(el.value)
    chartHolders[key] = c
  }
  return c
}
function activeCharts() {
  return Object.values(chartHolders).filter(c => c && !c.isDisposed())
}

const kpis = computed(() => [
  { label: '请求次数', val: d.value.traffic?.req ?? 0, color: '#2b6bff', icon: 'Connection' },
  { label: '访问次数 PV', val: d.value.traffic?.pv ?? 0, color: '#36cfc9', icon: 'View' },
  { label: '独立访客 UV', val: d.value.traffic?.uv ?? 0, color: '#40a9ff', icon: 'User' },
  { label: '独立 IP', val: d.value.traffic?.ip ?? 0, color: '#b37feb', icon: 'Monitor' },
  { label: '拦截次数', val: d.value.traffic?.blk ?? 0, color: '#ff4d6d', icon: 'Lock' },
  { label: '攻击 IP', val: d.value.traffic?.atk ?? 0, color: '#ff7a45', icon: 'Warning' }
])
const errCards = computed(() => {
  const t = d.value.traffic || {}
  const a4 = t.a4 || 0, a5 = t.a5 || 0, req = t.req || 1
  return [
    { label: '4xx 错误数', val: a4, sub: '错误率 ' + pctv(a4, req) + '%', color: '#ffb020' },
    { label: '4xx 拦截数', val: t.blk || 0, sub: '拦截率 ' + pctv(t.blk || 0, req) + '%', color: '#ff4d6d' },
    { label: '5xx 错误数', val: a5, sub: '错误率 ' + pctv(a5, req) + '%', color: '#ff7a45' }
  ]
})
const ruleList = computed(() => objToList(d.value.byRule))
const maxIp = computed(() => Math.max(1, ...(d.value.topIps || []).map(r => r.value)))
const maxRule = computed(() => Math.max(1, ...ruleList.value.map(r => r.value)))
const maxCountry = computed(() => Math.max(1, ...arr2(d.value.byCountry).map(r => r.value)))
const maxRef = computed(() => Math.max(1, ...arr2(d.value.byReferer).map(r => r.value)))
const maxHost = computed(() => Math.max(1, ...arr2(d.value.byHost).map(r => r.value)))
const maxPage = computed(() => Math.max(1, ...arr2(d.value.topPages).map(r => r.value)))

function arr(a) { return Array.isArray(a) && a.length > 0 }
function arr2(a) { return Array.isArray(a) ? a : [] }

function objToList(o) { return Object.entries(o || {}).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value) }
function pct(v, m) { return Math.round((v / m) * 100) }
function pctv(a, b) { return b ? ((a / b) * 100).toFixed(1) : '0.0' }
function short(s) { s = s || ''; return s.length > 28 ? s.slice(0, 28) + '…' : s }
function fmt(ts) { if (!ts) return ''; const d2 = new Date(ts * 1000); return d2.toLocaleTimeString('zh-CN', { hour12: false }) }
function fmtHour(ts) { if (!ts) return ''; const d2 = new Date(ts * 1000); return String(d2.getHours()).padStart(2, '0') + ':00' }
function tagType(a) { return a === 'block' ? 'danger' : (a === 'pass' ? 'success' : 'warning') }

function baseGrid() { return { left: 44, right: 16, top: 24, bottom: 28 } }
function axisStyle() { return { axisLabel: { color: '#6f8bb0' }, axisLine: { lineStyle: { color: '#dcdfe6' } }, splitLine: { lineStyle: { color: 'rgba(43,107,255,0.08)' } } } }
// 图表悬浮提示统一深色：避免默认白底浅字在暗色主题下看不清
function darkTip(extra) { return { backgroundColor: 'rgba(255,255,255,0.95)', borderColor: 'rgba(43,107,255,0.4)', borderWidth: 1, textStyle: { color: '#303133', fontSize: 12 }, ...extra } }

// ===== 攻击拦截趋势：固定展示当日 00:00~24:00 的 24 个小时桶（与后端统计口径一致） =====
const trendWin = ref([])   // [{t, count}]，t 为小时起始秒
function updateTrendChart() {
  const c = chartHolders.trend
  if (!c || c.isDisposed()) return
  const xs = trendWin.value.map(p => fmtHour(p.t)), ys = trendWin.value.map(p => p.count)
  c.setOption({ grid: baseGrid(), tooltip: darkTip({ trigger: 'axis' }),
    xAxis: { type: 'category', data: xs, ...axisStyle() },
    yAxis: { type: 'value', ...axisStyle() },
    series: [{ type: 'line', smooth: true, data: ys, symbol: 'none', lineStyle: { color: '#2b6bff', width: 2 },
      areaStyle: { color: new echarts.graphic.LinearGradient(0,0,0,1,[{offset:0,color:'rgba(43,107,255,0.45)'},{offset:1,color:'rgba(43,107,255,0)'}]) } }] },
    { notMerge: true })
}
function rollTrend() { /* 当日 24 小时固定窗口，不再随时间滚动 */ }
function syncTrend(serverTrend) {
  // 直接采用后端当日 24 个小时桶（含补零），保证与 KPI 同口径
  const arr = Array.isArray(serverTrend) ? serverTrend : []
  trendWin.value = arr.map(p => ({ t: p.t, count: Number(p.count) || 0 }))
  updateTrendChart()
}
let trendRaf = 0
function bumpTrend(ts) {
  // SSE 实时事件：累加到所属小时桶
  const t = Math.floor((ts || Date.now() / 1000) / 3600) * 3600
  const p = trendWin.value.find(x => x.t === t)
  if (!p) return
  p.count++
  // 高频事件合并到下一帧重绘，避免每个事件都触发一次 setOption
  if (!trendRaf) trendRaf = requestAnimationFrame(() => { trendRaf = 0; updateTrendChart() })
}
function drawTrend() {
  ensureChart(trendEl, 'trend')
  updateTrendChart()
}
function drawDonut(el, data, colors, key) {
  const c = ensureChart(el, key)
  c.setOption({ tooltip: darkTip({ trigger: 'item' }), legend: { textStyle: { color: '#606266' }, bottom: 0, type: 'scroll' },
    series: [{ type: 'pie', radius: ['42%', '68%'], center: ['50%', '44%'], data,
      label: { color: '#303133', fontSize: 11 }, itemStyle: { borderColor: '#ffffff', borderWidth: 2 }, color: colors }] },
    { notMerge: true })
  return c
}
function drawQps() {
  const c = ensureChart(qpsEl, 'qps')
  // 真实采样序列(后端环形 120 点): 平滑面积图 + 末端辉光点, 数据多时也清晰
  const raw = Array.isArray(d.value.qpsSeries) && d.value.qpsSeries.length ? d.value.qpsSeries : [0]
  const data = raw.map(v => Math.max(0, Number(v) || 0))
  c.setOption({
    grid: { left: 0, right: 6, top: 6, bottom: 0 }, xAxis: { show: false, type: 'category', boundaryGap: false },
    yAxis: { show: false, type: 'value', min: 0 },
    tooltip: darkTip({ trigger: 'axis', formatter: p => 'QPS ' + fmtBig(p[0].data) }),
    series: [{ type: 'line', data, smooth: 0.6, symbol: 'none', sampling: 'lttb',
      lineStyle: { color: '#2b6bff', width: 2, shadowColor: 'rgba(43,107,255,0.8)', shadowBlur: 8 },
      areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
        { offset: 0, color: 'rgba(43,107,255,0.55)' }, { offset: 0.7, color: 'rgba(43,107,255,0.10)' },
        { offset: 1, color: 'rgba(43,107,255,0)' }]) },
      markPoint: { symbol: 'circle', symbolSize: 7, label: { show: false },
        itemStyle: { color: '#00b578', shadowColor: '#00b578', shadowBlur: 10 },
        data: [{ coord: [data.length - 1, data[data.length - 1]] }] } }] })
}

async function load() {
  try { d.value = await api.dashboard() } catch (e) { d.value = { traffic: {}, byCategory: {}, topIps: [], trend: [], events: [], byAction: {}, byRule: {}, byStatus: [], byCountry: [], byBrowser: [], byOs: [], byHost: [], byReferer: [], topPages: [] } }
  syncTrend(d.value.trend)
  await next()
  redraw()
}
function redraw() {
  drawTrend()
  drawDonut(catEl, objToList(d.value.byCategory), ['#2b6bff','#ff4d6d','#ffb020','#00b578','b37feb','#ff7a45','#36cfc9','#40a9ff'], 'cat')
  drawDonut(actEl, objToList(d.value.byAction), ['#ff4d6d','#00b578','#ffb020','#2b6bff'], 'act')
  drawDonut(statusEl, arr2(d.value.byStatus), ['#2b6bff','#ffb020','#ff4d6d','#00b578','#b37feb','#ff7a45'], 'status')
  drawDonut(browserEl, arr2(d.value.byBrowser), ['#40a9ff','#2b6bff','#b37feb','#00b578','#ffb020','#ff4d6d','#36cfc9'], 'browser')
  drawDonut(osEl, arr2(d.value.byOs), ['#2b6bff','#36cfc9','#40a9ff','#b37feb','#ffb020','#ff7a45'], 'os')
  drawQps()
}
function next() { return new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))) }

// ===== SSE 实时推送：替代轮询，事件秒级到达，快照每 3s 全量刷新 =====
let es = null, reconn = null, stopped = false
function applySnapshot(snap) {
  if (stopped) return
  if (snap && typeof snap === 'object') { d.value = snap; syncTrend(snap.trend); next().then(redraw) }
}
function applyEvent(ev) {
  if (stopped || !ev || typeof ev !== 'object') return
  const evs = Array.isArray(d.value.events) ? d.value.events.slice() : []
  evs.unshift(ev)
  d.value.events = evs.slice(0, 60)
  if (ev.action === 'block' && d.value.traffic) d.value.traffic.blk = (d.value.traffic.blk || 0) + 1
  bumpTrend(ev.ts)
}
let sseFailCount = 0
function openStream() {
  // 会话已失效 / 组件已卸载时，绝不建立新连接（过期后无限重连是卡死主因）
  if (stopped || isSessionExpired()) return
  try { es = new EventSource(api.streamUrl()) } catch (e) { return }
  es.onopen = () => { sseFailCount = 0 }
  es.addEventListener('snapshot', (e) => { try { applySnapshot(JSON.parse(e.data)) } catch {} })
  es.addEventListener('event', (e) => { try { applyEvent(JSON.parse(e.data)) } catch {} })
  es.onerror = () => {
    es && es.close()
    es = null
    if (stopped || isSessionExpired()) return   // 过期后停止重连
    // SSE 的 401 不经过 axios 拦截器：连续失败时探活，让 401 逻辑接管跳转并停掉所有 SSE
    if (++sseFailCount >= 2) { sseFailCount = 0; api.info().catch(() => {}) }
    reconn = setTimeout(openStream, 3000)       // 仅正常断线才重连
  }
}
function stopStream() {
  stopped = true
  if (reconn) { clearTimeout(reconn); reconn = null }
  if (es) { es.close(); es = null }
}
function onResize() {
  activeCharts().forEach(c => c.resize())
}
let ticker = null
let unregSession = null
onMounted(() => {
  stopped = false
  load(); openStream()
  window.addEventListener('resize', onResize)
  // 会话过期时（可能并未走到本组件卸载）主动停止 SSE，避免后台无限重连
  unregSession = onSessionExpired(stopStream)
})
onBeforeUnmount(() => {
  stopStream()
  if (ticker) clearInterval(ticker)
  if (trendRaf) { cancelAnimationFrame(trendRaf); trendRaf = 0 }
  if (unregSession) { unregSession(); unregSession = null }
  window.removeEventListener('resize', onResize)
  activeCharts().forEach(c => c.dispose())
  Object.keys(chartHolders).forEach(k => delete chartHolders[k])
})
</script>

<style scoped>
.dash { display: flex; flex-direction: column; gap: 14px; }
.kpis { display: grid; grid-template-columns: repeat(6, 1fr); gap: 14px; }
.kpi { padding: 14px 16px; }
.kpi-top { display: flex; justify-content: space-between; align-items: center; }
.ic { color: var(--muted); font-size: 16px; }
.kpi-num { font-size: 30px; font-weight: 700; margin-top: 8px; text-shadow: 0 0 12px currentColor; font-family: 'Orbitron', monospace; }
.row2 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
.mini { padding: 12px 16px; }
.mini-big { font-size: 26px; font-weight: 700; margin: 4px 0; text-shadow: 0 0 10px currentColor; }
.mini-sub { font-size: 11px; color: var(--muted); }
.qps-chart { height: 36px; margin-top: 2px; }
.main-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
.main-grid .mecha-panel { padding: 14px; }
/* 受访页面面板直接挂在 .dash 下，需单独补内边距，否则标题贴左边缘、与其他面板标题不齐 */
.page-panel { padding: 14px; }
.span2 { grid-column: span 2; }
.chart { height: 230px; }
.chart.big { height: 250px; }
.rank { display: flex; flex-direction: column; gap: 9px; margin-top: 8px; }
.rank-row { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.rk { width: 18px; text-align: center; font-weight: 700; color: var(--muted); }
.rk1 { color: #ff4d6d; } .rk2 { color: #ffb020; } .rk3 { color: #2b6bff; }
.rname { width: 130px; color: #303133; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rbar { flex: 1; height: 8px; background: rgba(43,107,255,0.1); border-radius: 4px; overflow: hidden; }
.rfill { height: 100%; background: linear-gradient(90deg, #2b6bff, #00b578); border-radius: 4px; }
.rfill.rule { background: linear-gradient(90deg, #b37feb, #2b6bff); }
.rfill.geo { background: linear-gradient(90deg, #ffb020, #ff7a45); }
.rfill.ref { background: linear-gradient(90deg, #40a9ff, #b37feb); }
.rfill.host { background: linear-gradient(90deg, #00b578, #2b6bff); }
.rfill.page { background: linear-gradient(90deg, #ff4d6d, #ffb020); }
.rname.wide { width: 160px; }
.rname.page { width: 160px; font-family: monospace; }
.rval { width: 34px; text-align: right; color: var(--cyan); font-weight: 700; }
.tip-ic { font-size: 12px; color: var(--muted); margin-left: 4px; vertical-align: -1px; cursor: help; }
.live .feed { max-height: 250px; overflow: auto; margin-top: 6px; }
.feed-row { display: flex; align-items: center; gap: 10px; padding: 6px 0; border-bottom: 1px dashed rgba(43,107,255,0.12); font-size: 12px; }
.fcat { color: #ffb020; width: 90px; }
.fip { color: #303133; width: 130px; font-family: monospace; }
.frule { color: #00b578; width: 80px; }
.fmatch { flex: 1; color: #606266; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ftime { color: var(--muted); }
.empty { color: var(--muted); text-align: center; padding: 30px 0; font-size: 12px; }
</style>
