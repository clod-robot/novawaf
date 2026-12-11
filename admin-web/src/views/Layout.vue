<template>
  <el-container class="layout">
    <!-- 深色顶栏 -->
    <el-header class="topbar" height="48px">
      <div class="brand"><span class="logo-ico">◤</span>NovaWAF WEB应用防火墙</div>
      <div class="top-menu">
        <span class="top-item" :class="{ on: mode === 'waf' }" @click="toggleWaf">防护</span>
        <span class="top-item" :class="{ on: mode === 'config' }" @click="toggleConf">配置</span>
      </div>
      <div class="top-right">
        <el-badge :is-dot="true" class="top-ico"><el-icon :size="16"><Bell /></el-icon></el-badge>
        <el-icon class="top-ico" :size="16"><Notebook /></el-icon>
        <el-dropdown @command="onCmd">
          <span class="user"><el-icon :size="14"><UserFilled /></el-icon>{{ user }}<el-icon :size="12"><ArrowDown /></el-icon></span>
          <template #dropdown>
            <el-dropdown-menu><el-dropdown-item command="logout">退出登录</el-dropdown-item></el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </el-header>

    <el-container class="body-row">
      <!-- 深色侧栏 -->
      <el-aside width="200px" class="sidebar">
        <el-menu ref="menuRef" :key="mode" :default-active="$route.path" router background-color="#1f2630" text-color="#b7c0d0"
                 active-text-color="#ffffff" class="side-menu">
          <template v-for="m in menus" :key="m.path || m.title">
            <el-menu-item v-if="!m.children" :index="m.path">
              <el-icon v-if="m.icon"><component :is="m.icon" /></el-icon><span>{{ m.title }}</span>
            </el-menu-item>
            <el-sub-menu v-else :index="m.title">
              <template #title><el-icon v-if="m.icon"><component :is="m.icon" /></el-icon><span>{{ m.title }}</span></template>
              <el-menu-item v-for="s in m.children" :key="s.path" :index="s.path">
                <el-icon v-if="s.icon"><component :is="s.icon" /></el-icon><span>{{ s.title }}</span>
              </el-menu-item>
            </el-sub-menu>
          </template>
        </el-menu>
      </el-aside>

      <el-container direction="vertical" class="main-col">
        <!-- 多标签页 -->
        <div class="tabsbar">
          <div v-for="t in tabs" :key="t.path" class="tab" :class="{ active: t.path === $route.path }"
               @click="$router.push(t.path)">
            <span class="tab-t">{{ t.title }}</span>
            <el-icon v-if="t.path !== '/dashboard'" class="tab-x" :size="12" @click.stop="closeTab(t.path)"><Close /></el-icon>
          </div>
        </div>
        <!-- 面包屑 -->
        <div class="crumbbar">
          <el-breadcrumb separator="/">
            <el-breadcrumb-item v-for="(c, i) in crumbs" :key="i" :to="i === crumbs.length - 1 ? undefined : crumbsTo[i]">{{ c }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>

        <el-main class="main">
          <router-view v-slot="{ Component }">
            <transition name="page-switch" mode="out-in">
              <component :is="Component" :key="$route.path" />
            </transition>
          </router-view>
        </el-main>
      </el-container>
    </el-container>
  </el-container>
</template>

<script setup>
import { ref, computed, watch, nextTick, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api'

const route = useRoute()
const router = useRouter()
const user = localStorage.getItem('nova_user') || 'admin'
const perms = computed(() => { try { return JSON.parse(localStorage.getItem('nova_perms') || '[]') } catch { return [] } })
const isAdmin = localStorage.getItem('nova_admin') === '1'
function has(p) { return isAdmin || perms.value.includes(p) }

/* 菜单：分组与命名严格按 UI 设计稿；现有功能页归入对应分组 */
const all = [
  { path: '/dashboard', title: '概览', perm: 'dashboard', icon: 'Odometer' },
  { title: '动态感知', icon: 'Position', children: [
    { path: '/waf/trace', title: '溯源分析', perm: 'waf:trace:list', icon: 'Aim' }
  ] },
  { title: '日志管理', icon: 'Document', children: [
    { path: '/waf/log', title: '访问日志', perm: 'waf:log:list', icon: 'Tickets' }
  ] },
  { title: '站点管理', icon: 'Grid', children: [
    { path: '/waf/app', title: '防护应用', perm: 'waf:app:list', icon: 'Grid' },
    { path: '/waf/tamper', title: '网页防篡改', perm: 'waf:tamper:list', icon: 'DocumentChecked' },
    { path: '/common/protect/api-assets', title: 'API资产与防护', perm: 'waf:apiasset:list', icon: 'DataLine' }
  ] },
  { title: '访问控制', icon: 'Lock', children: [
    { path: '/common/ipgroup', title: 'IP组管理', perm: 'waf:ipgroup:list', icon: 'Location' }
  ] },
  { title: '动态防护', icon: 'Aim', children: [
    { path: '/waf/rule', title: '防护策略', perm: 'waf:rule:list', icon: 'Setting' }
  ] },
  { title: '应用防护', icon: 'Box', children: [
    { path: '/waf/antisniff', title: '防嗅探', icon: 'View' },
    { path: '/waf/ioc', title: '攻击防护', perm: 'waf:ioc:list', icon: 'Warning' },
    { path: '/system/settings', title: 'CC防护', perm: 'system:settings:list', icon: 'Timer' },
    { path: '/waf/cve-patch', title: '虚拟补丁', perm: 'waf:rule:list', icon: 'FirstAidKit' }
  ] },
  { title: '智能封禁', icon: 'CircleClose', children: [
    { path: '/waf/ban', title: 'IP封禁', icon: 'CircleClose' }
  ] },
  { title: '访问统计', icon: 'TrendCharts', children: [
    { path: '/waf/statistics', title: '流量统计', icon: 'DataLine' }
  ] },
  { title: '策略管理', icon: 'SetUp', children: [
    { path: '/common/protect/api-policy', title: 'API防护策略', perm: 'waf:apipolicy:list', icon: 'Connection' }
  ] },
  { title: '防护白名单', icon: 'CircleCheck', children: [
    { path: '/waf/iplist', title: '黑白名单', perm: 'waf:iplist:list', icon: 'Lock' }
  ] },
  { title: '告警中心', icon: 'Bell', children: [
    { path: '/waf/alarm', title: '告警记录', icon: 'Bell' }
  ] },
  { title: '报表管理', icon: 'PieChart', children: [
    { path: '/system/log', title: '审计报表', perm: 'sys:log:list', icon: 'Tickets' }
  ] }
]
/* 配置模式菜单：点击顶栏「配置」时左侧菜单切换为此组，其余分组收纳（仅系统配置默认展开） */
const confMenus = [
  { title: '计划任务', icon: 'Calendar', children: [
    { path: '/conf/schedule', title: '定时任务', icon: 'AlarmClock' }
  ] },
  { title: '对象管理', icon: 'Collection', children: [
    { path: '/conf/cert', title: '证书管理' },
    { path: '/conf/weakpwd', title: 'WEB弱密码字典' },
    { path: '/conf/category', title: '分类管理' },
    { path: '/conf/ipgroup', title: 'IP地址组', perm: 'waf:ipgroup:list' },
    { path: '/conf/ua', title: 'UA组' },
    { path: '/conf/pagetpl', title: '页面模板' },
    { path: '/conf/authuser', title: '认证用户' }
  ] },
  { title: '系统配置', icon: 'Setting', children: [
    { path: '/conf/network', title: '网络配置', crumb: '系统管理', icon: 'Connection' },
    { path: '/conf/license', title: '授权管理', icon: 'Postcard' },
    { path: '/conf/version', title: '版本管理', icon: 'Upload' },
    { path: '/conf/time', title: '系统时间', icon: 'Clock' },
    { path: '/system/user', title: '系统管理', perm: 'sys:user:list', icon: 'User' },
    { path: '/conf/logcfg', title: '日志配置', icon: 'Tickets' },
    { path: '/common/deploy', title: '配置管理', perm: 'system:deploy:view', icon: 'Monitor' },
    { path: '/conf/storage', title: '存储管理', icon: 'Coin' },
    { path: '/system/ops', title: '系统还原', perm: 'system:ops:view', icon: 'RefreshRight' },
    { path: '/common/accel', title: '硬件加速', perm: 'system:accel:list', icon: 'Cpu' }
  ] },
  { title: '集群管理', icon: 'Share', children: [
    { path: '/conf/cluster', title: '集群节点', icon: 'Share' }
  ] }
]
const confPaths = new Set(confMenus.flatMap(m => (m.children || []).map(s => s.path)))

// 当前视图模式：处于配置类路由即为配置模式（侧栏显示系统配置菜单）
const mode = computed(() => (confPaths.has(route.path) ? 'config' : 'waf'))
// 记录最近一个防护模式页面，点「防护」时回到该页（无记录则回概览）
const lastWafPath = ref('/dashboard')
function toggleWaf() { if (mode.value !== 'waf') router.push(lastWafPath.value || '/dashboard') }
function toggleConf() {
  router.push(mode.value === 'config' ? '/dashboard' : '/conf/network')
}

// 目录节点按子项可见性过滤：无权限时整组隐藏
function filterTree(items) {
  const out = []
  for (const it of items) {
    if (it.children) {
      const kids = filterTree(it.children)
      if (kids.length) out.push({ ...it, children: kids })
    } else if (!it.perm || has(it.perm)) out.push(it)
  }
  return out
}
const menus = computed(() => filterTree(mode.value === 'config' ? confMenus : all))

/* 分组收纳：仅在首次进入时全部折叠；用户手动展开后保持展开，
   切换路由/点击子菜单都不再收起（EP 的 default-active 会自动展开激活项所在分组，与预期一致） */
const menuRef = ref(null)
const groupTitles = computed(() => menus.value.filter(m => m.children).map(m => m.title))
function collapseAll() { nextTick(() => groupTitles.value.forEach(t => menuRef.value?.close(t))) }
onMounted(collapseAll)
// 切换「防护 / 配置」模式时菜单树重挂载，同样回到全折叠初始态
watch(mode, collapseAll)

// path -> { title, group }（按当前模式取对应菜单树，面包屑不随权限抖动）
const flat = computed(() => {
  const map = {}
  for (const m of (mode.value === 'config' ? confMenus : all)) {
    if (m.children) for (const s of m.children) map[s.path] = { title: s.title, group: s.crumb || m.title }
    else if (m.path) map[m.path] = { title: m.title, group: '' }
  }
  return map
})
const crumbs = computed(() => {
  const f = flat.value[route.path]
  if (!f) return [String(route.meta.title || '')]
  return f.group ? [f.group, f.title] : [f.title]
})
const crumbsTo = computed(() => crumbs.value.map((_, i) => i === 0 ? undefined : route.path).filter(p => p))

/* 多标签页：进入过的路由自动成 tab，可关闭；概览页固定 */
const TAB_KEY = 'nova_tabs'
function loadTabs() {
  try {
    const a = JSON.parse(localStorage.getItem(TAB_KEY) || '[]')
    if (Array.isArray(a) && a.length && a.every(t => t && t.path && t.title)) {
      // 按路径去重（历史 localStorage 可能残留重复项），概览始终保留在首位
      const seen = new Set()
      const uniq = a.filter(t => !seen.has(t.path) && seen.add(t.path))
      const rest = uniq.filter(t => t.path !== '/dashboard')
      return [{ path: '/dashboard', title: '概览' }, ...rest]
    }
  } catch { /* 忽略损坏数据 */ }
  return [{ path: '/dashboard', title: '概览' }]
}
const tabs = ref(loadTabs())
function persistTabs() {
  try { localStorage.setItem(TAB_KEY, JSON.stringify(tabs.value.slice(0, 30))) } catch { /* 忽略 */ }
}
watch(() => route.path, p => {
  if (!confPaths.has(p)) lastWafPath.value = p
  if (!tabs.value.some(t => t.path === p)) {
    const f = flat.value[p]
    tabs.value.push({ path: p, title: f ? f.title : String(route.meta.title || p) })
  }
  persistTabs()
}, { immediate: true })

function closeTab(p) {
  const i = tabs.value.findIndex(t => t.path === p)
  if (i < 0) return
  tabs.value.splice(i, 1)
  persistTabs()
  if (p === route.path) {
    const next = tabs.value[Math.min(i, tabs.value.length - 1)]
    if (next) router.push(next.path)
  }
}

async function onCmd(c) {
  if (c === 'logout') {
    await api.logout().catch(() => {})
    // 仅保留 UI 偏好（多标签页），清除全部鉴权态；重置会话锁
    const tabs = localStorage.getItem('nova_tabs')
    localStorage.clear()
    if (tabs) localStorage.setItem('nova_tabs', tabs)
    api.resetSession()
    router.replace('/login').catch(() => {})
  } else if (typeof c === 'string' && c.startsWith('/')) router.push(c)
}
</script>

<style scoped>
.layout { height: 100vh; flex-direction: column; }

/* ===== 顶栏 ===== */
.topbar {
  background: var(--dark);
  display: flex; align-items: center;
  padding: 0 16px; gap: 24px;
  flex-shrink: 0;
}
.brand { color: #fff; font-size: 15px; font-weight: 600; letter-spacing: .5px; display: flex; align-items: center; gap: 8px; white-space: nowrap; }
.logo-ico { color: var(--cyan); font-size: 16px; }
.top-menu { display: flex; gap: 4px; flex: 1; }
.top-item { color: #b7c0d0; font-size: 13px; padding: 4px 14px; border-radius: 3px; cursor: pointer; transition: background-color .2s ease, color .2s ease; display: inline-flex; align-items: center; }
.top-item:hover, .top-item.on { color: #fff; background: rgba(255, 255, 255, .08); }
.top-item.on { background: rgba(43, 107, 255, .35); }
.top-right { display: flex; align-items: center; gap: 18px; color: #b7c0d0; }
.top-ico { cursor: pointer; display: flex; align-items: center; transition: color .2s ease; }
.top-ico:hover { color: #fff; }
.user { color: #d7deea; font-size: 13px; cursor: pointer; display: flex; align-items: center; gap: 5px; outline: none; }

.body-row { height: calc(100vh - 48px); min-height: 0; }

/* ===== 侧栏 ===== */
.sidebar { background: var(--dark); overflow-y: auto; overflow-x: hidden; flex-shrink: 0;
  /* 菜单展开由 EP 用 max-height 逐帧过渡驱动，contain:layout 把重排隔离在侧栏内 */
  contain: layout;
  --el-transition-duration: .2s;
}
.sidebar::-webkit-scrollbar { width: 4px; }
.sidebar::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, .18); }
:deep(.el-menu) { background: transparent; }
:deep(.el-menu-item), :deep(.el-sub-menu__title) { height: 42px; line-height: 42px; }
:deep(.el-menu-item:hover), :deep(.el-sub-menu__title:hover) { background: rgba(255, 255, 255, .08) !important; }
:deep(.el-menu-item.is-active) { background: var(--dark-active) !important; color: #fff !important; }
:deep(.el-menu .el-menu) { background: rgba(0, 0, 0, .18); }

/* 分组展开动画优化（保留上一轮的展开性能修复） */
:deep(.el-collapse-transition-enter-active),
:deep(.el-collapse-transition-leave-active) { transition-timing-function: cubic-bezier(.22, .68, 0, 1) !important; }
:deep(.el-menu--inline) { contain: layout; transform: translateZ(0); }

/* ===== 多标签页 ===== */
.main-col { min-width: 0; flex-direction: column; }
.tabsbar { background: #fff; border-bottom: 1px solid var(--line); display: flex; align-items: stretch; flex-shrink: 0; overflow-x: auto; }
.tab { display: flex; align-items: center; gap: 6px; padding: 0 14px; height: 34px; font-size: 12px;
  color: var(--text-soft); border-right: 1px solid var(--line); cursor: pointer; white-space: nowrap;
  transition: background-color .18s ease, color .18s ease; user-select: none; }
.tab:hover { background: #f5f7fa; }
.tab.active { color: var(--cyan); }
.tab-x { border-radius: 50%; padding: 1px; transition: background-color .15s ease, color .15s ease; }
.tab-x:hover { background: #e4e7ed; color: var(--red); }

/* ===== 面包屑 ===== */
.crumbbar { background: #fff; border-bottom: 1px solid var(--line); padding: 9px 16px; flex-shrink: 0; }
.crumbbar :deep(.el-breadcrumb__inner) { font-size: 13px; color: var(--text-soft); }
.crumbbar :deep(.el-breadcrumb__item:last-child .el-breadcrumb__inner) { color: var(--cyan); font-weight: 600; }

/* ===== 内容区 ===== */
.main { padding: 12px; background: var(--bg); overflow: auto; }

/* 页面切换动效：淡入 + 轻微上浮/缩放，避免生硬跳变 */
.page-switch-enter-active { transition: opacity .28s ease, transform .28s cubic-bezier(.22, .68, 0, 1); }
.page-switch-leave-active { transition: opacity .16s ease, transform .16s ease; }
.page-switch-enter-from { opacity: 0; transform: translateY(14px) scale(.985); }
.page-switch-leave-to { opacity: 0; transform: translateY(-8px) scale(.995); }

@media (prefers-reduced-motion: reduce) {
  :deep(.el-collapse-transition-enter-active),
  :deep(.el-collapse-transition-leave-active) { transition-duration: .01ms !important; }
  .page-switch-enter-active, .page-switch-leave-active { transition: none; }
  .tab, .top-item { transition: none; }
}
</style>
