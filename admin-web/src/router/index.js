import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  { path: '/login', component: () => import('../views/Login.vue'), meta: { public: true } },
  {
    path: '/',
    component: () => import('../views/Layout.vue'),
    redirect: '/dashboard',
    children: [
      { path: 'dashboard', component: () => import('../views/Dashboard.vue'), meta: { perm: 'dashboard', title: '作战仪表盘' } },
      { path: 'waf/app', component: () => import('../views/Apps.vue'), meta: { perm: 'waf:app:list', title: '防护应用' } },
      { path: 'waf/log', component: () => import('../views/Logs.vue'), meta: { perm: 'waf:log:list', title: '日志管理' } },
      { path: 'waf/rule', component: () => import('../views/Rules.vue'), meta: { perm: 'waf:rule:list', title: '规则管理' } },
      { path: 'waf/cve-patch', component: () => import('../views/CvePatch.vue'), meta: { perm: 'waf:rule:list', title: 'CVE虚拟补丁' } },
      { path: 'waf/ioc', component: () => import('../views/Ioc.vue'), meta: { perm: 'waf:ioc:list', title: '威胁情报' } },
      { path: 'waf/iplist', component: () => import('../views/Iplist.vue'), meta: { perm: 'waf:iplist:list', title: '黑白名单' } },
      { path: 'waf/tamper', component: () => import('../views/Tamper.vue'), meta: { perm: 'waf:tamper:list', title: '网页防篡改' } },
      { path: 'waf/trace', component: () => import('../views/Trace.vue'), meta: { perm: 'waf:trace:list', title: '溯源分析' } },
      { path: 'common/protect/api-policy', component: () => import('../views/ApiPolicy.vue'), meta: { perm: 'waf:apipolicy:list', title: 'API防护策略' } },
      { path: 'common/protect/api-assets', component: () => import('../views/ApiAssets.vue'), meta: { perm: 'waf:apiasset:list', title: 'API资产与防护' } },
      { path: 'common/deploy', component: () => import('../views/Deploy.vue'), meta: { perm: 'system:deploy:view', title: '部署方式' } },
      { path: 'common/ipgroup', component: () => import('../views/IpGroup.vue'), meta: { perm: 'waf:ipgroup:list', title: 'IP 组' } },
      { path: 'common/accel', component: () => import('../views/Accel.vue'), meta: { perm: 'system:accel:list', title: '硬件加速' } },
      { path: 'system/user', component: () => import('../views/Users.vue'), meta: { perm: 'sys:user:list', title: '用户管理' } },
      { path: 'system/log', component: () => import('../views/AuditLog.vue'), meta: { perm: 'sys:log:list', title: '审计日志' } },
      { path: 'system/ops', component: () => import('../views/SystemOps.vue'), meta: { perm: 'system:ops:view', title: '系统维护' } },
      { path: 'system/settings', component: () => import('../views/Settings.vue'), meta: { perm: 'system:settings:list', title: '系统设置' } },
      { path: 'waf/antisniff', component: () => import('../views/Placeholder.vue'), meta: { title: '防嗅探' } },
      { path: 'waf/ban', component: () => import('../views/Placeholder.vue'), meta: { title: 'IP封禁' } },
      { path: 'waf/statistics', component: () => import('../views/Placeholder.vue'), meta: { title: '流量统计' } },
      { path: 'waf/alarm', component: () => import('../views/Placeholder.vue'), meta: { title: '告警记录' } },
      { path: 'conf/schedule', component: () => import('../views/Placeholder.vue'), meta: { title: '定时任务' } },
      { path: 'conf/network', component: () => import('../views/NetworkConfig.vue'), meta: { title: '网络配置' } },
      { path: 'conf/license', component: () => import('../views/Placeholder.vue'), meta: { title: '授权管理' } },
      { path: 'conf/version', component: () => import('../views/Placeholder.vue'), meta: { title: '版本管理' } },
      { path: 'conf/time', component: () => import('../views/Placeholder.vue'), meta: { title: '系统时间' } },
      { path: 'conf/logcfg', component: () => import('../views/Placeholder.vue'), meta: { title: '日志配置' } },
      { path: 'conf/storage', component: () => import('../views/Placeholder.vue'), meta: { title: '存储管理' } },
      { path: 'conf/cluster', component: () => import('../views/Placeholder.vue'), meta: { title: '集群节点' } },
      { path: 'conf/cert', component: () => import('../views/Placeholder.vue'), meta: { title: '证书管理' } },
      { path: 'conf/weakpwd', component: () => import('../views/Placeholder.vue'), meta: { title: 'WEB弱密码字典' } },
      { path: 'conf/category', component: () => import('../views/Placeholder.vue'), meta: { title: '分类管理' } },
      { path: 'conf/ipgroup', component: () => import('../views/IpGroup.vue'), meta: { perm: 'waf:ipgroup:list', title: 'IP地址组' } },
      { path: 'conf/ua', component: () => import('../views/Placeholder.vue'), meta: { title: 'UA组' } },
      { path: 'conf/pagetpl', component: () => import('../views/Placeholder.vue'), meta: { title: '页面模板' } },
      { path: 'conf/authuser', component: () => import('../views/Placeholder.vue'), meta: { title: '认证用户' } }
    ]
  }
]

const router = createRouter({ history: createWebHistory(), routes })

router.beforeEach(async (to) => {
  // HttpOnly Cookie JS 不可读，用非敏感登录标志做路由拦截；真实鉴权由后端 Cookie 校验，失效则 401 拦截器跳登录
  const authed = localStorage.getItem('nova_authed') === '1'
  if (to.meta.public) {
    if (authed && to.path === '/login') return '/dashboard'
    return true
  }
  if (!authed) return '/login'
  return true
})

export default router
