<template>
  <div class="net-card mecha-panel">
    <!-- 左侧竖排子菜单 -->
    <aside class="subnav">
      <div v-for="(t, i) in tabs" :key="t" class="subnav-item" :class="{ on: cur === i }" @click="cur = i">{{ t }}</div>
    </aside>

    <section class="content">
      <template v-if="cur === 0">
        <!-- 工具栏 -->
        <div class="bar">
          <div class="bar-left">
            <el-button size="small" @click="demo">+ 虚拟IP</el-button>
            <el-button size="small" @click="demo">+ 虚拟网卡</el-button>
            <el-button size="small" @click="demo">+ 聚合链路</el-button>
            <el-button size="small" @click="demo">+ VLAN接口</el-button>
            <el-button size="small" type="danger" plain :disabled="!sel.length" @click="demo">删除</el-button>
            <el-button size="small" type="primary" :disabled="!sel.length" @click="demo">启用</el-button>
          </div>
          <div class="bar-right">
            <el-button size="small" type="primary" @click="demo">公网IP</el-button>
            <el-button size="small" type="primary" @click="demo">网络工具</el-button>
            <el-tooltip content="刷新" placement="bottom">
              <el-button circle size="small" icon="Refresh" @click="demo" />
            </el-tooltip>
          </div>
        </div>

        <!-- 网卡列表 -->
        <el-table :data="rows" size="small" height="calc(100vh - 250px)" class="net-table"
                  @selection-change="v => sel = v">
          <el-table-column type="selection" width="44" />
          <el-table-column prop="name" label="网卡" width="115">
            <template #default="{ row }"><span class="nic"><el-icon><Connection /></el-icon>{{ row.name }}</span></template>
          </el-table-column>
          <el-table-column prop="type" label="类型" width="95" />
          <el-table-column label="绑定" width="125">
            <template #default="{ row }">
              <span v-if="row.tag" class="bind">
                <el-tag size="small" effect="dark" :type="row.tag === 'LAN' ? undefined : 'warning'">{{ row.tag }}</el-tag>
                {{ row.bind }}
              </span>
              <span v-else class="muted">—</span>
            </template>
          </el-table-column>
          <el-table-column label="IPv4地址" width="160">
            <template #default="{ row }"><span v-if="row.ipv4" class="ip"><el-icon><Connection /></el-icon>{{ row.ipv4 }}</span><span v-else class="muted">—</span></template>
          </el-table-column>
          <el-table-column prop="ipv6" label="IPv6地址" min-width="130">
            <template #default="{ row }"><span class="muted">{{ row.ipv6 || '—' }}</span></template>
          </el-table-column>
          <el-table-column label="属性" width="115">
            <template #default="{ row }">
              <el-tag v-for="a in row.attrs" :key="a" size="small" effect="dark"
                      :type="a === '普通' ? 'info' : undefined" class="attr">{{ a }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="90">
            <template #default="{ row }">
              <span :class="row.status === '已连接' ? 'ok' : 'off'">{{ row.status }}</span>
            </template>
          </el-table-column>
          <el-table-column label="是否限速" min-width="155">
            <template #default="{ row }">
              <div class="limit"><div v-for="l in row.limit" :key="l">{{ l }}</div></div>
            </template>
          </el-table-column>
          <el-table-column label="是否启用" width="100">
            <template #default="{ row }">
              <button class="sw" :class="{ on: row.enabled }" @click="row.enabled = !row.enabled">
                <i /><span>{{ row.enabled ? '开' : '关' }}</span>
              </button>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="130" fixed="right">
            <template #default>
              <el-button link type="primary" size="small" @click="demo">编辑</el-button>
              <el-button link type="primary" size="small" @click="demo">流量信息</el-button>
            </template>
          </el-table-column>
          <template #empty><el-empty description="暂无数据" :image-size="80" /></template>
        </el-table>
      </template>
      <el-empty v-else :description="`${tabs[cur]} · 功能建设中`" :image-size="100" />
    </section>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'

const tabs = ['网卡配置', '路由配置', 'DNS配置', '抓包工具', 'SNMP配置']
const cur = ref(0)
const sel = ref([])
// 演示数据：对照目标界面逐行还原（当前版本未接后端接口）
const rows = ref([
  { name: 'eth0', type: '物理', ipv4: '192.168.1.8', attrs: ['管理', '解析'], status: '已连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'eth1', type: '物理', attrs: ['管理'], status: '未连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'eth2', type: '物理', attrs: ['普通'], status: '未连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'eth3', type: '物理', attrs: ['普通'], status: '未连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'eth4', type: '物理', bind: 'bridge0', tag: 'LAN', attrs: ['普通'], status: '未连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'eth5', type: '物理', bind: 'bridge0', tag: 'WAN', attrs: ['普通'], status: '未连接', limit: ['上行限速：不限速', '下行限速：不限速'], enabled: true },
  { name: 'bridge0', type: '虚拟网卡', status: '已连接', limit: ['--'], enabled: true }
])
function demo() { ElMessage.info('演示页面，暂未接入后端接口') }
</script>

<style scoped>
.net-card { display: flex; min-height: calc(100vh - 140px); overflow: hidden; }
.subnav { width: 116px; flex-shrink: 0; border-right: 1px solid var(--line); background: #fafbfc; padding: 10px 0; }
.subnav-item { padding: 9px 14px; font-size: 12px; color: var(--text-soft); cursor: pointer; border-left: 2px solid transparent; transition: background-color .15s, color .15s; }
.subnav-item:hover { background: #eef2f8; }
.subnav-item.on { background: #eaf1ff; border-left-color: var(--cyan); color: var(--cyan); font-weight: 600; }
.content { flex: 1; min-width: 0; display: flex; flex-direction: column; padding: 12px 14px; }
.bar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
.bar-left, .bar-right { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.net-table { flex: 1; }
.nic, .ip { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; }
.attr { margin-right: 4px; }
.bind { display: inline-flex; align-items: center; gap: 6px; }
.muted { color: #c0c4cc; }
.ok { color: #00b578; }
.off { color: #f56c6c; }
.limit { font-size: 11px; color: var(--text-soft); line-height: 1.6; }
.sw { display: inline-flex; align-items: center; gap: 3px; border: 0; height: 20px; padding: 2px 6px 2px 3px; border-radius: 10px;
  background: #c0c4cc; color: #fff; font-size: 11px; cursor: pointer; transition: background-color .2s; }
.sw i { width: 15px; height: 15px; border-radius: 50%; background: #fff; display: block; }
.sw.on { background: var(--cyan); }
.sw.on i { order: 1; }
</style>
