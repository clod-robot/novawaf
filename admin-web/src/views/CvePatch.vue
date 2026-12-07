<template>
  <div class="vp-page">
    <!-- 工具栏：添加 / 删除 / 启用 / 停用 + URL 检索 -->
    <div class="mecha-panel toolbar">
      <div class="left">
        <el-button type="primary" icon="Plus" @click="openEdit(null)">添加</el-button>
        <el-button type="danger" :disabled="!selRows.length" @click="delSelected">删除</el-button>
        <el-button :disabled="!selRows.length" @click="setEnabled(true)">启用</el-button>
        <el-button :disabled="!selRows.length" @click="setEnabled(false)">停用</el-button>
        <el-dropdown trigger="click" @command="onMore">
          <el-button>更多操作<el-icon class="more-ico"><ArrowDown /></el-icon></el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item :command="{ act: 'mode', v: 'literal' }" :class="{ 'is-cur': mode === 'literal' }">字面量补丁模式（AC 多模）</el-dropdown-item>
              <el-dropdown-item :command="{ act: 'mode', v: 'regex' }" :class="{ 'is-cur': mode === 'regex' }">正则补丁模式</el-dropdown-item>
              <el-dropdown-item command="import" divided>导入 JSON</el-dropdown-item>
              <el-dropdown-item command="export">导出</el-dropdown-item>
              <el-dropdown-item command="format">补丁格式说明</el-dropdown-item>
              <el-dropdown-item command="save" divided :disabled="!dirty">下发保存</el-dropdown-item>
              <el-dropdown-item command="reload">热加载</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
        <el-tag size="small" effect="plain" type="info" class="ver-tag">补丁 {{ list.length }} · 版本 v{{ version }}<template v-if="dirty"> · 有未下发修改</template></el-tag>
      </div>
      <div class="right">
        <el-input v-model="kw" placeholder="请输入URL" clearable class="url-kw" prefix-icon="Search" />
        <el-button circle icon="Refresh" title="刷新" @click="load" />
      </div>
    </div>

    <div v-if="mode === 'regex'" class="regex-tip">
      正则模式：match 为 ECMAScript 正则（icase，作用于归一化文本），单条 ≤256 字符、总数 ≤100，禁止嵌套量词 (x+)+ 形态防 ReDoS。
    </div>

    <!-- 已选择提示条 -->
    <div class="sel-bar">
      <span class="dot" />
      <template v-if="selRows.length">已选择 <b>{{ selRows.length }}</b> 项</template>
      <template v-else>已选择 0 项</template>
      <el-link v-if="selRows.length" type="primary" :underline="false" class="clear-sel" @click="clearSel">清空</el-link>
    </div>

    <!-- 列表 -->
    <div class="mecha-panel tbl-card">
      <el-table :data="filtered" size="small" @selection-change="onSel" v-loading="loading"
                height="calc(100vh - 288px)" class="tbl">
        <el-table-column type="selection" width="42" />
        <el-table-column type="index" label="序号" width="60" />
        <el-table-column prop="name" label="网站" min-width="150" show-overflow-tooltip>
          <template #default="{ row }">{{ row.name || row.cve || '—' }}</template>
        </el-table-column>
        <el-table-column prop="uri" label="URL" min-width="130" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono">{{ row.uri || '—' }}</span></template>
        </el-table-column>
        <el-table-column label="用户" width="80">
          <template #default>—</template>
        </el-table-column>
        <el-table-column label="通告方式" width="90">
          <template #default>—</template>
        </el-table-column>
        <el-table-column label="危险等级" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="sevType(row.severity)">{{ sevLabel(row.severity) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="cve" label="漏洞类型" min-width="150" show-overflow-tooltip>
          <template #default="{ row }"><span class="mono cve">{{ row.cve }}</span></template>
        </el-table-column>
        <el-table-column label="补丁文件夹" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ (row.scope && row.scope.length) ? row.scope.join(',') : '全域' }}</template>
        </el-table-column>
        <el-table-column label="规制方式" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.action === 'log' ? 'info' : row.action === 'pass' ? 'success' : 'danger'" effect="plain">
              {{ actLabel(row.action) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="开启状态" width="90">
          <template #default="{ row }">
            <el-switch :model-value="row.enabled !== false" size="small" @change="v => { row.enabled = v; dirty = true }" />
          </template>
        </el-table-column>
        <el-table-column label="操作" width="110" fixed="right">
          <template #default="{ row, $index }">
            <el-button link type="primary" size="small" @click="openEdit(row)">编辑</el-button>
            <el-popconfirm title="删除该补丁?" @confirm="del($index)">
              <template #reference><el-button link type="danger" size="small">删除</el-button></template>
            </el-popconfirm>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" :image-size="88" />
        </template>
      </el-table>
    </div>

    <!-- 新增/编辑对话框 -->
    <el-dialog v-model="editVisible" :title="editIdx < 0 ? '添加虚拟补丁' : '编辑虚拟补丁'" width="640px" destroy-on-close>
      <el-form :model="form" label-width="96px" size="small">
        <el-form-item label="CVE 编号" required>
          <el-input v-model="form.cve" placeholder="CVE-2024-12345 或 CNVD-2024-12345" :disabled="editIdx >= 0" class="mono" />
        </el-form-item>
        <el-form-item label="名称"><el-input v-model="form.name" placeholder="如 Log4Shell JNDI 注入" /></el-form-item>
        <el-form-item label="危险等级">
          <el-select v-model="form.severity" class="w180">
            <el-option v-for="s in ['critical', 'high', 'medium', 'low']" :key="s" :label="sevLabel(s)" :value="s" />
          </el-select>
        </el-form-item>
        <el-form-item label="规制方式">
          <el-radio-group v-model="form.action">
            <el-radio-button value="block">拦截</el-radio-button>
            <el-radio-button value="log">仅记录</el-radio-button>
            <el-radio-button value="pass">放行</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item :label="isRegex ? '正则表达式' : '匹配串'" required>
          <el-input v-model="form.match" class="mono"
            :placeholder="isRegex ? '如 \\$\\{jndi:(ldap|rmi)://[^/]+/  （作用于归一化文本，icase）' : '如 ${jndi:  （引擎按归一化后子串匹配）'" />
        </el-form-item>
        <el-form-item label="HTTP 方法">
          <el-select v-model="form.methods" multiple clearable placeholder="缺省匹配所有方法" class="wfull">
            <el-option v-for="m in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']" :key="m" :label="m" :value="m" />
          </el-select>
        </el-form-item>
        <el-form-item label="URL 收敛">
          <el-input v-model="form.uri" placeholder="可选，path 子串，如 /api/login" class="mono" />
        </el-form-item>
        <el-form-item label="补丁范围">
          <el-checkbox-group v-model="form.scope">
            <el-checkbox value="uri">uri</el-checkbox>
            <el-checkbox value="args">args</el-checkbox>
            <el-checkbox value="headers">headers</el-checkbox>
            <el-checkbox value="body">body</el-checkbox>
          </el-checkbox-group>
          <span class="dim">（不选 = 全域）</span>
        </el-form-item>
        <el-form-item label="请求头条件">
          <el-input v-model="form.headersText" type="textarea" :rows="2"
            placeholder='可选，每行一个 "头名: 包含子串"，如：&#10;x-api-version: v1' class="mono" />
        </el-form-item>
        <el-form-item label="开启状态"><el-switch v-model="form.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">取消</el-button>
        <el-button type="primary" @click="applyEdit">确定</el-button>
      </template>
    </el-dialog>

    <!-- 导入 JSON 对话框 -->
    <el-dialog v-model="impVisible" title="导入补丁 JSON" width="640px" destroy-on-close>
      <div class="impbar">
        <el-radio-group v-model="impMode" size="small">
          <el-radio-button value="append">合并(按 CVE 去重)</el-radio-button>
          <el-radio-button value="replace">整体替换</el-radio-button>
        </el-radio-group>
        <el-upload :auto-upload="false" :show-file-list="false" accept=".json,application/json" :on-change="onFile">
          <el-button size="small">选择 .json 文件</el-button>
        </el-upload>
      </div>
      <el-input v-model="impText" type="textarea" :rows="14" class="mono"
        placeholder='[{"cve":"CVE-2021-44228","name":"Log4Shell JNDI","action":"block","severity":"critical","match":"${jndi:"}]' />
      <template #footer>
        <el-button @click="impVisible = false">取消</el-button>
        <el-button type="primary" @click="applyImport">导入</el-button>
      </template>
    </el-dialog>

    <!-- 补丁格式说明 -->
    <el-dialog v-model="fmtVisible" title="虚拟补丁格式说明" width="720px" destroy-on-close>
      <div class="fmt">
        <p>顶层为 <b>JSON 数组</b>，每个元素是一个补丁对象。存储于 Redis <code>novawaf:cve_patch</code>，
          引擎按 <code>novawaf:cve_patch:version</code> 版本号 60s 轮询热加载。</p>
        <table class="fdoc">
          <tr><th>字段</th><th>必填</th><th>说明</th></tr>
          <tr><td class="mono">cve</td><td>是</td><td>漏洞编号，如 CVE-2024-12345 / CNVD-2024-12345；全局唯一，作为事件 ruleId</td></tr>
          <tr><td class="mono">match</td><td>必填</td><td>匹配串（≤512 字符）。引擎对请求文本做 URL 解码/小写等归一化后做子串匹配</td></tr>
          <tr><td class="mono">name</td><td>否</td><td>名称描述，事件展示用，缺省为 cve</td></tr>
          <tr><td class="mono">enabled</td><td>否</td><td>true/false，缺省 true；禁用项不下发检测</td></tr>
          <tr><td class="mono">action</td><td>否</td><td>block(默认，拦截) / log(仅记录) / pass(放行)</td></tr>
          <tr><td class="mono">severity</td><td>否</td><td>critical / high(缺省) / medium / low</td></tr>
          <tr><td class="mono">methods</td><td>否</td><td>HTTP 方法数组，如 ["GET","POST"]；缺省匹配所有方法</td></tr>
          <tr><td class="mono">uri</td><td>否</td><td>path 子串，收敛作用范围，如 "/api/login"</td></tr>
          <tr><td class="mono">scope</td><td>否</td><td>检测范围数组，子集 ["uri","args","headers","body"]；缺省全域</td></tr>
          <tr><td class="mono">headers</td><td>否</td><td>对象 {"头名":"包含子串"}，全部满足才命中，如 {"x-api-version":"v1"}</td></tr>
        </table>
        <p class="dim">命中事件的 ruleId = CVE 编号，类别固定为 VirtualPatch。界面编辑/导入后点「下发保存」写入 Redis 并 bump 版本号，引擎 60s 轮询自动热加载。</p>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, ref, computed, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'

const list = ref([])
const version = ref(0)
const dirty = ref(false)
const kw = ref('')
const mode = ref('literal')
const isRegex = computed(() => mode.value === 'regex')
const loading = ref(false)

const selRows = ref([])
const editVisible = ref(false)
const editIdx = ref(-1)
const form = reactive({ cve: '', name: '', severity: 'high', action: 'block', match: '', methods: [], uri: '', scope: [], headersText: '', enabled: true })

const impVisible = ref(false)
const impText = ref('')
const impMode = ref('append')
const fmtVisible = ref(false)

const filtered = computed(() => {
  const k = kw.value.trim().toLowerCase()
  if (!k) return list.value
  return list.value.filter(p => [p.cve, p.name, p.match, p.uri]
    .some(v => v && String(v).toLowerCase().includes(k)))
})

const SEV_LABEL = { critical: '严重', high: '高危', medium: '中危', low: '低危' }
const ACT_LABEL = { block: '拦截', log: '记录', pass: '放行' }
function sevLabel(s) { return SEV_LABEL[s || 'high'] || s }
function sevType(s) { return { critical: 'danger', high: 'danger', medium: 'warning', low: 'info' }[s || 'high'] ?? '' }
function actLabel(a) { return ACT_LABEL[a || 'block'] || a }

function onSel(rows) { selRows.value = rows }
function clearSel() { selRows.value = [] }

onMounted(load)
async function load() {
  loading.value = true
  try {
    const r = await (isRegex.value ? api.regexPatchGet() : api.cvePatchGet())
    list.value = Array.isArray(r.patches) ? r.patches : []
    version.value = r.version || 0
    dirty.value = false
  } finally { loading.value = false }
}

function openEdit(row) {
  if (row) {
    editIdx.value = list.value.indexOf(row)
    Object.assign(form, {
      cve: row.cve || '', name: row.name || '', severity: row.severity || 'high',
      action: row.action || 'block', match: row.match || '',
      methods: Array.isArray(row.methods) ? [...row.methods] : [],
      uri: row.uri || '', scope: Array.isArray(row.scope) ? [...row.scope] : [],
      headersText: headersToText(row.headers), enabled: row.enabled !== false
    })
  } else {
    editIdx.value = -1
    Object.assign(form, { cve: '', name: '', severity: 'high', action: 'block', match: '', methods: [], uri: '', scope: [], headersText: '', enabled: true })
  }
  editVisible.value = true
}

function headersToText(h) {
  if (!h || typeof h !== 'object') return ''
  return Object.entries(h).map(([k, v]) => `${k}: ${v}`).join('\n')
}
function textToHeaders(t) {
  const out = {}
  for (const line of String(t || '').split('\n')) {
    const i = line.indexOf(':')
    if (i <= 0) continue
    const k = line.slice(0, i).trim().toLowerCase()
    const v = line.slice(i + 1).trim()
    if (k && v) out[k] = v
  }
  return Object.keys(out).length ? out : undefined
}

function validatePatch(p, existingIdx = -1) {
  if (!/^[A-Za-z]{2,6}-[0-9A-Za-z-]{2,30}$/.test(p.cve))
    return 'CVE 编号格式非法（应为 CVE-2024-12345 / CNVD-2024-12345 形式）'
  if (!p.match) return isRegex.value ? '正则表达式 match 不能为空' : '匹配串 match 不能为空'
  if (isRegex.value) {
    if (p.match.length > 256) return '正则超长(>256)'
    if (/\([^()]*[+*{][^()]*\)[+*{]/.test(p.match)) return '正则含嵌套量词 (x+)+ 形态，有 ReDoS 风险'
    try { new RegExp(p.match) } catch (e) { return '正则无法编译: ' + e.message }
  } else if (p.match.length > 512) return '匹配串超长(>512)'
  if (list.value.some((x, i) => i !== existingIdx && String(x.cve).toUpperCase() === p.cve.toUpperCase()))
    return 'CVE 编号重复: ' + p.cve
  return null
}

function applyEdit() {
  const p = {
    cve: form.cve.trim(), enabled: form.enabled, action: form.action,
    severity: form.severity, match: form.match
  }
  if (form.name.trim()) p.name = form.name.trim()
  if (form.methods.length) p.methods = [...form.methods]
  if (form.uri.trim()) p.uri = form.uri.trim()
  if (form.scope.length) p.scope = [...form.scope]
  const hc = textToHeaders(form.headersText)
  if (hc) p.headers = hc
  const err = validatePatch(p, editIdx.value)
  if (err) return ElMessage.error(err)
  if (editIdx.value >= 0) list.value.splice(editIdx.value, 1, p)
  else list.value.push(p)
  dirty.value = true
  editVisible.value = false
}

function del(i) { list.value.splice(i, 1); dirty.value = true }

function delSelected() {
  for (const r of selRows.value) {
    const i = list.value.indexOf(r)
    if (i >= 0) list.value.splice(i, 1)
  }
  selRows.value = []
  dirty.value = true
  ElMessage.success('已删除选中补丁，点「更多操作 → 下发保存」生效')
}

function setEnabled(v) {
  for (const r of selRows.value) r.enabled = v
  dirty.value = true
  ElMessage.success(`已${v ? '启用' : '停用'} ${selRows.value.length} 项，点「更多操作 → 下发保存」生效`)
}

async function onMore(cmd) {
  const { act, v } = cmd || {}
  if (act === 'mode') {
    if (mode.value !== v) { mode.value = v; load() }
    return
  }
  if (act === 'import' || cmd === 'import') return openImport()
  if (cmd === 'export') return exportJson()
  if (cmd === 'format') return (fmtVisible.value = true)
  if (cmd === 'save') return save()
  if (cmd === 'reload') return reload()
}

function openImport() { impText.value = ''; impMode.value = 'append'; impVisible.value = true }
function onFile(f) {
  const r = new FileReader()
  r.onload = () => { impText.value = String(r.result || '') }
  r.readAsText(f.raw)
}
function applyImport() {
  let arr
  try { arr = JSON.parse(impText.value) } catch { return ElMessage.error('JSON 解析失败') }
  if (!Array.isArray(arr)) return ElMessage.error('顶层必须是 JSON 数组')
  if (impMode.value === 'replace') {
    list.value = arr
  } else {
    const seen = new Map(list.value.map((p, i) => [String(p.cve || '').toUpperCase(), i]))
    for (const p of arr) {
      const k = String(p.cve || '').toUpperCase()
      if (seen.has(k)) list.value.splice(seen.get(k), 1, p)
      else { seen.set(k, list.value.length); list.value.push(p) }
    }
  }
  dirty.value = true
  impVisible.value = false
  ElMessage.success(`已导入 ${arr.length} 条，点「更多操作 → 下发保存」生效`)
}

function exportJson() {
  const blob = new Blob([JSON.stringify(list.value, null, 2)], { type: 'application/json' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = isRegex.value ? 'regex_patch.json' : 'cve_patch.json'
  a.click()
  URL.revokeObjectURL(a.href)
}

async function save() {
  const r = await (isRegex.value
    ? api.regexPatchSave(JSON.stringify(list.value))
    : api.cvePatchSave(JSON.stringify(list.value)))
  list.value = Array.isArray(r.patches) ? r.patches : list.value
  version.value = r.version || version.value
  dirty.value = false
  ElMessage.success('已下发并触发热加载，引擎 60s 内生效')
}
async function reload() {
  await (isRegex.value ? api.regexPatchReload() : api.cvePatchReload())
  ElMessage.success('已 bump 版本号，引擎将热加载')
}
</script>

<style scoped>
.vp-page { display: flex; flex-direction: column; gap: 10px; }
.toolbar { display: flex; justify-content: space-between; align-items: center; padding: 12px 14px; flex-wrap: wrap; gap: 10px; }
.toolbar .left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.toolbar .right { display: flex; align-items: center; gap: 8px; }
.url-kw { width: 220px; }
.more-ico { margin-left: 4px; }
.ver-tag { font-weight: 400; }
.regex-tip { font-size: 12px; color: #d48806; background: #fff7e8; border: 1px solid #ffe1a6; border-radius: 4px; padding: 6px 10px; }
.sel-bar { display: flex; align-items: center; gap: 8px; background: #e8f1ff; border: 1px solid #c6daff; border-radius: 3px; padding: 6px 12px; font-size: 13px; color: var(--text-soft); }
.sel-bar .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--cyan); }
.sel-bar b { color: var(--cyan); }
.clear-sel { margin-left: 4px; font-size: 12px; }
.tbl-card { padding: 0; overflow: hidden; }
.tbl { width: 100%; }
.mono { font-family: Consolas, Menlo, monospace; font-size: 12px; }
.cve { color: var(--cyan); font-weight: 600; }
.dim { font-size: 12px; color: var(--muted); }
.w180 { width: 180px; }
.wfull { width: 100%; }
.impbar { display: flex; gap: 12px; align-items: center; margin-bottom: 10px; }
.fmt p { font-size: 13px; line-height: 1.8; }
.fdoc { width: 100%; border-collapse: collapse; font-size: 12px; margin: 8px 0; }
.fdoc th, .fdoc td { border: 1px solid var(--line); padding: 5px 8px; text-align: left; color: var(--text-soft); }
</style>
