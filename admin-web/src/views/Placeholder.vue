<template>
  <div class="mecha-panel ph">
    <el-empty :description="`${title} · 功能建设中`" :image-size="110">
      <template #image><el-icon :size="72" class="ph-ico"><Box /></el-icon></template>
      <span class="ph-tip">该模块规划中，当前版本暂未开放</span>
    </el-empty>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'

const route = useRoute()
const title = computed(() => String(route.meta.title || '功能'))
</script>

<style scoped>
.ph { min-height: 320px; display: flex; align-items: center; justify-content: center; }
.ph :deep(.el-empty) { padding: 48px 0; }
.ph-ico { color: var(--cyan); opacity: .35; }
.ph-tip { font-size: 12px; color: var(--text-soft); }
</style>
