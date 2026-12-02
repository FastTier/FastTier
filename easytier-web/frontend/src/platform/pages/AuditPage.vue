<script setup lang="ts">
import { ref, watch } from 'vue';
import Button from 'primevue/button';
import { api, type AuditLog } from '../api';
import { currentOrg } from '../session';
import { tr } from '../i18n';
import { formatTime, useNotify } from '../use';

const notify = useNotify();
const logs = ref<AuditLog[]>([]);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try { logs.value = (await api.audit(org.id, 200)).logs; } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('audit.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section class="ft-card">
        <div v-if="!logs.length" class="ft-empty">{{ tr('common.empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table">
            <thead><tr><th>{{ tr('common.time') }}</th><th>{{ tr('audit.action') }}</th><th>{{ tr('audit.target') }}</th><th>{{ tr('audit.detail') }}</th></tr></thead>
            <tbody><tr v-for="log in logs" :key="log.id">
                <td class="ft-muted" style="white-space: nowrap">{{ formatTime(log.created_at) }}</td>
                <td class="ft-mono">{{ log.action }}</td>
                <td>{{ log.target_kind }} <span class="ft-muted ft-mono">{{ log.target_id.slice(0, 8) }}</span></td>
                <td class="ft-mono ft-muted">{{ Object.keys(log.detail).length ? JSON.stringify(log.detail) : '' }}</td>
            </tr></tbody>
        </table></div>
    </section>
</template>
