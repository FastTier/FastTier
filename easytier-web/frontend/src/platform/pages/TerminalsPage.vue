<script setup lang="ts">
import { ref, watch } from 'vue';
import Button from 'primevue/button';
import { api, type NodeInfo, type TerminalInfo } from '../api';
import { can, currentOrg, session } from '../session';
import { tr } from '../i18n';
import { formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const terminals = ref<TerminalInfo[]>([]);
const nodes = ref<NodeInfo[]>([]);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        terminals.value = (await api.terminals(org.id)).terminals;
        nodes.value = (await api.nodes(org.id)).nodes;
    } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

const nodeName = (id: string | null) => nodes.value.find(node => node.id === id)?.name ?? tr('common.none');
const mine = (terminal: TerminalInfo) => terminal.user_id === session.user?.id || can.network();

function remove(terminal: TerminalInfo) {
    confirmDelete(terminal.name, async () => {
        try { await api.deleteTerminal(currentOrg.value!.id, terminal.id); await load(); } catch (error) { notify.fail(error); }
    });
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('terminals.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card">
        <div v-if="!terminals.length" class="ft-empty">{{ tr('terminals.empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table">
            <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('terminals.protocol') }}</th><th>{{ tr('terminals.node') }}</th><th>{{ tr('common.status') }}</th><th>{{ tr('nodes.seen') }}</th><th /></tr></thead>
            <tbody><tr v-for="terminal in terminals" :key="terminal.id">
                <td><strong>{{ terminal.name }}</strong></td>
                <td><span class="ft-tag">{{ terminal.protocol }}</span></td>
                <td>{{ nodeName(terminal.node_id) }}</td>
                <td><span class="ft-tag" :class="terminal.status === 'active' ? 'ok' : 'warn'">{{ terminal.status }}</span></td>
                <td class="ft-muted">{{ formatTime(terminal.last_seen) }}</td>
                <td><Button v-if="mine(terminal)" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(terminal)" /></td>
            </tr></tbody>
        </table></div>
    </section>
</template>
