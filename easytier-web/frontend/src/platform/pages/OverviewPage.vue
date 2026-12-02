<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import { api, type AuditLog, type Network, type NodeInfo, type TerminalInfo, type Member } from '../api';
import { currentOrg, can } from '../session';
import { tr } from '../i18n';
import { formatTime, useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const networks = ref<Network[]>([]);
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const members = ref<Member[]>([]);
const logs = ref<AuditLog[]>([]);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        const [n, d, t, m] = await Promise.all([api.networks(org.id), api.nodes(org.id), api.terminals(org.id), api.members(org.id)]);
        networks.value = n.networks; nodes.value = d.nodes; terminals.value = t.terminals; members.value = m.members;
        logs.value = can.audit() ? (await api.audit(org.id, 8)).logs : [];
    } catch (error) { notify.fail(error); }
}

watch(() => currentOrg.value?.id, load, { immediate: true });
const onlineNodes = computed(() => nodes.value.filter(node => node.online).length);
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('overview.title') }}<span v-if="currentOrg" class="ft-muted" style="font-weight: 400; font-size: 14px"> · {{ currentOrg.name }}</span></h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">
        <p>{{ tr('overview.welcome') }}</p>
        <Button :label="tr('orgs.create')" @click="router.push({ name: 'p-orgs' })" />
    </section>
    <template v-else>
        <div class="ft-grid">
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-networks' })"><strong data-stat="networks">{{ networks.length }}</strong><span>{{ tr('overview.networks') }}</span></div>
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-nodes' })"><strong data-stat="nodes">{{ onlineNodes }} / {{ nodes.length }}</strong><span>{{ tr('overview.nodes') }}</span></div>
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-terminals' })"><strong data-stat="terminals">{{ terminals.length }}</strong><span>{{ tr('overview.terminals') }}</span></div>
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-members' })"><strong data-stat="members">{{ members.length }}</strong><span>{{ tr('overview.members') }}</span></div>
        </div>
        <section v-if="logs.length" class="ft-card">
            <h2>{{ tr('overview.recent') }}</h2>
            <div class="ft-table-wrap">
                <table class="ft-table">
                    <tbody>
                        <tr v-for="log in logs" :key="log.id">
                            <td class="ft-mono">{{ log.action }}</td>
                            <td class="ft-muted">{{ log.target_kind }}</td>
                            <td class="ft-muted">{{ formatTime(log.created_at) }}</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>
    </template>
</template>
