<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import { api, type AuditLog, type Member, type Network, type NodeInfo, type TerminalInfo, type TrafficPoint, type TrafficSeries } from '../api';
import { currentOrg, can } from '../session';
import { tr } from '../i18n';
import { formatBytes, formatTime, useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const networks = ref<Network[]>([]);
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const members = ref<Member[]>([]);
const logs = ref<AuditLog[]>([]);
const traffic = ref<TrafficSeries | null>(null);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        const [n, d, t, m, series] = await Promise.all([api.networks(org.id), api.nodes(org.id), api.terminals(org.id), api.members(org.id), api.traffic(org.id, 24)]);
        networks.value = n.networks; nodes.value = d.nodes; terminals.value = t.terminals; members.value = m.members; traffic.value = series;
        logs.value = can.audit() ? (await api.audit(org.id, 8)).logs : [];
    } catch (error) { notify.fail(error); }
}

watch(() => currentOrg.value?.id, load, { immediate: true });

const onlineNodes = computed(() => nodes.value.filter(node => node.online).length);
const onlineTerminals = computed(() => terminals.value.filter(terminal => terminal.status === 'active' && !!terminal.last_seen && Date.now() / 1000 - terminal.last_seen < 90).length);
const alerts = computed(() => [...nodes.value, ...terminals.value].filter(device => device.alerted).length);
const trafficTotal = computed(() => (traffic.value ? traffic.value.total.up_bytes + traffic.value.total.down_bytes : 0));
const trafficScale = computed(() => Math.max(1, ...(traffic.value?.series ?? []).map(point => point.up_bytes + point.down_bytes)));
const barHeight = (point: TrafficPoint, kind: 'up' | 'down') => Math.round(point[kind === 'up' ? 'up_bytes' : 'down_bytes'] / trafficScale.value * 100);
const busiest = computed(() => (traffic.value?.top.network ?? []).slice(0, 6).map(row => ({
    ...row,
    name: networks.value.find(network => network.id === row.id)?.name ?? row.id.slice(0, 8),
})));
const busiestMax = computed(() => Math.max(1, ...busiest.value.map(row => row.up_bytes + row.down_bytes)));
const warnings = computed(() => [
    ...nodes.value.filter(node => node.warnings.length).map(node => ({ name: node.name, warnings: node.warnings })),
    ...terminals.value.filter(terminal => terminal.warnings.length).map(terminal => ({ name: terminal.name, warnings: terminal.warnings })),
].slice(0, 5));
const warningText = (code: string) => code === 'disk_not_encrypted' ? tr('devices.warn_disk_not_encrypted') : tr('devices.warn_firewall_off');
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
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-terminals' })"><strong data-stat="terminals">{{ onlineTerminals }} / {{ terminals.length }}</strong><span>{{ tr('overview.terminals') }}</span></div>
            <div class="ft-card is-link ft-stat" @click="router.push({ name: 'p-members' })"><strong data-stat="members">{{ members.length }}</strong><span>{{ tr('overview.members') }}</span></div>
        </div>

        <section class="ft-card" data-testid="overview-traffic">
            <div class="ft-row" style="align-items: baseline; margin-bottom: 12px">
                <h2 style="margin: 0; flex: 1">{{ tr('overview.traffic') }}</h2>
                <small class="ft-muted">{{ tr('overview.window') }}</small>
            </div>
            <div class="ft-grid" style="grid-template-columns: repeat(3, minmax(0, 1fr))">
                <div class="ft-stat"><strong data-stat="traffic-up">{{ formatBytes(traffic?.total.up_bytes ?? 0) }}</strong><span>{{ tr('traffic.sent') }}</span></div>
                <div class="ft-stat"><strong data-stat="traffic-down">{{ formatBytes(traffic?.total.down_bytes ?? 0) }}</strong><span>{{ tr('traffic.received') }}</span></div>
                <div class="ft-stat"><strong data-stat="traffic-total">{{ formatBytes(trafficTotal) }}</strong><span>{{ tr('overview.total') }}</span></div>
            </div>
            <div v-if="traffic && trafficTotal > 0" style="display: flex; align-items: flex-end; gap: 3px; height: 90px; margin: 16px 0 6px">
                <div v-for="point in traffic.series" :key="point.hour" style="flex: 1; height: 100%; display: flex; align-items: flex-end; background: rgba(148, 163, 184, 0.14); border-radius: 3px 3px 0 0"
                    :title="`${formatTime(point.hour)} · ${formatBytes(point.up_bytes + point.down_bytes)}`">
                    <div style="width: 100%; display: flex; flex-direction: column; justify-content: flex-end; height: 100%">
                        <span :style="{ height: `${barHeight(point, 'up')}%`, background: 'var(--p-primary-color)', display: 'block' }" />
                        <span :style="{ height: `${barHeight(point, 'down')}%`, background: '#93c5fd', display: 'block' }" />
                    </div>
                </div>
            </div>
            <div v-if="busiest.length" class="ft-table-wrap" style="margin-top: 12px">
                <table class="ft-table">
                    <thead><tr><th>{{ tr('overview.busiest') }}</th><th>{{ tr('traffic.sent') }}</th><th>{{ tr('traffic.received') }}</th><th style="width: 38%" /></tr></thead>
                    <tbody><tr v-for="row in busiest" :key="row.id">
                        <td>{{ row.name }}</td>
                        <td>{{ formatBytes(row.up_bytes) }}</td>
                        <td>{{ formatBytes(row.down_bytes) }}</td>
                        <td><span :style="{ display: 'block', height: '6px', borderRadius: '3px', background: 'var(--p-primary-color)', width: `${Math.max(4, Math.round((row.up_bytes + row.down_bytes) / busiestMax * 100))}%` }" /></td>
                    </tr></tbody>
                </table>
            </div>
            <div v-else class="ft-empty">{{ tr('traffic.empty') }}</div>
        </section>

        <section class="ft-card" data-testid="overview-health">
            <h2>{{ tr('overview.health') }}</h2>
            <div class="ft-grid" style="grid-template-columns: repeat(3, minmax(0, 1fr))">
                <div class="ft-stat"><strong>{{ onlineNodes }} / {{ nodes.length }}</strong><span>{{ tr('overview.online_nodes') }}</span></div>
                <div class="ft-stat"><strong>{{ onlineTerminals }} / {{ terminals.length }}</strong><span>{{ tr('overview.online_terminals') }}</span></div>
                <div class="ft-stat"><strong data-stat="alerts">{{ alerts }}</strong><span>{{ tr('overview.alerts') }}</span></div>
            </div>
            <ul v-if="warnings.length" style="margin: 14px 0 0; padding-left: 18px">
                <li v-for="item in warnings" :key="item.name" style="margin-bottom: 6px">
                    <strong>{{ item.name }}</strong>
                    <span v-for="code in item.warnings" :key="code" class="ft-tag bad" style="margin-left: 6px">{{ warningText(code) }}</span>
                </li>
            </ul>
            <div v-else class="ft-muted" style="margin-top: 10px">{{ tr('overview.health_ok') }}</div>
        </section>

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
