<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import { api, type AuditLog, type Member, type Network, type NodeInfo, type TerminalInfo, type TrafficPoint, type TrafficSeries } from '../api';
import { currentOrg, can } from '../session';
import { errorText, locale, tr } from '../i18n';
import { formatBytes, formatTime, useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const networks = ref<Network[]>([]);
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const members = ref<Member[]>([]);
const logs = ref<AuditLog[]>([]);
const traffic = ref<TrafficSeries | null>(null);
const loading = ref(false);
const loadError = ref('');
let loadVersion = 0;

async function load() {
    const version = ++loadVersion;
    const org = currentOrg.value;
    if (!org) return;
    loading.value = true;
    loadError.value = '';
    logs.value = [];
    try {
        const [n, d, t, m, series] = await Promise.all([api.networks(org.id), api.nodes(org.id), api.terminals(org.id), api.members(org.id), api.traffic(org.id, 24)]);
        if (version !== loadVersion) return;
        networks.value = n.networks;
        nodes.value = d.nodes;
        terminals.value = t.terminals;
        members.value = m.members;
        traffic.value = series;
    } catch (error) {
        if (version === loadVersion) loadError.value = errorText(error);
        return;
    } finally {
        if (version === loadVersion) loading.value = false;
    }
    if (!can.audit()) return;
    try {
        const result = await api.audit(org.id, 8);
        if (version === loadVersion && can.audit()) logs.value = result.logs;
    } catch (error) {
        if (version === loadVersion) notify.fail(error);
    }
}

watch(() => currentOrg.value?.id, load, { immediate: true });

const copy = computed(() => locale.value === 'zh' ? {
    setup: '开始接入',
    setupHint: '组织尚未接入网络或设备。通过下方入口开始接入。',
    noHealth: '暂无设备健康上报。',
    noAlerts: '已上报的健康数据中未发现告警。',
} : {
    setup: 'Get connected',
    setupHint: 'This organisation has no networks or devices yet. Use the links below to get started.',
    noHealth: 'No device health data has been reported yet.',
    noAlerts: 'No alerts were found in reported health data.',
});
const setupLinks = [
    { route: 'p-networks', label: 'nav.networks', icon: 'pi-sitemap' },
    { route: 'p-nodes', label: 'nav.nodes', icon: 'pi-server' },
    { route: 'p-terminals', label: 'nav.terminals', icon: 'pi-desktop' },
] as const;
const devices = computed(() => [...nodes.value, ...terminals.value]);
const needsSetup = computed(() => !networks.value.length && !devices.value.length && trafficTotal.value === 0);
const hasHealthReports = computed(() => devices.value.some(({ health }) =>
    typeof health?.disk_encrypted === 'boolean' || typeof health?.firewall === 'boolean',
));
const onlineRatio = (online: number, total: number) => total ? `${online} / ${total}` : '—';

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
    ...nodes.value.filter(node => node.warnings.length).map(node => ({ id: `node:${node.id}`, name: node.name, warnings: node.warnings })),
    ...terminals.value.filter(terminal => terminal.warnings.length).map(terminal => ({ id: `terminal:${terminal.id}`, name: terminal.name, warnings: terminal.warnings })),
].slice(0, 5));
const warningText = (code: string) => code === 'disk_not_encrypted' ? tr('devices.warn_disk_not_encrypted') : tr('devices.warn_firewall_off');
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('overview.title') }}<span v-if="currentOrg" class="overview-org ft-muted"> · {{ currentOrg.name }}</span></h1>
        <Button v-if="currentOrg" icon="pi pi-refresh" text rounded :disabled="loading" :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">
        <p>{{ tr('overview.welcome') }}</p>
        <Button :label="tr('orgs.create')" @click="router.push({ name: 'p-orgs' })" />
    </section>
    <div v-else-if="loading" class="ft-card ft-empty" role="status">{{ tr('common.loading') }}</div>
    <div v-else-if="loadError" class="ft-card ft-empty" role="alert">{{ loadError }}</div>
    <div v-else class="overview">
        <section v-if="needsSetup" class="ft-card overview-setup">
            <h2>{{ copy.setup }}</h2>
            <p class="ft-muted">{{ copy.setupHint }}</p>
            <nav class="overview-setup-links" :aria-label="copy.setup">
                <RouterLink v-for="link in setupLinks" :key="link.route" :to="{ name: link.route }">
                    <i class="pi" :class="link.icon" aria-hidden="true" />
                    {{ tr(link.label) }}
                </RouterLink>
            </nav>
        </section>
        <template v-else>
            <div class="overview-stats">
                <RouterLink class="ft-card is-link ft-stat" :to="{ name: 'p-networks' }"><strong data-stat="networks">{{ networks.length }}</strong><span>{{ tr('overview.networks') }}</span></RouterLink>
                <RouterLink class="ft-card is-link ft-stat" :to="{ name: 'p-nodes' }"><strong data-stat="nodes">{{ onlineRatio(onlineNodes, nodes.length) }}</strong><span>{{ tr('overview.nodes') }}</span></RouterLink>
                <RouterLink class="ft-card is-link ft-stat" :to="{ name: 'p-terminals' }"><strong data-stat="terminals">{{ onlineRatio(onlineTerminals, terminals.length) }}</strong><span>{{ tr('overview.terminals') }}</span></RouterLink>
                <RouterLink class="ft-card is-link ft-stat" :to="{ name: 'p-members' }"><strong data-stat="members">{{ members.length }}</strong><span>{{ tr('overview.members') }}</span></RouterLink>
            </div>

            <section class="ft-card" data-testid="overview-traffic">
                <div class="overview-panel-head">
                    <h2>{{ tr('overview.traffic') }}</h2>
                    <small class="ft-muted">{{ tr('overview.window') }}</small>
                </div>
                <div class="overview-metrics">
                    <div class="ft-stat"><strong data-stat="traffic-up">{{ formatBytes(traffic?.total.up_bytes ?? 0) }}</strong><span>{{ tr('traffic.sent') }}</span></div>
                    <div class="ft-stat"><strong data-stat="traffic-down">{{ formatBytes(traffic?.total.down_bytes ?? 0) }}</strong><span>{{ tr('traffic.received') }}</span></div>
                    <div class="ft-stat"><strong data-stat="traffic-total">{{ formatBytes(trafficTotal) }}</strong><span>{{ tr('overview.total') }}</span></div>
                </div>
                <div v-if="traffic && trafficTotal > 0" class="overview-chart">
                    <div v-for="point in traffic.series" :key="point.hour" class="overview-bar"
                        :title="`${formatTime(point.hour)} · ${formatBytes(point.up_bytes + point.down_bytes)}`">
                        <span :style="{ height: `${barHeight(point, 'up')}%` }" />
                        <span :style="{ height: `${barHeight(point, 'down')}%` }" />
                    </div>
                </div>
                <div v-if="busiest.length" class="ft-table-wrap overview-detail">
                    <table class="ft-table">
                        <thead><tr><th>{{ tr('overview.busiest') }}</th><th>{{ tr('traffic.sent') }}</th><th>{{ tr('traffic.received') }}</th><th class="overview-share" /></tr></thead>
                        <tbody><tr v-for="row in busiest" :key="row.id">
                            <td>{{ row.name }}</td>
                            <td>{{ formatBytes(row.up_bytes) }}</td>
                            <td>{{ formatBytes(row.down_bytes) }}</td>
                            <td class="overview-share"><span :style="{ width: `${Math.round((row.up_bytes + row.down_bytes) / busiestMax * 100)}%` }" /></td>
                        </tr></tbody>
                    </table>
                </div>
                <p v-else class="ft-muted overview-detail">{{ tr('traffic.empty') }}</p>
            </section>

            <section class="ft-card" data-testid="overview-health">
                <h2>{{ tr('overview.health') }}</h2>
                <div class="overview-metrics">
                    <div class="ft-stat"><strong>{{ onlineRatio(onlineNodes, nodes.length) }}</strong><span>{{ tr('overview.online_nodes') }}</span></div>
                    <div class="ft-stat"><strong>{{ onlineRatio(onlineTerminals, terminals.length) }}</strong><span>{{ tr('overview.online_terminals') }}</span></div>
                    <div class="ft-stat"><strong data-stat="alerts">{{ hasHealthReports || alerts ? alerts : '—' }}</strong><span>{{ tr('overview.alerts') }}</span></div>
                </div>
                <ul v-if="warnings.length" class="overview-detail overview-warnings">
                    <li v-for="item in warnings" :key="item.id">
                        <strong>{{ item.name }}</strong>
                        <span v-for="code in item.warnings" :key="code" class="ft-tag bad">{{ warningText(code) }}</span>
                    </li>
                </ul>
                <p v-else-if="!hasHealthReports" class="ft-muted overview-detail">{{ copy.noHealth }}</p>
                <p v-else-if="!alerts" class="ft-muted overview-detail">{{ copy.noAlerts }}</p>
            </section>
        </template>

        <section v-if="logs.length && can.audit()" class="ft-card overview-recent">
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
    </div>
</template>

<style scoped>
.overview-org { font-size: 14px; font-weight: 400; overflow-wrap: anywhere; }
.overview {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-items: start;
    gap: 16px;
}
.overview > .ft-card { min-width: 0; margin: 0; padding: 16px; }
.overview-stats, .overview-setup, .overview-recent { grid-column: 1 / -1; }
.overview-stats, .overview-metrics, .overview-setup-links { display: grid; gap: 12px; }
.overview-stats { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.overview-stats > a {
    min-width: 0;
    margin: 0;
    padding: 12px 16px;
    color: inherit;
    text-decoration: none;
}
.overview .ft-stat strong { font-size: 20px; font-variant-numeric: tabular-nums; }
.overview-metrics { grid-template-columns: repeat(auto-fit, minmax(min(100%, 80px), 1fr)); }
.overview-panel-head { display: flex; align-items: baseline; flex-wrap: wrap; gap: 4px 12px; margin-bottom: 12px; }
.overview-panel-head h2 { flex: 1 0 auto; margin: 0; }
.overview-chart { display: flex; gap: 3px; height: 64px; margin-top: 12px; }
.overview-bar {
    display: flex;
    flex: 1;
    flex-direction: column;
    justify-content: flex-end;
    background: var(--ft-muted);
    border-radius: 4px 4px 0 0;
    overflow: hidden;
}
.overview-bar span:first-child, .overview-share span { background: var(--ft-primary); }
.overview-bar span:last-child { background: color-mix(in srgb, var(--ft-primary) 45%, var(--ft-surface)); }
.overview-share { width: 24%; }
.overview-share span { display: block; height: 4px; border-radius: 4px; }
.overview-detail { margin: 12px 0 0; }
.overview-warnings { display: grid; gap: 8px; padding: 0; list-style: none; }
.overview-warnings strong { margin-inline-end: 8px; }
.overview-setup p { margin: 0 0 16px; }
.overview-setup-links { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.overview-setup-links a {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px;
    border: 1px solid var(--ft-border);
    border-radius: 8px;
    color: var(--ft-primary);
    text-decoration: none;
}
.overview-setup-links a:hover { background: var(--ft-muted); }
@media (min-width: 1160px) {
    .overview { grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); }
}
@media (max-width: 680px) {
    .overview-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .overview-setup-links { grid-template-columns: 1fr; }
    .overview-share { display: none; }
}
</style>
