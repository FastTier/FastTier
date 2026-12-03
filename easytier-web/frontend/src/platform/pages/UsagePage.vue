<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import ProgressBar from 'primevue/progressbar';
import Select from 'primevue/select';
import { api, type LimitPolicy, type Member, type Network, type NodeInfo, type OnExceed, type ResetCycle, type TerminalInfo, type TrafficPoint, type TrafficSeries, type UsageTotal } from '../api';
import { can, currentOrg } from '../session';
import { tr, type MessageKey } from '../i18n';
import { formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const policies = ref<LimitPolicy[]>([]);
const totals = ref<UsageTotal[]>([]);
const networks = ref<Network[]>([]);
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const members = ref<Member[]>([]);
const dialog = ref(false);
const trafficHours = ref(24);
const traffic = ref<TrafficSeries | null>(null);

const kinds = ['org', 'network', 'node', 'terminal', 'user'];
const cycles = ['never', 'daily', 'weekly', 'monthly'];
const form = ref({
    scope_kind: 'org', scope_id: '' as string, gb: null as number | null, up: null as number | null, down: null as number | null,
    cycle: 'monthly', weekday: 0, day: 1, exceed: 'block', rate: 1,
});

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        const [l, u, n, d, t, m] = await Promise.all([api.limits(org.id), api.usage(org.id), api.networks(org.id), api.nodes(org.id), api.terminals(org.id), api.members(org.id)]);
        policies.value = l.policies; totals.value = u.totals; networks.value = n.networks; nodes.value = d.nodes; terminals.value = t.terminals; members.value = m.members;
    } catch (error) { notify.fail(error); }
    await loadTraffic();
}
watch(() => currentOrg.value?.id, load, { immediate: true });

async function loadTraffic() {
    const org = currentOrg.value;
    if (!org) return;
    try { traffic.value = await api.traffic(org.id, trafficHours.value); } catch (error) { notify.fail(error); }
}
watch(trafficHours, loadTraffic);

const targets = computed<{ id: string; name: string }[]>(() => {
    switch (form.value.scope_kind) {
        case 'network': return networks.value.map(x => ({ id: x.id, name: x.name }));
        case 'node': return nodes.value.map(x => ({ id: x.id, name: x.name }));
        case 'terminal': return terminals.value.map(x => ({ id: x.id, name: x.name }));
        case 'user': return members.value.map(x => ({ id: x.id, name: x.display_name || x.email || x.id }));
        default: return [];
    }
});

function nameOf(kind: string, id: string): string {
    if (kind === 'org') return currentOrg.value?.name ?? id;
    const list = { network: networks.value, node: nodes.value, terminal: terminals.value }[kind] as { id: string; name: string }[] | undefined;
    if (list) return list.find(x => x.id === id)?.name ?? id.slice(0, 8);
    return members.value.find(x => x.id === id)?.display_name ?? id.slice(0, 8);
}

const GB = 1_000_000_000;
const MBIT = 125_000;

function bytes(n: number): string {
    if (n >= GB) return `${(n / GB).toFixed(2)} GB`;
    if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
    if (n >= 1000) return `${(n / 1000).toFixed(1)} kB`;
    return `${n} B`;
}
const rate = (bps: number | null) => bps === null ? '—' : `${(bps / MBIT).toFixed(bps % MBIT === 0 ? 0 : 2)} Mbit/s`;
const percent = (policy: LimitPolicy) => policy.traffic_bytes ? Math.min(100, Math.round(policy.used_bytes / policy.traffic_bytes * 100)) : 0;

const trafficPeak = computed<TrafficPoint | null>(() => {
    let peak: TrafficPoint | null = null;
    for (const point of traffic.value?.series ?? []) {
        if (peak === null || point.up_bytes + point.down_bytes > peak.up_bytes + peak.down_bytes) peak = point;
    }
    return peak && peak.up_bytes + peak.down_bytes > 0 ? peak : null;
});
const trafficScale = computed(() => Math.max(1, ...(traffic.value?.series ?? []).map(point => point.up_bytes + point.down_bytes)));
const barHeight = (point: TrafficPoint) => Math.max(2, Math.round((point.up_bytes + point.down_bytes) / trafficScale.value * 100));
const trafficRanges = computed(() => [6, 24, 72, 168].map(hours => ({ value: hours, label: tr('traffic.last', { hours }) })));

function cycleOf(): ResetCycle {
    const f = form.value;
    if (f.cycle === 'weekly') return { kind: 'weekly', weekday: f.weekday };
    if (f.cycle === 'monthly') return { kind: 'monthly', day: f.day };
    return { kind: f.cycle as 'never' | 'daily' };
}

async function save() {
    const f = form.value;
    const exceed: OnExceed = f.exceed === 'throttle' ? { kind: 'throttle', rate_bps: Math.max(1, Math.round(f.rate * MBIT)) } : { kind: 'block' };
    try {
        await api.saveLimit(currentOrg.value!.id, {
            scope_kind: f.scope_kind,
            scope_id: f.scope_kind === 'org' ? undefined : f.scope_id,
            traffic_bytes: f.gb === null ? null : Math.round(f.gb * GB),
            bandwidth_up_bps: f.up === null ? null : Math.round(f.up * MBIT),
            bandwidth_down_bps: f.down === null ? null : Math.round(f.down * MBIT),
            cycle: cycleOf(),
            on_exceed: exceed,
        });
        dialog.value = false;
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

function remove(policy: LimitPolicy) {
    confirmDelete(nameOf(policy.scope_kind, policy.scope_id), async () => {
        try { await api.deleteLimit(currentOrg.value!.id, policy.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const canSave = computed(() => {
    const f = form.value;
    return (f.gb !== null || f.up !== null || f.down !== null) && (f.scope_kind === 'org' || f.scope_id !== '');
});
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('usage.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        <Button v-if="can.manage() && currentOrg" icon="pi pi-plus" :label="tr('usage.new')" data-testid="new-limit" @click="dialog = true" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <template v-else>
        <section class="ft-card" data-testid="traffic">
            <div class="ft-row" style="justify-content: space-between; align-items: center">
                <h2 style="margin: 0">{{ tr('traffic.title') }}</h2>
                <Select v-model="trafficHours" :options="trafficRanges" option-label="label" option-value="value" style="width: 160px" data-testid="traffic-hours" />
            </div>
            <template v-if="traffic">
                <div class="ft-row" style="gap: 28px; margin-top: 12px; align-items: flex-end">
                    <div><small class="ft-muted">{{ tr('traffic.sent') }}</small><div data-testid="traffic-up" style="font-size: 22px; font-weight: 600">{{ bytes(traffic.total.up_bytes) }}</div></div>
                    <div><small class="ft-muted">{{ tr('traffic.received') }}</small><div data-testid="traffic-down" style="font-size: 22px; font-weight: 600">{{ bytes(traffic.total.down_bytes) }}</div></div>
                    <div v-if="trafficPeak"><small class="ft-muted">{{ tr('traffic.peak') }}</small><div>{{ formatTime(trafficPeak.hour) }} · {{ bytes(trafficPeak.up_bytes + trafficPeak.down_bytes) }}</div></div>
                </div>
                <div v-if="traffic.total.up_bytes + traffic.total.down_bytes === 0" class="ft-empty">{{ tr('traffic.empty') }}</div>
                <div v-else class="ft-traffic" data-testid="traffic-bars">
                    <div v-for="point in traffic.series" :key="point.hour" class="ft-traffic-bar" :style="{ height: barHeight(point) + '%' }"
                        :title="`${formatTime(point.hour)} · ${bytes(point.up_bytes + point.down_bytes)}`" />
                </div>
                <template v-if="traffic.top.network.length">
                    <h3 style="margin: 16px 0 8px">{{ tr('traffic.networks') }}</h3>
                    <div class="ft-table-wrap"><table class="ft-table">
                        <thead><tr><th>{{ tr('usage.scope') }}</th><th>{{ tr('traffic.sent') }}</th><th>{{ tr('traffic.received') }}</th></tr></thead>
                        <tbody><tr v-for="row in traffic.top.network" :key="row.id">
                            <td>{{ nameOf('network', row.id) }}</td><td>{{ bytes(row.up_bytes) }}</td><td>{{ bytes(row.down_bytes) }}</td>
                        </tr></tbody>
                    </table></div>
                </template>
                <template v-if="traffic.top.node.length">
                    <h3 style="margin: 16px 0 8px">{{ tr('traffic.nodes') }}</h3>
                    <div class="ft-table-wrap"><table class="ft-table">
                        <thead><tr><th>{{ tr('usage.scope') }}</th><th>{{ tr('traffic.sent') }}</th><th>{{ tr('traffic.received') }}</th></tr></thead>
                        <tbody><tr v-for="row in traffic.top.node" :key="row.id">
                            <td>{{ nameOf('node', row.id) }}</td><td>{{ bytes(row.up_bytes) }}</td><td>{{ bytes(row.down_bytes) }}</td>
                        </tr></tbody>
                    </table></div>
                </template>
            </template>
        </section>

        <section class="ft-card">
            <h2>{{ tr('usage.policies') }}</h2>
            <div v-if="!policies.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('usage.scope') }}</th><th>{{ tr('usage.used') }}</th><th>{{ tr('usage.up') }}</th><th>{{ tr('usage.down') }}</th><th>{{ tr('usage.on_exceed') }}</th><th>{{ tr('usage.period') }}</th><th /></tr></thead>
                <tbody><tr v-for="policy in policies" :key="policy.id" :data-policy="policy.scope_kind">
                    <td><span class="ft-tag">{{ tr(`usage.scope_${policy.scope_kind}` as MessageKey) }}</span> {{ nameOf(policy.scope_kind, policy.scope_id) }}</td>
                    <td style="min-width: 180px">
                        <template v-if="policy.traffic_bytes !== null">
                            <ProgressBar :value="percent(policy)" :show-value="false" style="height: 6px" />
                            <small class="ft-muted">{{ bytes(policy.used_bytes) }} / {{ bytes(policy.traffic_bytes) }}</small>
                        </template>
                        <span v-else class="ft-muted">{{ tr('usage.unlimited') }}</span>
                    </td>
                    <td>{{ rate(policy.bandwidth_up_bps) }}</td>
                    <td>{{ rate(policy.bandwidth_down_bps) }}</td>
                    <td>
                        <span v-if="policy.traffic_bytes === null" class="ft-muted">—</span>
                        <span v-else-if="policy.on_exceed.kind === 'block'" class="ft-tag bad">{{ tr('usage.block') }}</span>
                        <span v-else class="ft-tag warn">{{ tr('usage.throttle') }} {{ rate(policy.on_exceed.rate_bps) }}</span>
                    </td>
                    <td class="ft-muted">{{ tr(`usage.cycle_${policy.cycle.kind}` as MessageKey) }}<span v-if="policy.period.end"> · {{ formatTime(policy.period.end) }}</span></td>
                    <td><Button v-if="can.manage()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(policy)" /></td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card">
            <h2>{{ tr('usage.totals') }}</h2>
            <div v-if="!totals.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('usage.scope') }}</th><th>{{ tr('usage.sent') }}</th><th>{{ tr('usage.received') }}</th><th>{{ tr('nodes.seen') }}</th></tr></thead>
                <tbody><tr v-for="row in totals" :key="`${row.scope_kind}:${row.scope_id}`">
                    <td><span class="ft-tag">{{ tr(`usage.scope_${row.scope_kind}` as MessageKey) }}</span> {{ nameOf(row.scope_kind, row.scope_id) }}</td>
                    <td>{{ bytes(row.up_bytes) }}</td><td>{{ bytes(row.down_bytes) }}</td>
                    <td class="ft-muted">{{ formatTime(row.updated_at) }}</td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog v-model:visible="dialog" modal :header="tr('usage.new')" style="width: 460px">
        <form class="ft-form" @submit.prevent="save">
            <div class="ft-field"><label>{{ tr('usage.scope') }}</label>
                <Select v-model="form.scope_kind" :options="kinds" fluid @change="form.scope_id = ''">
                    <template #value="{ value }">{{ tr(`usage.scope_${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`usage.scope_${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div v-if="form.scope_kind !== 'org'" class="ft-field"><label>{{ tr('usage.target') }}</label>
                <Select v-model="form.scope_id" :options="targets" option-label="name" option-value="id" fluid />
            </div>
            <div class="ft-field"><label>{{ tr('usage.traffic') }}</label><InputNumber v-model="form.gb" :min="0" :max-fraction-digits="3" fluid /></div>
            <div class="ft-row">
                <div class="ft-field" style="flex: 1"><label>{{ tr('usage.up') }}</label><InputNumber v-model="form.up" :min="0" :max-fraction-digits="2" fluid /></div>
                <div class="ft-field" style="flex: 1"><label>{{ tr('usage.down') }}</label><InputNumber v-model="form.down" :min="0" :max-fraction-digits="2" fluid /></div>
            </div>
            <div class="ft-field"><label>{{ tr('usage.cycle') }}</label>
                <Select v-model="form.cycle" :options="cycles" fluid>
                    <template #value="{ value }">{{ tr(`usage.cycle_${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`usage.cycle_${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div v-if="form.cycle === 'weekly'" class="ft-field"><label>{{ tr('usage.weekday') }}</label><InputNumber v-model="form.weekday" :min="0" :max="6" fluid /></div>
            <div v-if="form.cycle === 'monthly'" class="ft-field"><label>{{ tr('usage.day') }}</label><InputNumber v-model="form.day" :min="1" :max="31" fluid /></div>
            <div class="ft-field"><label>{{ tr('usage.on_exceed') }}</label>
                <Select v-model="form.exceed" :options="['block', 'throttle']" fluid>
                    <template #value="{ value }">{{ tr(`usage.${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`usage.${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div v-if="form.exceed === 'throttle'" class="ft-field"><label>{{ tr('usage.rate') }}</label><InputNumber v-model="form.rate" :min="0.01" :max-fraction-digits="2" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="dialog = false" />
                <Button type="submit" :label="tr('common.save')" :disabled="!canSave" />
            </div>
        </form>
    </Dialog>
</template>

<style scoped>
.ft-traffic { display: flex; align-items: flex-end; gap: 2px; height: 72px; margin: 14px 0 4px; }
.ft-traffic-bar { flex: 1; min-height: 2px; background: var(--p-primary-color); opacity: .75; border-radius: 2px 2px 0 0; }
.ft-traffic-bar:hover { opacity: 1; }
</style>
