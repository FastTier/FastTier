<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Dialog from 'primevue/dialog';
import DirectoryBrowse from './DirectoryBrowse.vue';
import type { LanAsset } from '../api';
import { useConfirmDelete } from '../use';
import InputText from 'primevue/inputtext';
import Button from 'primevue/button';
import Select from 'primevue/select';
import { api, type Network, type NodeInfo, type TerminalInfo } from '../api';
import { tr } from '../i18n';
import { can, currentOrg } from '../session';
import { formatTime, useNotify } from '../use';

const displayName = (items: { id: string; name: string }[], id: string) => items.find(item => item.id === id)?.name ?? id;
const route = useRoute();
const notify = useNotify();
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const networks = ref<Network[]>([]);
const filter = ref('');
const loading = ref(false);
const failed = ref(false);
const assets = ref<LanAsset[]>([]);
const router = useRouter();
const confirmDelete = useConfirmDelete();
const showForm = ref(false);
const busy = ref(false);
const blank = () => ({ name: '', address: '', network_id: '', gateway_id: '', mac: '' });
const draft = ref(blank());
const formNetworks = ref<Network[]>([]);
const gateways = computed(() => formNetworks.value.find(n => n.id === draft.value.network_id)?.members?.filter(m => m.kind === 'node') ?? []);
watch(() => draft.value.network_id, () => { draft.value.gateway_id = ''; });
async function openForm() {
    const org = currentOrg.value?.id;
    if (!org) return;
    busy.value = true;
    try {
        const { networks: list } = await api.networks(org);
        const details = await Promise.all(list.map(n => api.network(org, n.id)));
        if (currentOrg.value?.id !== org) return;
        formNetworks.value = details;
        draft.value = blank();
        showForm.value = true;
    } catch (e) { notify.fail(e); } finally { busy.value = false; }
}
async function register() {
    const org = currentOrg.value?.id;
    if (!org || busy.value) return;
    busy.value = true;
    try {
        const asset = await api.registerAsset(org, { ...draft.value, mac: draft.value.mac.trim() || null });
        if (currentOrg.value?.id !== org) return;
        assets.value.push(asset);
        showForm.value = false;
        await router.push({ name: 'p-device', params: { kind: 'lan', deviceId: asset.id } });
    } catch (e) { notify.fail(e); } finally { busy.value = false; }
}
function removeAsset(asset: LanAsset) {
    confirmDelete(asset.name, async () => {
        if (currentOrg.value?.id !== asset.org_id) return;
        try {
            await api.deleteAsset(asset.org_id, asset.id);
            if (currentOrg.value?.id !== asset.org_id) return;
            assets.value = assets.value.filter(a => a.id !== asset.id);
            await router.push({ name: 'p-devices' });
        } catch (e) { notify.fail(e); }
    });
}
const kindLabel = (kind: string) => tr(kind === 'lan' ? 'devices.lan' : kind === 'node' ? 'devices.managed_host' : 'devices.access_terminal');
const devices = computed(() => [
    ...assets.value.map(asset => ({ ...asset, kind: 'lan' as const, protocol: 'LAN', status: 'registered', online: null, last_seen: null })),
    ...nodes.value.map(node => ({ ...node, kind: 'node' as const, protocol: 'EasyTier' })),
    ...terminals.value.map(terminal => ({ ...terminal, kind: 'terminal' as const, online: null })),
]);
const deviceKind = ref<'all' | 'node' | 'terminal' | 'lan'>('all');
const refreshVersion = ref(0);
const kindOptions = computed(() => [
    { value: 'all', label: tr('nav.devices') },
    { value: 'lan', label: tr('devices.lan') },
    { value: 'node', label: tr('devices.managed_host') },
    { value: 'terminal', label: tr('devices.access_terminal') },
]);
const visible = computed(() => {
    const name = filter.value.trim().toLowerCase();
    return devices.value.filter(device => (deviceKind.value === 'all' || device.kind === deviceKind.value)
        && device.name.toLowerCase().includes(name));
});
const selected = computed(() => devices.value.find(device => device.kind === route.params.kind && device.id === route.params.deviceId));
const accessGateway = computed(() => {
    const device = selected.value;
    return device?.kind === 'terminal' ? nodes.value.find(node => node.id === device.node_id) : undefined;
});
const memberships = computed(() => {
    const device = selected.value;
    if (!device) return [];
    return networks.value.flatMap(network => {
        const member = network.members?.find(member => member.id === device.id && member.kind === device.kind);
        return member ? [{ network, member }] : [];
    });
});

watch([() => currentOrg.value?.id, refreshVersion], async ([org], _, onCleanup) => {
    let current = true;
    onCleanup(() => { current = false; });
    showForm.value = false;
    assets.value = [];
    nodes.value = [];
    terminals.value = [];
    networks.value = [];
    failed.value = false;
    loading.value = !!org;
    if (!org) return;
    try {
        const [hosts, endpoints, inventory] = await Promise.all([api.nodes(org), api.terminals(org), api.lanAssets(org)]);
        if (!current) return;
        assets.value = inventory.assets;
        nodes.value = hosts.nodes;
        terminals.value = endpoints.terminals;
    } catch (error) {
        if (current) { failed.value = true; notify.fail(error); }
    } finally {
        if (current) loading.value = false;
    }
}, { immediate: true });

const membershipsLoading = ref(false);
const membershipsFailed = ref(false);
watch([() => currentOrg.value?.id, () => selected.value?.id], async ([org, device], _, onCleanup) => {
    let current = true;
    onCleanup(() => { current = false; });
    networks.value = [];
    membershipsLoading.value = !!org && !!device;
    membershipsFailed.value = false;
    if (!org || !device) return;
    try {
        const { networks: list } = await api.networks(org);
        if (!current) return;
        const details = await Promise.all(list.map(network => api.network(org, network.id)));
        if (current) networks.value = details;
    } catch (error) {
        if (current) { membershipsFailed.value = true; notify.fail(error); }
    } finally {
        if (current) membershipsLoading.value = false;
    }
}, { immediate: true });
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('nav.devices') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" :disabled="!currentOrg || loading" @click="refreshVersion++" />
        <div class="ft-row">
            <RouterLink :to="{ name: 'p-nodes' }">{{ tr('devices.managed_hosts') }}</RouterLink>
            <RouterLink :to="{ name: 'p-terminals' }">{{ tr('devices.access_terminals') }}</RouterLink>
        </div>
    </div>
    <section v-if="!currentOrg || loading || failed" class="ft-card ft-empty" role="status">
        {{ tr(!currentOrg ? 'common.no_org' : loading ? 'devices.loading' : 'devices.load_failed') }}
    </section>
    <section v-else-if="route.params.deviceId" class="ft-card">
        <RouterLink :to="{ name: 'p-devices' }">{{ tr('nav.devices') }}</RouterLink>
        <template v-if="selected?.kind === 'lan'">
            <h2>{{ selected.name }}</h2>
            <p>{{ tr('devices.lan') }} · {{ tr('devices.registered') }}</p>
            <dl>
                <dt>{{ tr('devices.address') }}</dt><dd>{{ selected.address }}</dd>
                <dt>MAC</dt><dd>{{ selected.mac || tr('common.none') }}</dd>
                <dt>{{ tr('nav.networks') }}</dt><dd><RouterLink :to="{ name: 'p-network', params: { id: selected.network_id } }">{{ displayName(networks, selected.network_id) }}</RouterLink></dd>
                <dt>{{ tr('devices.gateway') }}</dt><dd><RouterLink :to="{ name: 'p-device', params: { kind: 'node', deviceId: selected.gateway_id } }">{{ displayName(nodes, selected.gateway_id) }}</RouterLink></dd>
            </dl>
            <Button v-if="can.network()" :label="tr('common.delete')" severity="danger" outlined @click="removeAsset(selected)" />
        </template>
        <template v-else-if="selected">
            <h2>{{ selected.name }}</h2>
            <p>{{ tr(selected.kind === 'node' ? 'devices.managed_host' : 'devices.access_terminal') }} · {{ selected.protocol }}</p>
            <dl>
                <dt>{{ tr('nodes.seen') }}</dt><dd>{{ selected.last_seen ? formatTime(selected.last_seen) : tr('common.none') }}</dd>
                <template v-if="selected.kind === 'node'">
                    <dt>{{ tr('nodes.os') }}</dt><dd>{{ selected.os || tr('common.none') }}</dd>
                    <dt>{{ tr('nodes.version') }}</dt><dd>{{ selected.version || tr('common.none') }}</dd>
                    <dt>{{ tr('templates.relay') }}</dt><dd>{{ tr(selected.allow_relay ? 'templates.on' : 'templates.off') }}</dd>
                    <dt>{{ tr('templates.terminal') }}</dt><dd>{{ tr(selected.allow_terminal ? 'templates.on' : 'templates.off') }}</dd>
                </template>
                <template v-else>
                    <dt>{{ tr('terminals.node') }}</dt>
                    <dd>
                        <RouterLink v-if="accessGateway" :to="{ name: 'p-device', params: { kind: 'node', deviceId: accessGateway.id } }">{{ accessGateway.name }}</RouterLink>
                        <span v-else>{{ tr('common.none') }}</span>
                    </dd>
                </template>
            </dl>
            <RouterLink v-if="selected.kind === 'node' && selected.online && selected.status === 'active' && (can.network() || (selected.local_ssh_allowed === true && selected.local_ssh_ready === true))"
                :to="{ name: 'p-ssh', query: { device: selected.id, org: currentOrg.id } }">
                {{ tr(can.network() ? 'ssh.new' : 'ssh.local') }}
            </RouterLink>
            <DirectoryBrowse v-if="selected.kind === 'node' && selected.status === 'active' && can.manage()" :key="`${currentOrg.id}:${selected.id}`" :org="currentOrg.id" :node="selected.id" />
            <RouterLink :to="{ name: 'p-files', query: { device: `${selected.kind}:${selected.id}`, org: currentOrg.id } }">{{ tr('files.drop') }}</RouterLink>
            <h3>{{ tr('nav.networks') }}</h3>
            <p v-if="membershipsLoading" role="status">{{ tr('devices.loading') }}</p>
            <p v-else-if="membershipsFailed" role="status">{{ tr('devices.load_failed') }}</p>
            <p v-else-if="!memberships.length">{{ tr('devices.no_network') }}</p>
            <ul v-else>
                <li v-for="{ network, member } in memberships" :key="network.id" class="ft-row">
                    <RouterLink :to="{ name: 'p-network', params: { id: network.id } }">{{ network.name }}</RouterLink>
                    <span class="ft-mono">{{ member.ip }}</span>
                    <template v-if="selected.kind === 'node' && can.network()">
                        <RouterLink :to="{ name: 'p-network', params: { id: network.id }, query: { gateway: selected.id } }">{{ tr('devices.add_subnet') }}</RouterLink>
                        <RouterLink :to="{ name: 'p-network', params: { id: network.id }, query: { pluginNode: selected.id } }">{{ tr('networks.tab_plugins') }}</RouterLink>
                    </template>
                </li>
            </ul>
        </template>
        <p v-else>{{ tr('devices.unavailable') }}</p>
    </section>
    <section v-else class="ft-card">
        <div class="ft-row">
            <Button v-if="can.network()" :label="tr('devices.register_asset')" icon="pi pi-plus" :disabled="busy" @click="openForm" />
            <InputText v-model="filter" :placeholder="tr('devices.search')" :aria-label="tr('devices.search')" />
            <Select v-model="deviceKind" :options="kindOptions" option-label="label" option-value="value" :aria-label="tr('networks.kind')" />
        </div>
        <p v-if="!visible.length" class="ft-empty">{{ tr('common.empty') }}</p>
        <div v-else class="ft-table-wrap"><table class="ft-table">
            <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('networks.kind') }}</th><th>{{ tr('common.status') }}</th><th>{{ tr('nodes.seen') }}</th></tr></thead>
            <tbody>
                <tr v-for="device in visible" :key="`${device.kind}:${device.id}`">
                    <td><RouterLink :to="{ name: 'p-device', params: { kind: device.kind, deviceId: device.id } }">{{ device.name }}</RouterLink></td>
                    <td>{{ kindLabel(device.kind) }}</td>
                    <td>{{ tr(device.status === 'pending' ? 'common.pending' : device.status === 'disabled' ? 'common.disabled' : device.online === null ? 'devices.registered' : device.online ? 'common.online' : 'common.offline') }}</td>
                    <td>{{ device.last_seen ? formatTime(device.last_seen) : tr('common.none') }}</td>
                </tr>
            </tbody>
        </table></div>
    </section>
    <Dialog v-model:visible="showForm" modal :header="tr('devices.register_asset')">
        <form class="ft-form" @submit.prevent="register">
            <label class="ft-field">{{ tr('common.name') }}<InputText v-model.trim="draft.name" required maxlength="64" /></label>
            <label class="ft-field">{{ tr('devices.address') }}<InputText v-model.trim="draft.address" required placeholder="192.168.1.10" maxlength="15" /></label>
            <label class="ft-field">{{ tr('nav.networks') }}<select v-model="draft.network_id" required><option disabled value="">—</option><option v-for="n in formNetworks" :key="n.id" :value="n.id">{{ n.name }}</option></select></label>
            <label class="ft-field">{{ tr('devices.gateway') }}<select v-model="draft.gateway_id" required :disabled="!draft.network_id"><option disabled value="">—</option><option v-for="g in gateways" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
            <label class="ft-field">{{ tr('devices.optional_mac') }}<InputText v-model.trim="draft.mac" maxlength="17" placeholder="02:00:00:00:00:01" /></label>
            <Button type="submit" :label="tr('devices.register_asset')" :disabled="busy || !draft.gateway_id" />
        </form>
    </Dialog>
</template>
