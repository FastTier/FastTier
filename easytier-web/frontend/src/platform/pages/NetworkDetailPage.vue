<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputText from 'primevue/inputtext';
import InputNumber from 'primevue/inputnumber';
import Select from 'primevue/select';
import Tab from 'primevue/tab';
import TabList from 'primevue/tablist';
import TabPanel from 'primevue/tabpanel';
import TabPanels from 'primevue/tabpanels';
import Tabs from 'primevue/tabs';
import Textarea from 'primevue/textarea';
import { useConfirm } from 'primevue/useconfirm';
import { api, type DnsRecord, type Forward, type GatewayApp, type Network, type NodeInfo, type Plugin, type Route } from '../api';
import AppGrantsDialog from '../components/AppGrantsDialog.vue';
import { can, currentOrg } from '../session';
import { tr, type MessageKey } from '../i18n';
import { useConfirmDelete, useNotify } from '../use';

const route = useRoute();
const router = useRouter();
const notify = useNotify();
const confirmDelete = useConfirmDelete();
const confirm = useConfirm();

const orgId = computed(() => currentOrg.value?.id ?? '');
const id = computed(() => String(route.params.id));
const network = ref<Network | null>(null);
const nodes = ref<NodeInfo[]>([]);
const routes = ref<Route[]>([]);
const records = ref<DnsRecord[]>([]);
const tab = ref('members');

const aclDefault = ref<'allow' | 'deny'>('allow');
const aclRules = ref('[]');
const aclError = ref('');
const aclProbe = ref('{\n  "subject": { "ip": "10.144.0.2" },\n  "target": { "ip": "10.144.0.3", "port": 22, "protocol": "tcp" }\n}');
const aclResult = ref('');

const routeForm = ref({ kind: 'subnet', cidr: '', mapped_cidr: '', via_node_id: '', backup_node_id: '' });
const routeKinds = ['subnet', 'static', 'exit'];
const forwards = ref<Forward[]>([]);
const forwardForm = ref({ node_id: '', proto: 'tcp', public_port: null as number | null, target_ip: '', target_port: null as number | null, label: '' });
const memberNodes = computed(() => (network.value?.members ?? []).filter(member => member.kind === 'node'));
watch([() => route.query.gateway, memberNodes], ([gateway, members]) => {
    if (can.network() && typeof gateway === 'string' && members.some(member => member.id === gateway)) {
        tab.value = 'routes';
        routeForm.value.kind = 'subnet';
        routeForm.value.via_node_id = gateway;
    }
}, { immediate: true });
const joinableNodes = computed(() => nodes.value.filter(node => node.status === 'active' && !memberNodes.value.some(member => member.id === node.id)));
const joinNodeId = ref<string | null>(null);
const joinIp = ref('');
const joiningNode = ref(false);
const routeNodes = memberNodes;
const routeReady = computed(() => {
    const form = routeForm.value;
    return routeNodes.value.some(node => node.id === form.via_node_id)
        && (form.kind === 'static' || !form.backup_node_id || routeNodes.value.some(node => node.id === form.backup_node_id))
        && (form.kind === 'exit' || !!form.cidr.trim());
});
const apps = ref<GatewayApp[]>([]);
const appForm = ref({ node_id: '', host: '', scheme: 'http', target_ip: '', target_port: null as number | null, require: 'login', roles: '', emails: '', email_domains: '', label: '' });
const appRequires = ['public', 'login', 'org', 'rules'];
const grantsOpen = ref(false);
const grantsApp = ref<GatewayApp | null>(null);
const plugins = ref<Plugin[]>([]);
const pluginDevice = computed(() => {
    const nodeId = route.query.pluginNode;
    return typeof nodeId === 'string' ? memberNodes.value.find(member => member.id === nodeId) : undefined;
});
const visiblePlugins = computed(() => {
    const nodeId = pluginDevice.value?.id;
    return nodeId ? plugins.value.filter(plugin => plugin.node_id === nodeId) : plugins.value;
});
const pluginForm = ref({
    kind: 'wol' as 'wol' | 'printer' | 'desktop' | 'usb', node_id: '', name: '', mac: '', host: '', busid: '',
    protocol: 'raw' as 'raw' | 'ipp' | 'rdp' | 'vnc', display_name: '',
});
watch([() => route.query.pluginNode, memberNodes], ([nodeId, members]) => {
    if (can.network() && typeof nodeId === 'string' && members.some(member => member.id === nodeId)) {
        tab.value = 'plugins';
        pluginForm.value.node_id = nodeId;
    }
}, { immediate: true });
const pluginKinds = computed(() => [
    { value: 'wol', label: tr('plugins.kind_wol') },
    { value: 'printer', label: tr('plugins.kind_printer') },
    { value: 'desktop', label: tr('plugins.kind_desktop') },
    { value: 'usb', label: tr('plugins.kind_usb') },
]);
const pluginProtocols = computed(() => pluginForm.value.kind === 'desktop'
    ? [{ value: 'rdp', label: tr('plugins.rdp') }, { value: 'vnc', label: tr('plugins.vnc') }]
    : [{ value: 'raw', label: tr('plugins.raw') }, { value: 'ipp', label: tr('plugins.ipp') }]);
watch(() => pluginForm.value.kind, (kind) => {
    if (kind !== 'wol') pluginForm.value.protocol = kind === 'desktop' ? 'rdp' : 'raw';
});
const pluginReady = computed(() => {
    const f = pluginForm.value;
    if (!f.node_id || !f.name.trim()) return false;
    if (f.kind === 'wol') return !!f.mac.trim();
    if (f.kind === 'usb') return !!f.busid.trim();
    return !!f.host.trim();
});
const dnsForm = ref({ name: '', type: 'A', value: '', ttl: 300 });
const dnsTypes = ['A', 'AAAA', 'CNAME', 'TXT', 'SRV', 'MX'];

let loadSequence = 0;
async function load() {
    const sequence = ++loadSequence;
    const org = orgId.value;
    const networkId = id.value;
    if (!org || route.name !== 'p-network') return;
    try {
        const [detail, fleet, dns, routing, forwarding, published, installed, acl] = await Promise.all([
            api.network(org, networkId), api.nodes(org), api.dns(org, networkId), api.routes(org, networkId),
            api.forwards(org, networkId), api.apps(org, networkId), api.plugins(org, networkId),
            can.network() ? api.acl(org, networkId) : null,
        ]);
        if (sequence !== loadSequence) return;
        network.value = detail;
        nodes.value = fleet.nodes;
        records.value = dns.records;
        routes.value = routing.routes;
        forwards.value = forwarding.forwards;
        apps.value = published.apps;
        plugins.value = installed.plugins;
        aclDefault.value = acl?.default_action ?? 'allow';
        aclRules.value = JSON.stringify(acl?.rules ?? [], null, 2);
    } catch (error) {
        if (sequence === loadSequence) notify.fail(error);
    }
}
watch([orgId, id], () => {
    network.value = null;
    nodes.value = [];
    joinNodeId.value = null;
    joinIp.value = '';
    routeForm.value = { kind: 'subnet', cidr: '', mapped_cidr: '', via_node_id: '', backup_node_id: '' };
    forwardForm.value = { node_id: '', proto: 'tcp', public_port: null, target_ip: '', target_port: null, label: '' };
    appForm.value = { node_id: '', host: '', scheme: 'http', target_ip: '', target_port: null, require: 'login', roles: '', emails: '', email_domains: '', label: '' };
    pluginForm.value = { kind: 'wol', node_id: '', name: '', mac: '', host: '', busid: '', protocol: 'raw', display_name: '' };
    dnsForm.value = { name: '', type: 'A', value: '', ttl: 300 };
    aclError.value = '';
    aclResult.value = '';
    grantsOpen.value = false;
    grantsApp.value = null;
    tab.value = 'members';
    void load();
}, { immediate: true });

const nodeName = (nodeId: string | null) => nodes.value.find(node => node.id === nodeId)?.name ?? nodeId ?? tr('common.none');

async function saveAcl() {
    let rules: unknown[];
    try {
        rules = JSON.parse(aclRules.value);
        if (!Array.isArray(rules)) throw new Error('not array');
    } catch { aclError.value = tr('acl.invalid'); return; }
    aclError.value = '';
    try {
        await api.saveAcl(orgId.value, id.value, { default_action: aclDefault.value, rules });
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function testAcl() {
    try {
        const result = await api.testAcl(orgId.value, id.value, JSON.parse(aclProbe.value));
        aclResult.value = tr('acl.test_result', { action: `${result.action}${result.rule_id ? ` (${result.rule_id})` : ''}` });
    } catch (error) { notify.fail(error instanceof SyntaxError ? { code: 'invalid_request' } : error); }
}

async function joinNetworkNode() {
    const nodeId = joinNodeId.value;
    if (joiningNode.value || !joinableNodes.value.some(node => node.id === nodeId) || !nodeId) return;
    joiningNode.value = true;
    try {
        await api.joinNode(orgId.value, nodeId, { network_id: id.value, ip: joinIp.value.trim() || undefined });
        joinNodeId.value = null;
        joinIp.value = '';
        await load();
    } catch (error) { notify.fail(error); }
    finally { joiningNode.value = false; }
}

function removeNetworkNode(nodeId: string, name: string) {
    const org = orgId.value;
    const networkId = id.value;
    confirm.require({
        header: tr('networks.remove_node'),
        message: tr('networks.remove_node_confirm', { name }),
        rejectProps: { label: tr('common.cancel'), severity: 'secondary', outlined: true },
        acceptProps: { label: tr('networks.remove_node'), severity: 'danger' },
        accept: async () => {
            try {
                await api.leaveNode(org, nodeId, networkId);
                if (orgId.value === org && id.value === networkId) await load();
            } catch (error) { notify.fail(error); }
        },
    });
}

async function addRoute() {
    if (!routeReady.value) return;
    const f = routeForm.value;
    try {
        await api.createRoute(orgId.value, id.value, {
            kind: f.kind, cidr: f.kind === 'exit' ? undefined : f.cidr.trim(),
            mapped_cidr: f.kind === 'subnet' && f.mapped_cidr.trim() ? f.mapped_cidr.trim() : undefined,
            via_node_id: f.via_node_id, backup_node_id: f.kind !== 'static' ? f.backup_node_id || undefined : undefined, approved: true,
        });
        routeForm.value = { kind: 'subnet', cidr: '', mapped_cidr: '', via_node_id: '', backup_node_id: '' };
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function approveRoute(route: Route) {
    try { await api.approveRoute(orgId.value, id.value, route.id); await load(); } catch (error) { notify.fail(error); }
}

async function toggleRoute(route: Route) {
    try {
        await api.setRouteEnabled(orgId.value, id.value, route.id, !route.enabled);
        await load();
    } catch (error) { notify.fail(error); }
}

function removeRoute(route: Route) {
    confirmDelete(route.cidr, async () => {
        try { await api.deleteRoute(orgId.value, id.value, route.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function addForward() {
    const f = forwardForm.value;
    try {
        await api.createForward(orgId.value, id.value, {
            node_id: f.node_id, proto: f.proto, public_port: f.public_port ?? 0,
            target_ip: f.target_ip.trim(), target_port: f.target_port ?? 0, label: f.label.trim() || undefined,
        });
        forwardForm.value = { ...f, public_port: null, target_ip: '', target_port: null, label: '' };
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

function removeForward(item: Forward) {
    confirmDelete(`${item.proto}/${item.public_port}`, async () => {
        try { await api.deleteForward(orgId.value, id.value, item.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function addApp() {
    const f = appForm.value;
    const split = (text: string) => text.split(',').map(item => item.trim()).filter(Boolean);
    try {
        await api.createApp(orgId.value, id.value, {
            node_id: f.node_id, host: f.host.trim(), scheme: f.scheme,
            target_ip: f.target_ip.trim(), target_port: f.target_port ?? 0, label: f.label.trim() || undefined,
            policy: { require: f.require as GatewayApp['policy']['require'], roles: split(f.roles), emails: split(f.emails), email_domains: split(f.email_domains) },
        });
        appForm.value = { ...f, host: '', target_ip: '', target_port: null, label: '' };
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function toggleApp(item: GatewayApp) {
    try {
        await api.updateApp(orgId.value, id.value, item.id, { enabled: !item.enabled });
        await load();
    } catch (error) { notify.fail(error); }
}

function openGrants(item: GatewayApp) {
    grantsApp.value = item;
    grantsOpen.value = true;
}

function removeApp(item: GatewayApp) {
    confirmDelete(item.host, async () => {
        try { await api.deleteApp(orgId.value, id.value, item.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function addPlugin() {
    const f = pluginForm.value;
    const config = f.kind === 'wol'
        ? { mac: f.mac.trim() }
        : f.kind === 'usb'
            ? { busid: f.busid.trim(), ...(f.host.trim() ? { host: f.host.trim() } : {}) }
            : { host: f.host.trim(), protocol: f.protocol, ...(f.display_name.trim() ? { display_name: f.display_name.trim() } : {}) };
    try {
        await api.createPlugin(orgId.value, id.value, { node_id: f.node_id, kind: f.kind, name: f.name.trim(), config });
        pluginForm.value = { ...f, name: '', mac: '', host: '', busid: '', display_name: '' };
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function runPlugin(item: Plugin) {
    try {
        await api.runPlugin(orgId.value, id.value, item.id);
        notify.ok(tr(item.kind === 'wol' ? 'plugins.woken' : item.kind === 'usb' ? 'plugins.sharing' : 'plugins.checking', { name: item.name }));
    } catch (error) { notify.fail(error); }
}

const PLUGIN_KIND_KEY = { wol: 'plugins.kind_wol', printer: 'plugins.kind_printer', desktop: 'plugins.kind_desktop', usb: 'plugins.kind_usb' } as const;

function pluginKind(item: Plugin) {
    return tr(PLUGIN_KIND_KEY[item.kind]);
}

function pluginTarget(item: Plugin) {
    if (item.kind === 'wol') return item.config.mac ?? '';
    if (item.kind === 'usb') return item.config.host ? `${item.config.busid}@${item.config.host}` : item.config.busid ?? '';
    return `${item.config.host}:${item.config.port}`;
}

async function togglePlugin(item: Plugin) {
    try {
        await api.updatePlugin(orgId.value, id.value, item.id, { enabled: !item.enabled });
        await load();
    } catch (error) { notify.fail(error); }
}

function removePlugin(item: Plugin) {
    confirmDelete(item.name, async () => {
        try { await api.deletePlugin(orgId.value, id.value, item.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function addDns() {
    const f = dnsForm.value;
    try {
        await api.createDns(orgId.value, id.value, { name: f.name.trim(), type: f.type, value: f.value.trim(), ttl: f.ttl });
        dnsForm.value = { ...dnsForm.value, name: '', value: '' };
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

function removeDns(record: DnsRecord) {
    confirmDelete(record.name, async () => {
        try { await api.deleteDns(orgId.value, id.value, record.id); await load(); } catch (error) { notify.fail(error); }
    });
}
</script>

<template>
    <div class="ft-page-head">
        <Button icon="pi pi-arrow-left" text rounded :aria-label="tr('common.back')" @click="router.push({ name: 'p-networks' })" />
        <h1>{{ network?.name }} <span class="ft-muted ft-mono" style="font-size: 14px; font-weight: 400">{{ network?.cidr }}</span></h1>
        <span v-if="network" class="ft-tag">{{ tr(`networks.${network.topology}` as MessageKey) }}</span>
    </div>
    <section v-if="network" class="ft-card">
        <Tabs v-model:value="tab">
            <TabList>
                <Tab value="members">{{ tr('networks.tab_members') }}</Tab>
                <Tab v-if="can.network()" value="acl">{{ tr('networks.tab_acl') }}</Tab>
                <Tab value="routes">{{ tr('networks.tab_routes') }}</Tab>
                <Tab value="forwards">{{ tr('networks.tab_forwards') }}</Tab>
                <Tab value="apps">{{ tr('networks.tab_apps') }}</Tab>
                <Tab value="plugins">{{ tr('networks.tab_plugins') }}</Tab>
                <Tab value="dns">{{ tr('networks.tab_dns') }}</Tab>
            </TabList>
            <TabPanels>
                <TabPanel value="members">
                    <div v-if="can.network() && joinableNodes.length" class="ft-row" style="margin-bottom: 14px">
                        <Select v-model="joinNodeId" :options="joinableNodes" option-label="name" option-value="id" :placeholder="tr('networks.select_node')" data-testid="network-join-node" />
                        <InputText v-model="joinIp" :placeholder="tr('networks.fixed_ip')" :aria-label="tr('networks.fixed_ip')" data-testid="network-join-ip" />
                        <Button :label="tr('networks.join_node')" :disabled="!joinNodeId" :loading="joiningNode" @click="joinNetworkNode" />
                    </div>
                    <div v-if="!network.members?.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table">
                        <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('networks.kind') }}</th><th>{{ tr('networks.ip') }}</th><th v-if="can.network()" /></tr></thead>
                        <tbody><tr v-for="member in network.members" :key="member.id">
                            <td><RouterLink :to="{ name: member.kind === 'node' ? 'p-node' : 'p-terminal', params: { id: member.id } }">{{ member.name }}</RouterLink></td>
                            <td><span class="ft-tag">{{ tr(member.kind === 'node' ? 'networks.kind_node' : 'networks.kind_terminal') }}</span></td>
                            <td class="ft-mono">{{ member.ip }}</td>
                            <td v-if="can.network()"><Button v-if="member.kind === 'node'" text size="small" :label="tr('networks.remove_node')" @click="removeNetworkNode(member.id, member.name)" /></td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>

                <TabPanel v-if="can.network()" value="acl">
                    <div class="ft-form" style="max-width: 720px">
                        <div class="ft-field"><label>{{ tr('acl.default') }}</label>
                            <Select v-model="aclDefault" :options="['allow', 'deny']" style="max-width: 200px">
                                <template #value="{ value }">{{ tr(`acl.${value}` as MessageKey) }}</template>
                                <template #option="{ option }">{{ tr(`acl.${option}` as MessageKey) }}</template>
                            </Select>
                        </div>
                        <div class="ft-field"><label>{{ tr('acl.rules') }}</label><Textarea v-model="aclRules" rows="10" class="ft-mono" fluid /><small v-if="aclError" style="color: #dc2626">{{ aclError }}</small></div>
                        <div><Button :label="tr('common.save')" @click="saveAcl" /></div>
                        <div class="ft-field"><label>{{ tr('acl.test') }}</label><Textarea v-model="aclProbe" rows="5" class="ft-mono" fluid /></div>
                        <div class="ft-row"><Button :label="tr('acl.test')" severity="secondary" @click="testAcl" /><span data-testid="acl-result">{{ aclResult }}</span></div>
                    </div>
                </TabPanel>

                <TabPanel value="routes">
                    <div v-if="can.network()" class="ft-row" style="margin-bottom: 14px">
                        <Select v-model="routeForm.kind" :options="routeKinds">
                            <template #value="{ value }">{{ tr(`routes.${value}` as MessageKey) }}</template>
                            <template #option="{ option }">{{ tr(`routes.${option}` as MessageKey) }}</template>
                        </Select>
                        <InputText v-if="routeForm.kind !== 'exit'" v-model="routeForm.cidr" :placeholder="tr('routes.cidr')" class="ft-mono" />
                        <InputText v-if="routeForm.kind === 'subnet'" v-model="routeForm.mapped_cidr" :placeholder="tr('routes.mapped')" class="ft-mono" data-testid="route-mapped" />
                        <Select v-model="routeForm.via_node_id" :options="routeNodes" option-label="name" option-value="id" :placeholder="tr('routes.via')" data-testid="route-via" />
                        <Select v-if="routeForm.kind !== 'static'" v-model="routeForm.backup_node_id" :options="routeNodes.filter(n => n.id !== routeForm.via_node_id)" option-label="name" option-value="id" :placeholder="tr('routes.backup')" show-clear />
                        <Button icon="pi pi-plus" :label="tr('routes.new')" :disabled="!routeReady" @click="addRoute" />
                    </div>
                    <p v-if="can.network() && routeForm.kind === 'subnet' && !memberNodes.length" class="ft-muted">{{ tr('routes.no_gateway') }}</p>
                    <div v-if="!routes.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table">
                        <thead><tr><th>{{ tr('routes.cidr') }}</th><th>{{ tr('routes.kind') }}</th><th>{{ tr('routes.via') }}</th><th>{{ tr('routes.backup') }}</th><th>{{ tr('routes.forwarder') }}</th><th>{{ tr('common.status') }}</th><th /></tr></thead>
                        <tbody><tr v-for="item in routes" :key="item.id">
                            <td class="ft-mono"><span data-testid="route-cidr">{{ item.cidr }}</span><span v-if="item.mapped_cidr" class="ft-muted"> → {{ item.mapped_cidr }}</span></td>
                            <td>{{ tr(`routes.${item.kind}` as MessageKey) }}</td>
                            <td>{{ nodeName(item.via_node_id) }}</td>
                            <td>{{ nodeName(item.backup_node_id) }}</td>
                            <td>{{ nodeName(item.forwarding_node_id) }}</td>
                            <td>
                                <span v-if="!item.enabled" class="ft-tag">{{ tr('common.disabled') }}</span>
                                <span v-else-if="item.kind === 'subnet' && !memberNodes.some(member => member.id === item.via_node_id)" class="ft-tag warn">{{ tr('err.node_not_in_network') }}</span>
                                <template v-else>
                                    <span class="ft-tag" :class="item.approved ? '' : 'warn'">{{ item.approved ? tr('routes.approved') : tr('common.pending') }}</span>
                                    <span v-if="item.approved && item.enabled && item.kind === 'subnet'" class="ft-tag" :class="item.receipt_status === 'applied' && item.receipt_generation === item.generation ? '' : 'warn'">{{ !item.receipt_status ? tr('routes.awaiting_receipt') : item.receipt_generation !== item.generation ? tr('routes.stale_receipt') : item.receipt_status === 'applied' ? tr('routes.device_applied') : tr('routes.device_failed') }}</span>
                                    <span v-if="item.approved && item.kind === 'subnet' && !nodes.some(node => node.id === item.via_node_id && node.online && node.status === 'active')" class="ft-tag warn">{{ tr('routes.gateway_unavailable') }}</span>
                                </template>
                            </td>
                            <td>
                                <Button v-if="can.network() && !item.approved" size="small" :label="tr('routes.approve')" text @click="approveRoute(item)" />
                                <Button v-if="can.network()" size="small" :label="tr(item.enabled ? 'common.disable' : 'common.enable')" text @click="toggleRoute(item)" />
                                <Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeRoute(item)" />
                            </td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>

                <TabPanel value="forwards">
                    <div v-if="can.network()" class="ft-row" style="margin-bottom: 14px">
                        <Select v-model="forwardForm.node_id" data-testid="forward-node" :options="memberNodes" option-label="name" option-value="id" :placeholder="tr('forwards.node')" />
                        <Select v-model="forwardForm.proto" :options="['tcp', 'udp']" />
                        <InputNumber v-model="forwardForm.public_port" :min="1" :max="65535" :use-grouping="false" :placeholder="tr('forwards.public_port')" :input-style="{ width: '120px' }" />
                        <InputText v-model="forwardForm.target_ip" :placeholder="tr('forwards.target_ip')" class="ft-mono" />
                        <InputNumber v-model="forwardForm.target_port" :min="1" :max="65535" :use-grouping="false" :placeholder="tr('forwards.target_port')" :input-style="{ width: '120px' }" />
                        <InputText v-model="forwardForm.label" :placeholder="tr('forwards.label')" />
                        <Button icon="pi pi-plus" :label="tr('forwards.new')" data-testid="forward-add"
                            :disabled="!forwardForm.node_id || !forwardForm.public_port || !forwardForm.target_port || !forwardForm.target_ip.trim()" @click="addForward" />
                    </div>
                    <div v-if="!forwards.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="forward-table">
                        <thead><tr><th>{{ tr('forwards.node') }}</th><th>{{ tr('forwards.proto') }}</th><th>{{ tr('forwards.public_port') }}</th><th>{{ tr('forwards.target_ip') }}</th><th>{{ tr('forwards.label') }}</th><th /></tr></thead>
                        <tbody><tr v-for="item in forwards" :key="item.id">
                            <td>{{ nodeName(item.node_id) }}</td>
                            <td>{{ item.proto }}</td>
                            <td class="ft-mono">{{ item.public_port }}</td>
                            <td class="ft-mono">{{ item.target_ip }}:{{ item.target_port }}</td>
                            <td>{{ item.label }}</td>
                            <td><Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeForward(item)" /></td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>

                <TabPanel value="apps">
                    <div v-if="can.network()" class="ft-form" style="gap: 10px; margin-bottom: 14px">
                        <div class="ft-row">
                            <Select v-model="appForm.node_id" data-testid="app-node" :options="memberNodes" option-label="name" option-value="id" :placeholder="tr('apps.node')" />
                            <InputText v-model="appForm.host" data-testid="app-host" :placeholder="tr('apps.host')" class="ft-mono" />
                            <Select v-model="appForm.scheme" :options="['http', 'https']" />
                            <InputText v-model="appForm.target_ip" data-testid="app-target" :placeholder="tr('apps.target_ip')" class="ft-mono" />
                            <InputNumber v-model="appForm.target_port" :min="1" :max="65535" :use-grouping="false" :placeholder="tr('apps.target_port')" :input-style="{ width: '110px' }" />
                        </div>
                        <div class="ft-row">
                            <Select v-model="appForm.require" data-testid="app-require" :options="appRequires">
                                <template #value="{ value }">{{ tr(`apps.require_${value}` as MessageKey) }}</template>
                                <template #option="{ option }">{{ tr(`apps.require_${option}` as MessageKey) }}</template>
                            </Select>
                            <template v-if="appForm.require === 'rules'">
                                <InputText v-model="appForm.roles" :placeholder="tr('apps.roles')" />
                                <InputText v-model="appForm.emails" :placeholder="tr('apps.emails')" />
                                <InputText v-model="appForm.email_domains" :placeholder="tr('apps.domains')" />
                            </template>
                            <InputText v-model="appForm.label" :placeholder="tr('apps.label')" />
                            <Button icon="pi pi-plus" :label="tr('apps.new')" data-testid="app-add"
                                :disabled="!appForm.node_id || !appForm.host.trim() || !appForm.target_ip.trim() || !appForm.target_port" @click="addApp" />
                        </div>
                    </div>
                    <div v-if="!apps.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="app-table">
                        <thead><tr><th>{{ tr('apps.host') }}</th><th>{{ tr('apps.node') }}</th><th>{{ tr('apps.target_ip') }}</th><th>{{ tr('apps.policy') }}</th><th>{{ tr('common.status') }}</th><th /></tr></thead>
                        <tbody><tr v-for="item in apps" :key="item.id">
                            <td class="ft-mono"><a :href="`${item.scheme}://${item.host}`" target="_blank" rel="noreferrer">{{ item.host }}</a></td>
                            <td>{{ nodeName(item.node_id) }}</td>
                            <td class="ft-mono">{{ item.scheme }}://{{ item.target_ip }}:{{ item.target_port }}</td>
                            <td>{{ tr(`apps.require_${item.policy.require}` as MessageKey) }}</td>
                            <td><span class="ft-tag" :class="item.enabled ? 'ok' : 'warn'">{{ tr(item.enabled ? 'common.active' : 'common.disabled') }}</span></td>
                            <td style="white-space: nowrap">
                                <Button v-if="can.network()" size="small" text :label="tr('apps.grants')" data-testid="app-grants" @click="openGrants(item)" />
                                <Button v-if="can.network()" size="small" text :label="tr(item.enabled ? 'common.disable' : 'common.enable')" @click="toggleApp(item)" />
                                <Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeApp(item)" />
                            </td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>

                <TabPanel value="plugins">
                    <div v-if="can.network()" style="margin-bottom: 14px">
                        <div class="ft-row" style="margin-bottom: 8px">
                            <Select v-model="pluginForm.kind" data-testid="plugin-kind" :options="pluginKinds" option-label="label" option-value="value" :aria-label="tr('plugins.kind')" />
                            <Select v-model="pluginForm.node_id" data-testid="plugin-node" :options="memberNodes" :disabled="!!pluginDevice" option-label="name" option-value="id" :placeholder="tr('plugins.node')" />
                            <InputText v-model="pluginForm.name" data-testid="plugin-name" :placeholder="tr('plugins.name')" />
                        </div>
                        <div class="ft-row">
                            <InputText v-if="pluginForm.kind === 'wol'" v-model="pluginForm.mac" data-testid="plugin-mac" :placeholder="tr('plugins.mac')" class="ft-mono" />
                            <template v-else-if="pluginForm.kind === 'usb'">
                                <InputText v-model="pluginForm.busid" data-testid="plugin-busid" :placeholder="tr('plugins.busid')" class="ft-mono" />
                                <InputText v-model="pluginForm.host" data-testid="plugin-host" :placeholder="tr('plugins.host_from')" class="ft-mono" />
                            </template>
                            <template v-else>
                                <InputText v-model="pluginForm.host" data-testid="plugin-host" :placeholder="tr('plugins.host')" class="ft-mono" />
                                <Select v-model="pluginForm.protocol" data-testid="plugin-protocol" :options="pluginProtocols" option-label="label" option-value="value" :aria-label="tr('plugins.protocol')" />
                                <InputText v-model="pluginForm.display_name" data-testid="plugin-display" :placeholder="tr('plugins.display_name')" />
                            </template>
                            <Button icon="pi pi-plus" :label="tr('plugins.new')" data-testid="plugin-add"
                                :disabled="!pluginReady" @click="addPlugin" />
                        </div>
                    </div>
                    <div v-if="!visiblePlugins.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="plugin-table">
                        <thead><tr><th>{{ tr('plugins.name') }}</th><th>{{ tr('plugins.kind') }}</th><th>{{ tr('plugins.node') }}</th><th>{{ tr('plugins.target') }}</th><th>{{ tr('common.status') }}</th><th /></tr></thead>
                        <tbody><tr v-for="item in visiblePlugins" :key="item.id">
                            <td>{{ item.name }}</td>
                            <td>{{ pluginKind(item) }}</td>
                            <td>{{ nodeName(item.node_id) }}</td>
                            <td class="ft-mono">
                                <div>{{ pluginTarget(item) }}</div>
                                <div v-if="item.dns_sd" class="ft-muted" style="font-size: 11px">{{ item.dns_sd.fqdn }}</div>
                            </td>
                            <td><span class="ft-tag" :class="item.enabled ? 'ok' : 'warn'">{{ tr(item.enabled ? 'common.active' : 'common.disabled') }}</span></td>
                            <td style="white-space: nowrap">
                                <a v-if="item.desktop" :href="item.desktop.uri" data-testid="plugin-open" class="ft-mono"
                                    style="font-size: 12px; margin-right: 8px">{{ tr('plugins.open') }}</a>
                                <Button v-if="can.network()" size="small" :label="tr(item.kind === 'wol' ? 'plugins.wake' : item.kind === 'usb' ? 'plugins.share' : 'plugins.check')"
                                    :data-testid="item.kind === 'wol' ? 'plugin-wake' : item.kind === 'usb' ? 'plugin-share' : 'plugin-check'" :disabled="!item.enabled" @click="runPlugin(item)" />
                                <Button v-if="can.network()" size="small" text :label="tr(item.enabled ? 'common.disable' : 'common.enable')" @click="togglePlugin(item)" />
                                <Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removePlugin(item)" />
                            </td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>

                <TabPanel value="dns">
                    <p class="ft-muted">{{ tr('dns.managed_hint') }}</p>
                    <div v-if="can.network()" class="ft-row" style="margin-bottom: 14px">
                        <InputText v-model="dnsForm.name" :placeholder="tr('dns.name')" />
                        <Select v-model="dnsForm.type" :options="dnsTypes" />
                        <InputText v-model="dnsForm.value" :placeholder="tr('dns.value')" />
                        <InputNumber v-model="dnsForm.ttl" :min="1" :placeholder="tr('dns.ttl')" :input-style="{ width: '90px' }" />
                        <Button icon="pi pi-plus" :label="tr('dns.new')" :disabled="!dnsForm.name.trim() || !dnsForm.value.trim()" @click="addDns" />
                    </div>
                    <div v-if="!records.length" class="ft-empty">{{ tr('common.empty') }}</div>
                    <div v-else class="ft-table-wrap"><table class="ft-table">
                        <thead><tr><th>{{ tr('dns.name') }}</th><th>{{ tr('dns.type') }}</th><th>{{ tr('dns.value') }}</th><th>{{ tr('dns.ttl') }}</th><th /></tr></thead>
                        <tbody><tr v-for="record in records" :key="record.id">
                            <td class="ft-mono">{{ record.name }}</td><td>{{ record.type }}</td><td class="ft-mono">{{ record.value }}</td><td>{{ record.ttl }}</td>
                            <td><Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeDns(record)" /></td>
                        </tr></tbody>
                    </table></div>
                </TabPanel>
            </TabPanels>
        </Tabs>
    </section>
    <AppGrantsDialog v-model:visible="grantsOpen" :org-id="orgId" :network-id="id" :app="grantsApp" />
</template>
