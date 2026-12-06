<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import Button from 'primevue/button';
import DirectoryBrowse from './DirectoryBrowse.vue';
import { api, type Network, type NodeInfo, type TerminalInfo } from '../api';
import { tr } from '../i18n';
import { can, currentOrg } from '../session';
import { formatTime, useNotify } from '../use';

const props = defineProps<{ kind: 'node' | 'terminal' }>();
const route = useRoute();
const notify = useNotify();
const nodes = ref<NodeInfo[]>([]);
const terminal = ref<TerminalInfo>();
const networks = ref<Network[]>([]);
const loading = ref(false);
const failed = ref(false);
const refreshVersion = ref(0);
const orgId = computed(() => currentOrg.value?.id);
const id = computed(() => typeof route.params.id === 'string' ? route.params.id : undefined);
const node = computed(() => props.kind === 'node' ? nodes.value.find(item => item.id === id.value) : undefined);
const selected = computed(() => node.value ?? terminal.value);
const accessGateway = computed(() => nodes.value.find(item => item.id === terminal.value?.node_id));
const canSsh = computed(() => node.value?.online && node.value.status === 'active'
    && (can.network() || (node.value.local_ssh_allowed === true && node.value.local_ssh_ready === true)));
const memberships = computed(() => networks.value.flatMap(network => {
    const member = network.members?.find(member => member.id === selected.value?.id && member.kind === props.kind);
    return member ? [{ network, member }] : [];
}));

watch([orgId, id, () => props.kind, refreshVersion], async ([org, device, kind], _, onCleanup) => {
    let current = true;
    onCleanup(() => { current = false; });
    nodes.value = [];
    terminal.value = undefined;
    networks.value = [];
    failed.value = false;
    loading.value = !!org && !!device;
    if (!org || !device) return;
    try {
        if (kind === 'node') {
            const { nodes: list } = await api.nodes(org);
            if (current) nodes.value = list;
        } else {
            const { terminals } = await api.terminals(org);
            if (!current) return;
            terminal.value = terminals.find(item => item.id === device);
            if (!terminal.value?.node_id) return;
            const { nodes: list } = await api.nodes(org);
            if (current) nodes.value = list;
        }
    } catch (error) {
        if (current && !selected.value) failed.value = true;
        if (current) notify.fail(error);
    } finally {
        if (current) loading.value = false;
    }
}, { immediate: true });

const membershipsLoading = ref(false);
const membershipsFailed = ref(false);
watch([orgId, selected], async ([org, device], _, onCleanup) => {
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
        <div>
            <RouterLink :to="{ name: kind === 'node' ? 'p-nodes' : 'p-terminals' }">{{ tr(kind === 'node' ? 'nav.nodes' : 'nav.terminals') }}</RouterLink>
            <h1>{{ selected?.name ?? tr(kind === 'node' ? 'devices.managed_host' : 'devices.access_terminal') }}</h1>
        </div>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" :disabled="!currentOrg || loading" @click="refreshVersion++" />
    </div>
    <section v-if="!currentOrg || loading || failed || !selected" class="ft-card ft-empty" role="status">
        {{ tr(!currentOrg ? 'common.no_org' : loading ? 'devices.loading' : failed ? 'devices.load_failed' : 'devices.unavailable') }}
    </section>
    <div v-else class="device-detail">
        <section class="ft-card" aria-labelledby="device-details-title">
            <h2 id="device-details-title">{{ tr(kind === 'node' ? 'devices.managed_host' : 'devices.access_terminal') }}</h2>
            <dl class="device-details">
                <div>
                    <dt>{{ tr('terminals.protocol') }}</dt>
                    <dd>{{ terminal?.protocol ?? 'EasyTier' }}</dd>
                </div>
                <div>
                    <dt>{{ tr('nodes.seen') }}</dt>
                    <dd>{{ selected.last_seen ? formatTime(selected.last_seen) : tr('common.none') }}</dd>
                </div>
                <template v-if="node">
                    <div><dt>{{ tr('nodes.os') }}</dt><dd>{{ node.os || tr('common.none') }}</dd></div>
                    <div><dt>{{ tr('nodes.version') }}</dt><dd>{{ node.version || tr('common.none') }}</dd></div>
                    <div><dt>{{ tr('templates.relay') }}</dt><dd>{{ tr(node.allow_relay ? 'templates.on' : 'templates.off') }}</dd></div>
                    <div><dt>{{ tr('templates.terminal') }}</dt><dd>{{ tr(node.allow_terminal ? 'templates.on' : 'templates.off') }}</dd></div>
                </template>
                <div v-else>
                    <dt>{{ tr('terminals.node') }}</dt>
                    <dd>
                        <RouterLink v-if="accessGateway" :to="{ name: 'p-node', params: { id: accessGateway.id } }">{{ accessGateway.name }}</RouterLink>
                        <span v-else>{{ tr('common.none') }}</span>
                    </dd>
                </div>
            </dl>
        </section>
        <section class="ft-card" aria-labelledby="device-actions-title">
            <h2 id="device-actions-title">{{ tr('common.actions') }}</h2>
            <div class="ft-row">
                <RouterLink v-if="canSsh" :to="{ name: 'p-node-ssh', params: { id: selected.id }, query: { org: currentOrg.id } }">
                    {{ tr(can.network() ? 'ssh.new' : 'ssh.local') }}
                </RouterLink>
                <RouterLink :to="{ name: kind === 'node' ? 'p-node-files' : 'p-terminal-files', params: { id: selected.id }, query: { org: currentOrg.id } }">{{ tr('files.drop') }}</RouterLink>
            </div>
            <DirectoryBrowse v-if="node?.status === 'active' && can.manage()" :key="`${currentOrg.id}:${node.id}`" :org="currentOrg.id" :node="node.id" class="device-directory" />
        </section>
        <section class="ft-card device-networks" aria-labelledby="device-networks-title">
            <h2 id="device-networks-title">{{ tr('nav.networks') }}</h2>
            <p v-if="membershipsLoading" class="ft-muted" role="status">{{ tr('devices.loading') }}</p>
            <p v-else-if="membershipsFailed" class="ft-muted" role="status">{{ tr('devices.load_failed') }}</p>
            <p v-else-if="!memberships.length" class="ft-muted">{{ tr('devices.no_network') }}</p>
            <ul v-else>
                <li v-for="{ network, member } in memberships" :key="network.id" class="device-network">
                    <RouterLink :to="{ name: 'p-network', params: { id: network.id } }">{{ network.name }}</RouterLink>
                    <span class="ft-mono ft-muted">{{ member.ip }}</span>
                    <div v-if="node && can.network()" class="ft-row device-network-actions">
                        <RouterLink :to="{ name: 'p-network', params: { id: network.id }, query: { gateway: node.id } }">{{ tr('devices.add_subnet') }}</RouterLink>
                        <RouterLink :to="{ name: 'p-network', params: { id: network.id }, query: { pluginNode: node.id } }">{{ tr('networks.tab_plugins') }}</RouterLink>
                    </div>
                </li>
            </ul>
        </section>
    </div>
</template>

<style scoped>
.device-detail {
    display: grid;
    grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
    gap: 16px;
    align-items: start;
}

.device-detail > .ft-card {
    min-width: 0;
    margin: 0;
    overflow-wrap: anywhere;
}

.device-details {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 128px), 1fr));
    gap: 12px 16px;
    margin: 0;
}

.device-details dt {
    margin-bottom: 4px;
    color: var(--ft-secondary);
    font-size: 12px;
}

.device-details dd {
    margin: 0;
}

.device-directory {
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--ft-border);
}

.device-networks {
    grid-column: 1 / -1;
}

.device-networks p,
.device-networks ul {
    margin: 0;
}

.device-networks ul {
    padding: 0;
    list-style: none;
}

.device-network {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 2fr);
    gap: 8px 16px;
    align-items: baseline;
    padding-block: 8px;
}

.device-network + .device-network {
    border-top: 1px solid var(--ft-border);
}

.device-network-actions {
    justify-content: flex-end;
}

@media (max-width: 860px) {
    .device-detail {
        grid-template-columns: minmax(0, 1fr);
    }
}

@media (max-width: 480px) {
    .device-network {
        grid-template-columns: minmax(0, 1fr);
    }

    .device-network-actions {
        justify-content: flex-start;
    }
}
</style>
