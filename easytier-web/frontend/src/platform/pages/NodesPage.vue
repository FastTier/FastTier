<script setup lang="ts">
import { ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import ToggleSwitch from 'primevue/toggleswitch';
import MultiSelect from 'primevue/multiselect';
import Select from 'primevue/select';
import { api, type JoinKey, type Member, type Network, type NodeInfo, type NodeTemplate, type NodeTemplateConfig } from '../api';
import { can, currentOrg, session } from '../session';
import { tr } from '../i18n';
import { copyText, formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const nodes = ref<NodeInfo[]>([]);
const keys = ref<JoinKey[]>([]);
const templates = ref<NodeTemplate[]>([]);
const dialog = ref(false);
const created = ref('');
const editing = ref<NodeInfo | null>(null);
const wgPort = ref<number | null>(51820);
const form = ref<{ label: string; max_uses: number | null; days: number | null; device_days: number | null }>({ label: '', max_uses: null, days: null, device_days: null });

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        nodes.value = (await api.nodes(org.id)).nodes;
        keys.value = can.network() ? (await api.joinKeys(org.id)).keys : [];
        templates.value = can.network() ? (await api.nodeTemplates(org.id)).templates : [];
    } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

const stateOf = (node: NodeInfo) => node.status === 'pending' ? ['warn', 'common.pending'] as const
    : node.status === 'disabled' ? ['bad', 'common.disabled'] as const
        : node.online ? ['ok', 'common.online'] as const : ['', 'common.offline'] as const;

const mayRotate = (node: NodeInfo) => can.network() || node.owner_user_id === session.user?.id;
const keyState = (node: NodeInfo) => !node.key_expires_at ? tr('devices.key_never')
    : node.key_expires_at <= Date.now() / 1000 ? tr('devices.key_expired')
        : formatTime(node.key_expires_at);
const warningText = (code: string) => code === 'disk_not_encrypted' ? tr('devices.warn_disk_not_encrypted') : tr('devices.warn_firewall_off');
const upgradeTag = (node: NodeInfo) => node.upgrade?.status === 'downloaded' ? ['ok', 'nodes.upgrade_downloaded'] as const
    : node.upgrade?.status === 'failed' ? ['bad', 'nodes.upgrade_failed'] as const
        : ['warn', 'nodes.upgrade_pending'] as const;

const upgrading = ref<NodeInfo | null>(null);
const upgradeForm = ref({ version: '', url: '', sha256: '' });

function openUpgrade(node: NodeInfo) {
    upgrading.value = node;
    upgradeForm.value = { version: node.upgrade?.version ?? '', url: node.upgrade?.url ?? '', sha256: node.upgrade?.sha256 ?? '' };
}

async function queueUpgrade() {
    if (!upgrading.value) return;
    const form = upgradeForm.value;
    const version = form.version.trim();
    const url = form.url.trim();
    const sha256 = form.sha256.trim();
    if (!version || !url || !/^[0-9a-fA-F]{64}$/.test(sha256)) { notify.fail({ code: 'invalid_request' }); return; }
    try {
        await api.requestNodeUpgrade(currentOrg.value!.id, upgrading.value.id, { version, url, sha256 });
        upgrading.value = null;
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

function cancelUpgrade(node: NodeInfo) {
    confirmDelete(node.name, async () => {
        try { await api.cancelNodeUpgrade(currentOrg.value!.id, node.id); notify.ok(tr('common.saved')); await load(); } catch (error) { notify.fail(error); }
    });
}

const approval = ref<{ orgId: string; node: NodeInfo; networks: Network[]; members: Member[] } | null>(null);
const approvalNetworks = ref<string[]>([]);
const approvalOwner = ref<string | null>(null);
const approving = ref(false);
watch(() => currentOrg.value?.id, () => { approval.value = null; });

async function openApproval(node: NodeInfo) {
    const orgId = currentOrg.value?.id;
    if (!orgId || approving.value) return;
    approving.value = true;
    try {
        const [{ networks }, { members }] = await Promise.all([api.networks(orgId), api.members(orgId)]);
        if (currentOrg.value?.id !== orgId) return;
        approvalNetworks.value = [];
        approvalOwner.value = null;
        approval.value = { orgId, node, networks, members };
    } catch (error) { notify.fail(error); }
    finally { approving.value = false; }
}

async function approve() {
    const target = approval.value;
    if (!target || approving.value || currentOrg.value?.id !== target.orgId) return;
    approving.value = true;
    try {
        await api.approveNode(target.orgId, target.node.id, {
            network_ids: approvalNetworks.value,
            owner_user_id: approvalOwner.value ?? undefined,
        });
        if (currentOrg.value?.id === target.orgId) {
            approval.value = null;
            notify.ok(tr('common.saved'));
            await load();
        }
    } catch (error) { notify.fail(error); }
    finally { approving.value = false; }
}

async function toggle(node: NodeInfo) {
    try {
        await api.updateNode(currentOrg.value!.id, node.id, { status: node.status === 'disabled' ? 'active' : 'disabled' });
        await load();
    } catch (error) { notify.fail(error); }
}

function openEdit(node: NodeInfo) {
    editing.value = node;
    wgPort.value = node.wg_port;
}

async function saveEdit() {
    if (!editing.value || !wgPort.value) return;
    try {
        await api.updateNode(currentOrg.value!.id, editing.value.id, { wg_port: wgPort.value });
        editing.value = null;
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

function remove(node: NodeInfo) {
    confirmDelete(node.name, async () => {
        try { await api.deleteNode(currentOrg.value!.id, node.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const keyNetworks = ref<Network[]>([]);
const keyNetworkIds = ref<string[]>([]);
const keyOrgId = ref('');
const keyBusy = ref(false);
watch(() => currentOrg.value?.id, () => {
    dialog.value = false;
    created.value = '';
});

async function createKey() {
    const orgId = keyOrgId.value;
    if (keyBusy.value || currentOrg.value?.id !== orgId) return;
    keyBusy.value = true;
    try {
        const result = await api.createJoinKey(orgId, {
            label: form.value.label.trim() || undefined,
            network_ids: keyNetworkIds.value,
            max_uses: form.value.max_uses,
            expires_in: form.value.days ? form.value.days * 86400 : null,
            device_ttl: form.value.device_days ? form.value.device_days * 86400 : null,
        });
        if (currentOrg.value?.id === orgId && dialog.value) {
            created.value = result.key;
        }
    } catch (error) { notify.fail(error); }
    finally { keyBusy.value = false; }
    if (currentOrg.value?.id === orgId) await load();
}

async function openDialog() {
    const orgId = currentOrg.value?.id;
    if (!orgId || keyBusy.value) return;
    keyBusy.value = true;
    try {
        const { networks } = await api.networks(orgId);
        if (currentOrg.value?.id !== orgId) return;
        keyOrgId.value = orgId;
        keyNetworks.value = networks;
        keyNetworkIds.value = [];
        created.value = '';
        form.value = { label: '', max_uses: null, days: null, device_days: null };
        dialog.value = true;
    } catch (error) { notify.fail(error); }
    finally { keyBusy.value = false; }
}

function removeKey(key: JoinKey) {
    confirmDelete(key.label || key.id.slice(0, 8), async () => {
        try { await api.deleteJoinKey(currentOrg.value!.id, key.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function copyKey() {
    if (await copyText(created.value)) notify.ok(tr('common.copied'));
}

const rotating = ref<NodeInfo | null>(null);
const rotated = ref('');

function openRotate(node: NodeInfo) {
    rotating.value = node;
    rotated.value = '';
}

async function rotate() {
    if (!rotating.value) return;
    try {
        const result = await api.rotateNode(currentOrg.value!.id, rotating.value.id);
        rotated.value = result.device_token;
        notify.ok(tr('devices.rotated'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function copyRotated() {
    if (await copyText(rotated.value)) notify.ok(tr('common.copied'));
}

const templateDialog = ref(false);
const editingTemplate = ref<NodeTemplate | null>(null);
const templateForm = ref({ name: '', allow_relay: true, allow_terminal: true, max_terminals: null as number | null, tags: '' });

const policyText = (config: NodeTemplateConfig) => tr('templates.summary', {
    relay: config.allow_relay ? tr('templates.on') : tr('templates.off'),
    terminal: config.allow_terminal ? tr('templates.on') : tr('templates.off'),
    max: config.max_terminals === null ? tr('templates.unlimited') : String(config.max_terminals),
    tags: config.tags.length ? config.tags.join(', ') : tr('common.none'),
});

function openTemplate(template?: NodeTemplate) {
    editingTemplate.value = template ?? null;
    templateForm.value = template
        ? { name: template.name, allow_relay: template.config.allow_relay, allow_terminal: template.config.allow_terminal, max_terminals: template.config.max_terminals, tags: template.config.tags.join(', ') }
        : { name: '', allow_relay: true, allow_terminal: true, max_terminals: null, tags: '' };
    templateDialog.value = true;
}

async function saveTemplate() {
    const org = currentOrg.value;
    if (!org) return;
    const form = templateForm.value;
    const name = form.name.trim();
    if (!name) { notify.fail({ code: 'invalid_name' }); return; }
    const config: NodeTemplateConfig = {
        allow_relay: form.allow_relay,
        allow_terminal: form.allow_terminal,
        max_terminals: form.max_terminals,
        tags: form.tags.split(',').map(tag => tag.trim()).filter(Boolean),
    };
    try {
        if (editingTemplate.value) await api.updateNodeTemplate(org.id, editingTemplate.value.id, { name, config });
        else await api.createNodeTemplate(org.id, { name, config });
        templateDialog.value = false;
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

function removeTemplate(template: NodeTemplate) {
    confirmDelete(template.name, async () => {
        try { await api.deleteNodeTemplate(currentOrg.value!.id, template.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function applyTemplate(template: NodeTemplate) {
    const org = currentOrg.value;
    if (!org || !nodes.value.length) return;
    try {
        const result = await api.applyNodeTemplate(org.id, template.id, nodes.value.map(node => node.id));
        notify.ok(tr('templates.applied', { count: result.applied }));
        await load();
    } catch (error) { notify.fail(error); }
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('nodes.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <template v-else>
        <section class="ft-card">
            <div v-if="!nodes.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('common.status') }}</th><th>{{ tr('nodes.os') }}</th><th>{{ tr('nodes.version') }}</th><th>{{ tr('nodes.tags') }}</th><th>{{ tr('nodes.load') }}</th><th>{{ tr('nodes.seen') }}</th><th>{{ tr('devices.key_expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="node in nodes" :key="node.id">
                    <td><RouterLink :to="{ name: 'p-device', params: { kind: 'node', deviceId: node.id } }">{{ node.name }}</RouterLink></td>
                    <td>
                        <span class="ft-tag" :class="stateOf(node)[0]">{{ tr(stateOf(node)[1]) }}</span>
                        <span v-if="node.alerted" class="ft-tag bad" style="margin-left: 6px">{{ tr('alerts.alerted') }}</span>
                        <span v-if="node.expires_at" class="ft-tag warn" style="margin-left: 6px" :title="formatTime(node.expires_at)" data-testid="node-temporary">{{ tr('devices.temporary') }}</span>
                        <div v-for="warning in node.warnings" :key="warning" style="margin-top: 4px"><span class="ft-tag bad">{{ warningText(warning) }}</span></div>
                    </td>
                    <td>{{ node.os || tr('common.none') }}</td>
                    <td class="ft-mono">{{ node.version || tr('common.none') }}
                        <div v-if="node.upgrade" style="margin-top: 4px">
                            <span class="ft-tag" :class="upgradeTag(node)[0]" :title="node.upgrade.detail || node.upgrade.url" data-testid="node-upgrade-status">{{ node.upgrade.version }} · {{ tr(upgradeTag(node)[1]) }}</span>
                        </div>
                    </td>
                    <td><span v-for="tag in node.tags" :key="tag" class="ft-tag">{{ tag }}</span></td>
                    <td>{{ node.load }}</td>
                    <td class="ft-muted">{{ formatTime(node.last_seen) }}</td>
                    <td class="ft-muted">{{ keyState(node) }}</td>
                    <td style="white-space: nowrap">
                        <template v-if="can.network()">
                            <Button v-if="node.status === 'pending'" size="small" :label="tr('nodes.approve')" text @click="openApproval(node)" />
                            <Button v-else size="small" :label="node.status === 'disabled' ? tr('nodes.enable') : tr('nodes.disable')" text severity="secondary" @click="toggle(node)" />
                            <Button icon="pi pi-cloud-upload" text rounded severity="secondary" :aria-label="tr('nodes.upgrade')" data-testid="upgrade-node" @click="openUpgrade(node)" />
                            <Button v-if="node.upgrade" icon="pi pi-times" text rounded severity="danger" :aria-label="tr('nodes.upgrade_cancel')" data-testid="upgrade-cancel" @click="cancelUpgrade(node)" />
                            <Button icon="pi pi-pencil" text rounded severity="secondary" :aria-label="tr('nodes.edit')" data-testid="edit-node" @click="openEdit(node)" />
                            <Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(node)" />
                        </template>
                        <Button v-if="mayRotate(node)" icon="pi pi-key" text rounded severity="secondary" :aria-label="tr('devices.rotate')" data-testid="rotate-node" @click="openRotate(node)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>

        <section v-if="can.network()" class="ft-card" data-testid="node-templates">
            <div class="ft-row" style="margin-bottom: 10px"><h2 style="margin: 0; flex: 1">{{ tr('templates.title') }}</h2><Button icon="pi pi-plus" :label="tr('templates.new')" size="small" data-testid="new-template" @click="openTemplate()" /></div>
            <div v-if="!templates.length" class="ft-empty">{{ tr('templates.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('templates.name') }}</th><th>{{ tr('templates.policy') }}</th><th /></tr></thead>
                <tbody><tr v-for="template in templates" :key="template.id" :data-template="template.name">
                    <td>{{ template.name }}</td>
                    <td class="ft-muted">{{ policyText(template.config) }}</td>
                    <td style="white-space: nowrap">
                        <Button size="small" severity="secondary" :label="tr('templates.apply')" data-testid="apply-template" @click="applyTemplate(template)" />
                        <Button icon="pi pi-pencil" text rounded severity="secondary" :aria-label="tr('templates.edit')" data-testid="edit-template" @click="openTemplate(template)" />
                        <Button icon="pi pi-trash" text rounded severity="danger" :aria-label="tr('common.delete')" data-testid="delete-template" @click="removeTemplate(template)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>

        <section v-if="can.network()" class="ft-card">
            <div class="ft-row" style="margin-bottom: 10px"><h2 style="margin: 0; flex: 1">{{ tr('nodes.keys') }}</h2><Button icon="pi pi-plus" :label="tr('nodes.key_new')" size="small" data-testid="new-key" @click="openDialog" /></div>
            <div v-if="!keys.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('nodes.key_label') }}</th><th>{{ tr('nodes.key_uses') }}</th><th>{{ tr('nodes.key_device_ttl') }}</th><th>{{ tr('members.expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="key in keys" :key="key.id">
                    <td>{{ key.label || tr('common.none') }}</td>
                    <td>{{ key.used_count }} / {{ key.max_uses ?? '∞' }}</td>
                    <td class="ft-muted">{{ key.device_ttl ? `${Math.round(key.device_ttl / 86400)} d` : tr('common.none') }}</td>
                    <td class="ft-muted">{{ key.expires_at ? formatTime(key.expires_at) : tr('common.none') }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeKey(key)" /></td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog :visible="!!approval" modal :header="tr('nodes.approve')" style="width: min(480px, 94vw)" @update:visible="visible => { if (!visible && !approving) approval = null; }">
        <form v-if="approval" class="ft-form" @submit.prevent="approve">
            <strong>{{ approval.node.name }}</strong>
            <div class="ft-field">
                <label for="approval-owner">{{ tr('terminals.owner') }}</label>
                <Select v-model="approvalOwner" :options="approval.members" :option-label="(member: Member) => member.email || member.username || member.display_name" option-value="id" input-id="approval-owner" :placeholder="tr('common.none')" :disabled="approving" data-testid="approval-owner" show-clear filter fluid />
            </div>
            <div class="ft-field">
                <label for="approval-networks">{{ tr('nav.networks') }}</label>
                <MultiSelect v-model="approvalNetworks" :options="approval.networks" option-label="name" option-value="id" input-id="approval-networks" :disabled="approving" data-testid="approval-networks" fluid />
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text :disabled="approving" @click="approval = null" />
                <Button type="submit" :label="tr('nodes.approve')" :loading="approving" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!upgrading" modal :header="tr('nodes.upgrade')" style="width: min(520px, 94vw)" @update:visible="value => { if (!value) upgrading = null; }">
        <form class="ft-form" @submit.prevent="queueUpgrade">
            <p class="ft-muted" style="margin: 0">{{ tr('nodes.upgrade_hint') }}</p>
            <div class="ft-field"><label>{{ tr('nodes.upgrade_version') }}</label><InputText v-model="upgradeForm.version" maxlength="64" data-testid="upgrade-version" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.upgrade_url') }}</label><InputText v-model="upgradeForm.url" maxlength="2048" data-testid="upgrade-url" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.upgrade_sha256') }}</label><InputText v-model="upgradeForm.sha256" maxlength="64" class="ft-mono" data-testid="upgrade-sha256" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="upgrading = null" />
                <Button type="submit" :label="tr('common.save')" data-testid="upgrade-save" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!editing" modal :header="tr('nodes.edit')" style="width: 380px" @update:visible="editing = null">
        <form class="ft-form" @submit.prevent="saveEdit">
            <div class="ft-field"><label>{{ tr('nodes.wg_port') }}</label><InputNumber v-model="wgPort" :min="1" :max="65535" :use-grouping="false" input-id="wg-port" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="editing = null" />
                <Button type="submit" :label="tr('common.save')" data-testid="save-node" />
            </div>
        </form>
    </Dialog>

    <Dialog v-model:visible="dialog" modal :closable="!keyBusy" :close-on-escape="!keyBusy" :header="tr('nodes.key_new')" style="width: min(440px, 94vw)">
        <div v-if="created" class="ft-form">
            <p class="ft-muted" style="margin: 0">{{ tr('nodes.key_once') }}</p>
            <InputText :model-value="created" readonly class="ft-mono" data-testid="join-key-value" fluid />
            <Button icon="pi pi-copy" :label="tr('common.copy')" @click="copyKey" />
        </div>
        <form v-else class="ft-form" @submit.prevent="createKey">
            <div class="ft-field"><label>{{ tr('nodes.key_label') }}</label><InputText v-model="form.label" fluid /></div>
            <div class="ft-field">
                <label for="join-key-networks">{{ tr('nav.networks') }}</label>
                <MultiSelect v-model="keyNetworkIds" :options="keyNetworks" option-label="name" option-value="id" input-id="join-key-networks" data-testid="join-key-networks" :disabled="keyBusy" fluid />
            </div>
            <div class="ft-field"><label>{{ tr('nodes.key_max') }}</label><InputNumber v-model="form.max_uses" :min="1" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.key_days') }}</label><InputNumber v-model="form.days" :min="1" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.key_device_days') }}</label><InputNumber v-model="form.device_days" :min="1" :max="30" data-testid="join-key-device-days" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text :disabled="keyBusy" @click="dialog = false" />
                <Button type="submit" :label="tr('common.create')" :loading="keyBusy" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!rotating" modal :header="tr('devices.rotate')" style="width: 480px; max-width: 95vw" @update:visible="value => { if (!value) rotating = null; }">
        <div class="ft-form">
            <template v-if="rotated">
                <p class="ft-muted" style="margin: 0">{{ tr('devices.rotate_once') }}</p>
                <InputText :model-value="rotated" readonly class="ft-mono" data-testid="rotated-token" fluid />
                <Button icon="pi pi-copy" :label="tr('common.copy')" @click="copyRotated" />
            </template>
            <template v-else>
                <p class="ft-muted" style="margin: 0">{{ tr('devices.rotate_hint') }}</p>
                <div class="ft-row" style="justify-content: flex-end">
                    <Button :label="tr('common.cancel')" severity="secondary" text @click="rotating = null" />
                    <Button :label="tr('devices.rotate')" data-testid="rotate-confirm" @click="rotate" />
                </div>
            </template>
        </div>
    </Dialog>

    <Dialog v-model:visible="templateDialog" modal :header="tr('templates.dialog')" style="width: min(520px, 94vw)">
        <form class="ft-form" @submit.prevent="saveTemplate">
            <div class="ft-field"><label>{{ tr('templates.name') }}</label><InputText v-model="templateForm.name" maxlength="40" data-testid="template-name" fluid /></div>
            <div class="ft-field"><label>{{ tr('templates.max_terminals') }}</label><InputNumber v-model="templateForm.max_terminals" :min="0" :max="10000" :use-grouping="false" data-testid="template-max-terminals" fluid /></div>
            <div class="ft-field"><label>{{ tr('templates.tags') }}</label><InputText v-model="templateForm.tags" :placeholder="tr('templates.tags_hint')" data-testid="template-tags" fluid /></div>
            <div class="ft-row" style="gap: 20px">
                <label class="ft-row" style="gap: 8px"><ToggleSwitch v-model="templateForm.allow_relay" data-testid="template-relay" /> {{ tr('templates.relay') }}</label>
                <label class="ft-row" style="gap: 8px"><ToggleSwitch v-model="templateForm.allow_terminal" data-testid="template-terminal" /> {{ tr('templates.terminal') }}</label>
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="templateDialog = false" />
                <Button type="submit" :label="tr('common.save')" data-testid="template-save" />
            </div>
        </form>
    </Dialog>
</template>
