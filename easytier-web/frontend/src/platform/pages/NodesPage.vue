<script setup lang="ts">
import { ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import { api, type JoinKey, type NodeInfo } from '../api';
import { can, currentOrg, session } from '../session';
import { tr } from '../i18n';
import { copyText, formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const nodes = ref<NodeInfo[]>([]);
const keys = ref<JoinKey[]>([]);
const dialog = ref(false);
const created = ref('');
const editing = ref<NodeInfo | null>(null);
const wgPort = ref<number | null>(51820);
const form = ref<{ label: string; max_uses: number | null; days: number | null }>({ label: '', max_uses: null, days: null });

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        nodes.value = (await api.nodes(org.id)).nodes;
        keys.value = can.network() ? (await api.joinKeys(org.id)).keys : [];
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

async function approve(node: NodeInfo) {
    try { await api.approveNode(currentOrg.value!.id, node.id, {}); notify.ok(tr('common.saved')); await load(); } catch (error) { notify.fail(error); }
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

async function createKey() {
    try {
        const result = await api.createJoinKey(currentOrg.value!.id, {
            label: form.value.label.trim() || undefined,
            max_uses: form.value.max_uses,
            expires_in: form.value.days ? form.value.days * 86400 : null,
        });
        created.value = result.key;
        await load();
    } catch (error) { notify.fail(error); }
}

function openDialog() {
    created.value = '';
    form.value = { label: '', max_uses: null, days: null };
    dialog.value = true;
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
                    <td><strong>{{ node.name }}</strong></td>
                    <td>
                        <span class="ft-tag" :class="stateOf(node)[0]">{{ tr(stateOf(node)[1]) }}</span>
                        <span v-if="node.alerted" class="ft-tag bad" style="margin-left: 6px">{{ tr('alerts.alerted') }}</span>
                        <div v-for="warning in node.warnings" :key="warning" style="margin-top: 4px"><span class="ft-tag bad">{{ warningText(warning) }}</span></div>
                    </td>
                    <td>{{ node.os || tr('common.none') }}</td>
                    <td class="ft-mono">{{ node.version || tr('common.none') }}</td>
                    <td><span v-for="tag in node.tags" :key="tag" class="ft-tag">{{ tag }}</span></td>
                    <td>{{ node.load }}</td>
                    <td class="ft-muted">{{ formatTime(node.last_seen) }}</td>
                    <td class="ft-muted">{{ keyState(node) }}</td>
                    <td style="white-space: nowrap">
                        <template v-if="can.network()">
                            <Button v-if="node.status === 'pending'" size="small" :label="tr('nodes.approve')" text @click="approve(node)" />
                            <Button v-else size="small" :label="node.status === 'disabled' ? tr('nodes.enable') : tr('nodes.disable')" text severity="secondary" @click="toggle(node)" />
                            <Button icon="pi pi-pencil" text rounded severity="secondary" :aria-label="tr('nodes.edit')" data-testid="edit-node" @click="openEdit(node)" />
                            <Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(node)" />
                        </template>
                        <Button v-if="mayRotate(node)" icon="pi pi-key" text rounded severity="secondary" :aria-label="tr('devices.rotate')" data-testid="rotate-node" @click="openRotate(node)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>

        <section v-if="can.network()" class="ft-card">
            <div class="ft-row" style="margin-bottom: 10px"><h2 style="margin: 0; flex: 1">{{ tr('nodes.keys') }}</h2><Button icon="pi pi-plus" :label="tr('nodes.key_new')" size="small" data-testid="new-key" @click="openDialog" /></div>
            <div v-if="!keys.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('nodes.key_label') }}</th><th>{{ tr('nodes.key_uses') }}</th><th>{{ tr('members.expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="key in keys" :key="key.id">
                    <td>{{ key.label || tr('common.none') }}</td>
                    <td>{{ key.used_count }} / {{ key.max_uses ?? '∞' }}</td>
                    <td class="ft-muted">{{ key.expires_at ? formatTime(key.expires_at) : tr('common.none') }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeKey(key)" /></td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog :visible="!!editing" modal :header="tr('nodes.edit')" style="width: 380px" @update:visible="editing = null">
        <form class="ft-form" @submit.prevent="saveEdit">
            <div class="ft-field"><label>{{ tr('nodes.wg_port') }}</label><InputNumber v-model="wgPort" :min="1" :max="65535" :use-grouping="false" input-id="wg-port" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="editing = null" />
                <Button type="submit" :label="tr('common.save')" data-testid="save-node" />
            </div>
        </form>
    </Dialog>

    <Dialog v-model:visible="dialog" modal :header="tr('nodes.key_new')" style="width: 440px">
        <div v-if="created" class="ft-form">
            <p class="ft-muted" style="margin: 0">{{ tr('nodes.key_once') }}</p>
            <InputText :model-value="created" readonly class="ft-mono" data-testid="join-key-value" fluid />
            <Button icon="pi pi-copy" :label="tr('common.copy')" @click="copyKey" />
        </div>
        <form v-else class="ft-form" @submit.prevent="createKey">
            <div class="ft-field"><label>{{ tr('nodes.key_label') }}</label><InputText v-model="form.label" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.key_max') }}</label><InputNumber v-model="form.max_uses" :min="1" fluid /></div>
            <div class="ft-field"><label>{{ tr('nodes.key_days') }}</label><InputNumber v-model="form.days" :min="1" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="dialog = false" />
                <Button type="submit" :label="tr('common.create')" />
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
</template>
