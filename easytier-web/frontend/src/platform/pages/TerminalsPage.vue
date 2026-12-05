<script setup lang="ts">
import { ref, watch } from 'vue';
import QRCode from 'qrcode';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import Password from 'primevue/password';
import { api, type NodeInfo, type TerminalInfo } from '../api';
import { can, currentOrg, session } from '../session';
import { tr } from '../i18n';
import { copyText, formatTime, useConfirmDelete, useNotify } from '../use';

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
const keyState = (terminal: TerminalInfo) => !terminal.key_expires_at ? tr('devices.key_never')
    : terminal.key_expires_at <= Date.now() / 1000 ? tr('devices.key_expired')
        : formatTime(terminal.key_expires_at);
const warningText = (code: string) => code === 'disk_not_encrypted' ? tr('devices.warn_disk_not_encrypted') : tr('devices.warn_firewall_off');

function remove(terminal: TerminalInfo) {
    confirmDelete(terminal.name, async () => {
        try { await api.deleteTerminal(currentOrg.value!.id, terminal.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const adding = ref(false);
const busy = ref(false);
const form = ref({ name: '', password: '' });
const result = ref<{ name: string; config: string | null } | null>(null);
const qr = ref('');

function openAdd() {
    form.value = { name: '', password: '' };
    adding.value = true;
}

async function create() {
    const org = currentOrg.value;
    const user = session.user;
    const identifier = user?.email ?? user?.username ?? user?.phone;
    if (!org || !identifier || busy.value) return;
    busy.value = true;
    try {
        const name = form.value.name.trim() || 'terminal';
        const issued = await api.enrollTerminal({ org_id: org.id, identifier, password: form.value.password, name });
        const config = issued.wg_config;
        qr.value = config ? await QRCode.toDataURL(config, { margin: 1, width: 240, errorCorrectionLevel: 'L' }) : '';
        result.value = { name, config };
        adding.value = false;
        form.value.password = '';
        await load();
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function copyConfig() {
    if (result.value?.config && await copyText(result.value.config)) notify.ok(tr('terminals.copied'));
}

function downloadConfig() {
    if (!result.value?.config) return;
    const safe = result.value.name.replace(/[^A-Za-z0-9_-]+/g, '-').slice(0, 15) || 'terminal';
    const url = URL.createObjectURL(new Blob([result.value.config], { type: 'text/plain' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `${safe}.conf`;
    link.click();
    URL.revokeObjectURL(url);
}

function closeResult() {
    result.value = null;
    qr.value = '';
}

const rotating = ref<TerminalInfo | null>(null);
const rotated = ref('');

function openRotate(terminal: TerminalInfo) {
    rotating.value = terminal;
    rotated.value = '';
}

async function rotate() {
    if (!rotating.value) return;
    try {
        const result = await api.rotateTerminal(currentOrg.value!.id, rotating.value.id);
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
        <h1>{{ tr('terminals.title') }}</h1>
        <div class="ft-row">
            <Button v-if="currentOrg" :label="tr('terminals.add')" icon="pi pi-plus" size="small" data-testid="terminal-add" @click="openAdd" />
            <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        </div>
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card">
        <div v-if="!terminals.length" class="ft-empty">{{ tr('terminals.empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table">
            <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('terminals.protocol') }}</th><th>{{ tr('terminals.node') }}</th><th>{{ tr('common.status') }}</th><th>{{ tr('nodes.seen') }}</th><th>{{ tr('devices.key_expires') }}</th><th /></tr></thead>
            <tbody><tr v-for="terminal in terminals" :key="terminal.id">
                <td><RouterLink :to="{ name: 'p-device', params: { kind: 'terminal', deviceId: terminal.id } }">{{ terminal.name }}</RouterLink></td>
                <td><span class="ft-tag">{{ terminal.protocol }}</span></td>
                <td>{{ nodeName(terminal.node_id) }}</td>
                <td>
                    <span class="ft-tag" :class="terminal.status === 'active' ? 'ok' : 'warn'">{{ terminal.status }}</span>
                    <span v-if="terminal.alerted" class="ft-tag bad" style="margin-left: 6px">{{ tr('alerts.alerted') }}</span>
                    <span v-if="terminal.expires_at" class="ft-tag warn" style="margin-left: 6px" :title="formatTime(terminal.expires_at)" data-testid="terminal-temporary">{{ tr('devices.temporary') }}</span>
                    <div v-for="warning in terminal.warnings" :key="warning" style="margin-top: 4px"><span class="ft-tag bad">{{ warningText(warning) }}</span></div>
                </td>
                <td class="ft-muted">{{ formatTime(terminal.last_seen) }}</td>
                <td class="ft-muted">{{ keyState(terminal) }}</td>
                <td>
                    <Button v-if="mine(terminal)" icon="pi pi-key" text rounded severity="secondary" :aria-label="tr('devices.rotate')" data-testid="rotate-terminal" @click="openRotate(terminal)" />
                    <Button v-if="mine(terminal)" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(terminal)" />
                </td>
            </tr></tbody>
        </table></div>
    </section>

    <Dialog v-model:visible="adding" modal :header="tr('terminals.add')" style="width: 400px">
        <form class="ft-form" @submit.prevent="create">
            <p class="ft-muted" style="margin: 0">{{ tr('terminals.add_hint') }}</p>
            <div class="ft-field"><label>{{ tr('common.name') }}</label><InputText v-model="form.name" maxlength="100" :placeholder="tr('terminals.name_placeholder')" data-testid="terminal-name" /></div>
            <div class="ft-field"><label>{{ tr('terminals.password') }}</label><Password v-model="form.password" :feedback="false" toggle-mask fluid :input-props="{ autocomplete: 'current-password' }" /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="adding = false" />
                <Button type="submit" :label="tr('terminals.create')" :loading="busy" :disabled="!form.password" data-testid="terminal-create" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!result" modal :header="tr('terminals.config_title')" style="width: 560px; max-width: 95vw" @update:visible="v => { if (!v) closeResult(); }">
        <div v-if="result?.config" class="ft-form" data-testid="terminal-config">
            <p class="ft-muted" style="margin: 0"><i class="pi pi-exclamation-triangle" /> {{ tr('terminals.once') }}</p>
            <div style="display: flex; gap: 16px; flex-wrap: wrap; align-items: flex-start">
                <div v-if="qr" style="text-align: center">
                    <img :src="qr" width="240" height="240" alt="WireGuard QR" data-testid="terminal-qr" style="background: #fff; border-radius: 8px" />
                    <div class="ft-muted" style="font-size: 12px">{{ tr('terminals.scan') }}</div>
                </div>
                <pre data-testid="terminal-config-text" style="flex: 1; min-width: 200px; margin: 0; padding: 10px; overflow: auto; max-height: 380px; white-space: pre-wrap; overflow-wrap: anywhere; border: 1px solid var(--ft-border); border-radius: 8px; font-size: 12px; user-select: all">{{ result.config }}</pre>
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button :label="tr('terminals.copy')" icon="pi pi-copy" severity="secondary" size="small" @click="copyConfig" />
                <Button :label="tr('terminals.download')" icon="pi pi-download" size="small" data-testid="terminal-download" @click="downloadConfig" />
            </div>
        </div>
        <p v-else class="ft-muted" data-testid="terminal-no-node">{{ tr('terminals.no_node') }}</p>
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
