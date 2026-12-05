<script setup lang="ts">
import { nextTick, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import Select from 'primevue/select';
import { api, type NodeInfo, type SshChunk, type SshSession } from '../api';
import { can, currentOrg, session as identity } from '../session';
import { tr } from '../i18n';
import { formatTime, useConfirmDelete, useNotify } from '../use';

const route = useRoute();
const router = useRouter();
const notify = useNotify();
const confirmDelete = useConfirmDelete();
const sessions = ref<SshSession[]>([]);
const nodes = ref<NodeInfo[]>([]);
const busy = ref(false);
const adding = ref(false);
const form = ref({ device_id: '', target: '', title: '' });

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        const [list, fleet] = await Promise.all([api.sshSessions(org.id), api.nodes(org.id)]);
        if (currentOrg.value?.id !== org.id) return;
        sessions.value = can.network() ? list.sessions : list.sessions.filter(s => s.mode === 'member_local'
            && s.user_id === identity.user?.id && s.org_id === org.id
            && fleet.nodes.some(n => n.id === s.device_id && n.local_ssh_allowed === true));
        nodes.value = fleet.nodes;
    } catch (error) {
        if (currentOrg.value?.id !== org.id) return;
        nodes.value = [];
        sessions.value = [];
        adding.value = false;
        closeViewer();
        notify.fail(error);
    }
}

const nodeOptions = () => nodes.value.map(node => ({ label: `${node.name}${node.online ? '' : ' (offline)'}`, value: node.id }));

function openAdd() {
    form.value = { device_id: nodeOptions()[0]?.value ?? '', target: '', title: '' };
    adding.value = true;
}

watch([() => route.query.device, () => route.query.org, nodes], ([id, org, fleet]) => {
    if (route.name !== 'p-ssh' || org !== currentOrg.value?.id) return;
    const device = fleet.find(node => node.id === id && node.online && node.status === 'active' && (can.network() || (node.local_ssh_allowed === true && node.local_ssh_ready === true)));
    if (!device) return;
    form.value = { device_id: device.id, target: 'localhost', title: device.name };
    adding.value = true;
    const { device: _device, org: _org, ...query } = route.query;
    void router.replace({ query });
}, { immediate: true });

const targetLooksValid = () => /^([A-Za-z0-9._-]{1,64}@)?[A-Za-z0-9._-]{1,253}(:\d{1,5})?$/.test(form.value.target.trim()) && !form.value.target.trim().startsWith('-');

async function create() {
    const org = currentOrg.value;
    const target = form.value.target.trim();
    const device_id = form.value.device_id;
    const admin = can.network();
    if (!org || busy.value || !device_id) return;
    if (admin ? !targetLooksValid() : !nodes.value.some(n => n.id === device_id && n.online && n.status === 'active' && n.local_ssh_allowed === true && n.local_ssh_ready === true)) return;
    busy.value = true;
    try {
        const created = await api.createSshSession(org.id, admin ? { device_id, target, title: form.value.title.trim() } : { device_id, mode: 'member_local' });
        if (currentOrg.value?.id !== org.id) return;
        adding.value = false;
        notify.ok(tr('ssh.pending'));
        await load();
        if (currentOrg.value?.id === org.id && sessions.value.some(s => s.id === created.id)) await open(created);
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

// ---------------------------------------------------------------- recording
const viewing = ref<SshSession | null>(null);
const transcript = ref('');
const terminal = ref<HTMLElement | null>(null);
const typed = ref('');
let outputCursor = 0;
let inputCursor = 0;
let timer: number | null = null;

watch([() => currentOrg.value?.id, () => currentOrg.value?.role, () => identity.user?.id], () => {
    adding.value = false;
    closeViewer();
    nodes.value = [];
    sessions.value = [];
    void load();
}, { immediate: true });

const decoder = new TextDecoder();

function decode(chunks: SshChunk[]): string {
    let text = '';
    for (const chunk of chunks) {
        const bytes = Uint8Array.from(atob(chunk.data), char => char.charCodeAt(0));
        text += decoder.decode(bytes);
    }
    return text;
}

async function scrollToBottom() {
    await nextTick();
    if (terminal.value) terminal.value.scrollTop = terminal.value.scrollHeight;
}

async function open(session: SshSession) {
    viewing.value = session;
    transcript.value = '';
    typed.value = '';
    outputCursor = 0;
    inputCursor = 0;
    await refresh(true);
    await scrollToBottom();
}

async function refresh(first = false) {
    const org = currentOrg.value;
    const session = viewing.value;
    if (!org || !session) return;
    try {
        const detail = await api.sshSession(org.id, session.id, first ? 0 : outputCursor, first ? 0 : inputCursor);
        if (currentOrg.value?.id !== org.id || viewing.value?.id !== session.id) return;
        if (!detail.output.length && !detail.input.length && !first) {
            viewing.value = detail.session;
            if (detail.session.status === 'closed') stopPolling();
            return;
        }
        for (const chunk of detail.output) outputCursor = Math.max(outputCursor, chunk.seq);
        for (const chunk of detail.input) inputCursor = Math.max(inputCursor, chunk.seq);
        viewing.value = detail.session;
        const next = decode(detail.output);
        if (next) {
            transcript.value += next;
            await scrollToBottom();
        }
        if (detail.session.status === 'closed') stopPolling();
        else startPolling();
    } catch (error) {
        if (currentOrg.value?.id !== org.id || viewing.value?.id !== session.id) return;
        closeViewer();
        sessions.value = sessions.value.filter(s => s.id !== session.id);
        notify.fail(error);
    }
}

function startPolling() {
    if (timer !== null) return;
    timer = window.setInterval(() => { void refresh(); }, 1000);
}

function stopPolling() {
    if (timer !== null) { window.clearInterval(timer); timer = null; }
}

onUnmounted(stopPolling);

async function send() {
    const org = currentOrg.value;
    const session = viewing.value;
    const text = typed.value;
    if (!org || !session || session.status !== 'open' || !text) return;
    try {
        const bytes = new TextEncoder().encode(`${text}\r`);
        let binary = '';
        for (const byte of bytes) binary += String.fromCharCode(byte);
        await api.sendSshInput(org.id, session.id, btoa(binary));
        typed.value = '';
    } catch (error) { notify.fail(error); }
}

async function closeSession() {
    const org = currentOrg.value;
    const session = viewing.value;
    if (!org || !session) return;
    try {
        viewing.value = await api.closeSshSession(org.id, session.id);
        stopPolling();
        await load();
    } catch (error) { notify.fail(error); }
}

function remove(session: SshSession) {
    const org = currentOrg.value;
    if (!org) return;
    confirmDelete(session.target, async () => {
        try {
            await api.deleteSshSession(org.id, session.id);
            if (viewing.value?.id === session.id) { stopPolling(); viewing.value = null; }
            await load();
        } catch (error) { notify.fail(error); }
    });
}

function statusLabel(status: SshSession['status']) {
    return status === 'open' ? tr('ssh.open') : status === 'pending' ? tr('ssh.pending') : tr('ssh.closed');
}

function closeViewer() {
    stopPolling();
    viewing.value = null;
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('ssh.title') }}</h1>
        <div class="ft-row">
            <Button v-if="currentOrg && can.network()" :label="tr('ssh.new')" icon="pi pi-plus" size="small" data-testid="ssh-add" @click="openAdd" />
            <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        </div>
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card">
        <p class="ft-muted" style="margin: 0 0 12px">{{ tr(can.network() ? 'ssh.hint' : 'ssh.mine') }}</p>
        <div v-if="!sessions.length" class="ft-empty">{{ tr('ssh.empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="ssh-table">
            <thead><tr>
                <th>{{ tr('ssh.target') }}</th><th>{{ tr('ssh.node') }}</th><th>{{ tr('ssh.user') }}</th>
                <th>{{ tr('ssh.status') }}</th><th>{{ tr('ssh.bytes') }}</th><th>{{ tr('ssh.created') }}</th><th />
            </tr></thead>
            <tbody><tr v-for="session in sessions" :key="session.id" data-testid="ssh-row">
                <td>
                    <Button link size="small" class="ft-mono" style="padding: 0" data-testid="ssh-open" @click="open(session)">
                        {{ session.target }}
                    </Button>
                    <div v-if="session.title" class="ft-muted" style="font-size: 12px">{{ session.title }}</div>
                </td>
                <td>{{ session.device_name ?? '—' }}</td>
                <td>{{ session.user ?? '—' }}</td>
                <td>
                    <span class="ft-tag" :class="session.status === 'open' ? 'ok' : session.status === 'pending' ? 'warn' : ''" data-testid="ssh-status">
                        {{ statusLabel(session.status) }}
                    </span>
                    <span v-if="session.exit_code !== null" class="ft-muted" style="margin-left: 6px">{{ tr('ssh.exit_code', { code: session.exit_code }) }}</span>
                </td>
                <td class="ft-muted">{{ tr('ssh.bytes_value', { count: session.output_bytes, input: session.input_bytes }) }}</td>
                <td class="ft-muted">{{ formatTime(session.created_at) }}</td>
                <td>
                    <Button v-if="can.network()" icon="pi pi-trash" text rounded severity="danger" :aria-label="tr('common.delete')" data-testid="ssh-delete" @click="remove(session)" />
                </td>
            </tr></tbody>
        </table></div>
    </section>

    <Dialog v-if="!can.network()" v-model:visible="adding" modal :header="tr('ssh.local')">
        <p>{{ tr('ssh.local_confirm', { name: nodes.find(n => n.id === form.device_id)?.name ?? '' }) }}</p>
        <template #footer>
            <Button text severity="secondary" :label="tr('common.cancel')" @click="adding = false" />
            <Button :loading="busy" :label="tr('ssh.local')" data-testid="ssh-local-create" @click="create" />
        </template>
    </Dialog>
    <Dialog v-else v-model:visible="adding" modal :header="tr('ssh.new')" style="width: 480px; max-width: 95vw">
        <form class="ft-form" @submit.prevent="create">
            <div class="ft-field">
                <label>{{ tr('ssh.node') }}</label>
                <Select v-model="form.device_id" :options="nodeOptions()" optionLabel="label" optionValue="value" data-testid="ssh-node" />
            </div>
            <div class="ft-field">
                <label>{{ tr('ssh.target') }}</label>
                <InputText v-model="form.target" :placeholder="tr('ssh.target_placeholder')" maxlength="200" data-testid="ssh-target" />
                <small v-if="form.target && !targetLooksValid()" class="ft-muted">{{ tr('ssh.target_invalid') }}</small>
            </div>
            <div class="ft-field">
                <label>{{ tr('ssh.session_title') }}</label>
                <InputText v-model="form.title" :placeholder="tr('ssh.session_title_placeholder')" maxlength="100" data-testid="ssh-label" />
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="adding = false" />
                <Button type="submit" :label="tr('common.create')" :loading="busy" :disabled="!form.device_id || !targetLooksValid()" data-testid="ssh-create" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!viewing" modal :header="viewing?.target ?? ''" style="width: 820px; max-width: 96vw" @update:visible="value => { if (!value) closeViewer(); }">
        <div v-if="viewing" class="ft-form">
            <div class="ft-row" style="justify-content: space-between">
                <span class="ft-tag" :class="viewing.status === 'open' ? 'ok' : viewing.status === 'pending' ? 'warn' : ''">{{ statusLabel(viewing.status) }}</span>
                <span class="ft-muted">{{ tr('ssh.bytes_value', { count: viewing.output_bytes, input: viewing.input_bytes }) }}</span>
                <Button v-if="viewing.status !== 'closed'" :label="tr('ssh.close')" icon="pi pi-stop" severity="secondary" size="small" data-testid="ssh-close" @click="closeSession" />
            </div>
            <p v-if="viewing.status === 'pending'" class="ft-muted" style="margin: 0">{{ tr('ssh.pending_hint') }}</p>
            <pre ref="terminal" class="ssh-terminal" data-testid="ssh-terminal">{{ transcript || tr('ssh.no_output') }}</pre>
            <form v-if="viewing.status === 'open'" class="ft-row" style="gap: 8px" @submit.prevent="send">
                <InputText v-model="typed" class="ft-mono" style="flex: 1" :placeholder="tr('ssh.input_placeholder')" data-testid="ssh-input" />
                <Button type="submit" :label="tr('ssh.send')" icon="pi pi-send" size="small" :disabled="!typed" data-testid="ssh-send" />
            </form>
        </div>
    </Dialog>
</template>

<style scoped>
.ssh-terminal {
    margin: 0;
    padding: 12px;
    min-height: 240px;
    max-height: 52vh;
    overflow: auto;
    border-radius: 8px;
    background: #0f1419;
    color: #d6e2ea;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
}
</style>
