<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import { api, type NodeInfo, type SshChunk, type SshSession } from '../api';
import { can, currentOrg, session as identity } from '../session';
import { tr } from '../i18n';
import { formatTime, useConfirmDelete, useNotify } from '../use';

const route = useRoute();
const notify = useNotify();
const confirmDelete = useConfirmDelete();
const sessions = ref<SshSession[]>([]);
const node = ref<NodeInfo>();
const busy = ref(false);
const loading = ref(false);
const failed = ref(false);
const adding = ref(false);
const form = ref({ target: '', title: '' });
const orgId = computed(() => currentOrg.value?.id);
const id = computed(() => typeof route.params.id === 'string' ? route.params.id : undefined);
const scope = computed(() => {
    const org = orgId.value;
    if (route.name !== 'p-node-ssh' || !org || !id.value || (route.query.org !== undefined && route.query.org !== org)) return '';
    return `${org}:${id.value}:${currentOrg.value?.role}:${identity.user?.id}`;
});
const loadedScope = ref('');
const accessible = computed(() => !!scope.value && loadedScope.value === scope.value && !!node.value);
const canStart = computed(() => accessible.value && node.value?.online && node.value.status === 'active'
    && (can.network() || (node.value.local_ssh_allowed === true && node.value.local_ssh_ready === true)));

let loadVersion = 0;
async function load(autoOpen = false) {
    const org = orgId.value;
    const nodeId = id.value;
    const context = scope.value;
    const version = ++loadVersion;
    const isCurrent = () => version === loadVersion && scope.value === context;
    loading.value = !!context;
    failed.value = false;
    if (!org || !nodeId || !context) return;
    try {
        const { nodes } = await api.nodes(org);
        const selected = nodes.find(item => item.id === nodeId);
        if (!isCurrent()) return;
        if (!selected || (!can.network() && selected.local_ssh_allowed !== true)) {
            node.value = undefined;
            sessions.value = [];
            adding.value = false;
            closeViewer();
            return;
        }
        const { sessions: list } = await api.sshSessions(org);
        if (!isCurrent()) return;
        sessions.value = list.filter(entry => entry.device_id === nodeId && entry.org_id === org
            && (can.network() || (entry.mode === 'member_local' && entry.user_id === identity.user?.id)));
        node.value = selected;
        loadedScope.value = context;
        if (autoOpen) openAdd();
    } catch (error) {
        if (!isCurrent()) return;
        failed.value = true;
        node.value = undefined;
        sessions.value = [];
        adding.value = false;
        closeViewer();
        notify.fail(error);
    } finally {
        if (isCurrent()) loading.value = false;
    }
}

function openAdd() {
    if (!canStart.value || !node.value) return;
    form.value = { target: 'localhost', title: node.value.name };
    adding.value = true;
}

const targetLooksValid = () => /^([A-Za-z0-9._-]{1,64}@)?[A-Za-z0-9._-]{1,253}(:\d{1,5})?$/.test(form.value.target.trim()) && !form.value.target.trim().startsWith('-');

async function create() {
    const org = currentOrg.value;
    const target = form.value.target.trim();
    const device_id = node.value?.id;
    const context = scope.value;
    const admin = can.network();
    if (!org || busy.value || !device_id || !canStart.value || (admin && !targetLooksValid())) return;
    busy.value = true;
    try {
        const created = await api.createSshSession(org.id, admin ? { device_id, target, title: form.value.title.trim() } : { device_id, mode: 'member_local' });
        if (scope.value !== context) return;
        adding.value = false;
        notify.ok(tr('ssh.pending'));
        await load();
        const session = sessions.value.find(entry => entry.id === created.id);
        if (scope.value === context && session) await open(session);
    } catch (error) { if (scope.value === context) notify.fail(error); } finally { busy.value = false; }
}

// ---------------------------------------------------------------- recording
const viewing = ref<SshSession | null>(null);
const transcript = ref('');
const terminal = ref<HTMLElement | null>(null);
const typed = ref('');
let outputCursor = 0;
let inputCursor = 0;
let timer: number | null = null;

watch(scope, () => {
    adding.value = false;
    closeViewer();
    node.value = undefined;
    loadedScope.value = '';
    sessions.value = [];
    void load(true);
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
    if (!accessible.value || !sessions.value.includes(session)) return;
    stopPolling();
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
    const context = scope.value;
    if (!accessible.value || !org || !session) return;
    const isCurrent = () => scope.value === context && viewing.value?.id === session.id;
    try {
        const detail = await api.sshSession(org.id, session.id, first ? 0 : outputCursor, first ? 0 : inputCursor);
        if (!isCurrent()) return;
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
        if (!isCurrent()) return;
        if (detail.session.status === 'closed') stopPolling();
        else startPolling();
    } catch (error) {
        if (!isCurrent()) return;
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
    const context = scope.value;
    if (!accessible.value || !org || !session || session.status !== 'open' || !text) return;
    try {
        const bytes = new TextEncoder().encode(`${text}\r`);
        let binary = '';
        for (const byte of bytes) binary += String.fromCharCode(byte);
        await api.sendSshInput(org.id, session.id, btoa(binary));
        if (scope.value === context && viewing.value?.id === session.id && typed.value === text) typed.value = '';
    } catch (error) { if (scope.value === context) notify.fail(error); }
}

async function closeSession() {
    const org = currentOrg.value;
    const session = viewing.value;
    const context = scope.value;
    if (!accessible.value || !org || !session) return;
    try {
        const closed = await api.closeSshSession(org.id, session.id);
        if (scope.value !== context) return;
        if (viewing.value?.id === session.id) {
            viewing.value = closed;
            stopPolling();
        }
        await load();
    } catch (error) { if (scope.value === context) notify.fail(error); }
}

function remove(session: SshSession) {
    const org = currentOrg.value;
    const context = scope.value;
    if (!accessible.value || !org || !can.network() || !sessions.value.includes(session)) return;
    confirmDelete(session.target, async () => {
        if (!accessible.value || scope.value !== context || !can.network()) return;
        try {
            await api.deleteSshSession(org.id, session.id);
            if (scope.value !== context) return;
            if (viewing.value?.id === session.id) closeViewer();
            await load();
        } catch (error) { if (scope.value === context) notify.fail(error); }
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
        <div>
            <RouterLink :to="scope && id ? { name: 'p-node', params: { id } } : { name: 'p-nodes' }">
                {{ node?.name ?? tr('nav.nodes') }}
            </RouterLink>
            <h1>{{ tr('ssh.title') }}</h1>
        </div>
        <div class="ft-row">
            <Button v-if="canStart" :label="tr(can.network() ? 'ssh.new' : 'ssh.local')" icon="pi pi-plus" size="small" :data-testid="can.network() ? 'ssh-add' : undefined" @click="openAdd" />
            <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" :disabled="!scope || loading" @click="load()" />
        </div>
    </div>
    <section v-if="!accessible" class="ft-card ft-empty" role="status">
        {{ tr(!currentOrg ? 'common.no_org' : loading ? 'devices.loading' : failed ? 'devices.load_failed' : 'devices.unavailable') }}
    </section>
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
        <p>{{ tr('ssh.local_confirm', { name: node?.name ?? '' }) }}</p>
        <template #footer>
            <Button text severity="secondary" :label="tr('common.cancel')" @click="adding = false" />
            <Button :loading="busy" :label="tr('ssh.local')" data-testid="ssh-local-create" @click="create" />
        </template>
    </Dialog>
    <Dialog v-else v-model:visible="adding" modal :header="tr('ssh.new')" style="width: 480px; max-width: 95vw">
        <form class="ft-form" @submit.prevent="create">
            <div class="ft-field">
                <span>{{ tr('ssh.node') }}</span>
                <strong>{{ node?.name }}</strong>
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
                <Button type="submit" :label="tr('common.create')" :loading="busy" :disabled="!canStart || !targetLooksValid()" data-testid="ssh-create" />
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
