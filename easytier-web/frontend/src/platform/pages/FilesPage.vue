<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import Button from 'primevue/button';
import { api, type FileDrop, type Member } from '../api';
import { can, currentOrg, session } from '../session';
import { tr } from '../i18n';
import { formatBytes, formatTime, useConfirmDelete, useNotify } from '../use';

const props = defineProps<{ kind: 'node' | 'terminal' }>();
const route = useRoute();
const notify = useNotify();
const confirmDelete = useConfirmDelete();
const files = ref<FileDrop[]>([]);
const members = ref<Member[]>([]);
const device = ref<{ id: string; name: string }>();
const chosen = ref<File | null>(null);
const busy = ref(false);
const loading = ref(false);
const failed = ref(false);
const fileInput = ref<HTMLInputElement | null>(null);
const orgId = computed(() => currentOrg.value?.id);
const id = computed(() => typeof route.params.id === 'string' ? route.params.id : undefined);
const scope = computed(() => {
    const org = orgId.value;
    if (route.name !== (props.kind === 'node' ? 'p-node-files' : 'p-terminal-files')) return '';
    if (!org || !id.value || (route.query.org !== undefined && route.query.org !== org)) return '';
    return `${org}:${props.kind}:${id.value}:${currentOrg.value?.role}:${session.user?.id}`;
});
const loadedScope = ref('');
const recipient = computed(() => scope.value && scope.value === loadedScope.value && device.value
    ? `${props.kind}:${device.value.id}` : '');

let loadVersion = 0;
async function load() {
    const org = orgId.value;
    const selectedId = id.value;
    const kind = props.kind;
    const context = scope.value;
    const version = ++loadVersion;
    const isCurrent = () => version === loadVersion && scope.value === context;
    loading.value = !!context;
    failed.value = false;
    device.value = undefined;
    loadedScope.value = '';
    files.value = [];
    members.value = [];
    if (!context || !org || !selectedId) return;
    try {
        const devices = kind === 'node' ? (await api.nodes(org)).nodes : (await api.terminals(org)).terminals;
        const selected = devices.find(item => item.id === selectedId);
        if (!isCurrent() || !selected) return;
        const [{ files: entries }, { members: list }] = await Promise.all([api.files(org), api.members(org)]);
        if (!isCurrent()) return;
        files.value = entries.filter(file => file.target_kind === kind && file.target_id === selectedId);
        members.value = list;
        device.value = selected;
        loadedScope.value = context;
    } catch (error) {
        if (isCurrent()) { failed.value = true; notify.fail(error); }
    } finally {
        if (isCurrent()) loading.value = false;
    }
}

function clearSelection() {
    chosen.value = null;
    if (fileInput.value) fileInput.value.value = '';
}

watch(scope, () => {
    clearSelection();
    void load();
}, { immediate: true });

function pick(event: Event) {
    chosen.value = (event.target as HTMLInputElement).files?.[0] ?? null;
}

async function upload() {
    const org = currentOrg.value;
    const file = chosen.value;
    const to = recipient.value;
    const context = scope.value;
    if (!org || !file || !to || busy.value) return;
    busy.value = true;
    try {
        await api.uploadFile(org.id, file, to);
        if (scope.value !== context) return;
        notify.ok(tr('files.uploaded'));
        if (chosen.value === file) clearSelection();
        await load();
    } catch (error) { if (scope.value === context) notify.fail(error); } finally { busy.value = false; }
}

async function download(file: FileDrop) {
    const org = orgId.value;
    if (!org || !recipient.value || !files.value.includes(file)) return;
    try { await api.downloadFile(org, file); } catch (error) { notify.fail(error); }
}

const mayDelete = (file: FileDrop) => can.network() || file.uploader_user_id === session.user?.id;
function remove(file: FileDrop) {
    const org = orgId.value;
    const context = scope.value;
    if (!org || !recipient.value || !mayDelete(file)) return;
    confirmDelete(file.name, async () => {
        if (scope.value !== context || !recipient.value || !mayDelete(file)) return;
        try {
            await api.deleteFile(org, file.id);
            if (scope.value === context) await load();
        } catch (error) { if (scope.value === context) notify.fail(error); }
    });
}

const recipientLabel = computed(() => device.value ? `${device.value.name} · ${tr(props.kind === 'node' ? 'files.node' : 'files.terminal')}` : '');
const uploader = (file: FileDrop) => file.uploader_user_id === session.user?.id
    ? tr('files.you')
    : members.value.find(member => member.id === file.uploader_user_id)?.display_name ?? file.uploader_user_id.slice(0, 8);
</script>

<template>
    <div class="ft-page-head">
        <div>
            <RouterLink :to="scope && id ? { name: kind === 'node' ? 'p-node' : 'p-terminal', params: { id } } : { name: kind === 'node' ? 'p-nodes' : 'p-terminals' }">
                {{ device?.name ?? tr(kind === 'node' ? 'nav.nodes' : 'nav.terminals') }}
            </RouterLink>
            <h1>{{ tr('files.title') }}</h1>
        </div>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" :disabled="!scope || loading" @click="load" />
    </div>
    <section v-if="!recipient" class="ft-card ft-empty" role="status">
        {{ tr(!currentOrg ? 'common.no_org' : loading ? 'devices.loading' : failed ? 'devices.load_failed' : 'devices.unavailable') }}
    </section>
    <template v-else>
        <section class="ft-card">
            <h2>{{ tr('files.drop') }}</h2>
            <div class="ft-row" style="gap: 12px; flex-wrap: wrap; align-items: flex-end">
                <div class="ft-field" style="margin: 0">
                    <label>{{ tr('files.choose') }}</label>
                    <input ref="fileInput" type="file" data-testid="file-input" @change="pick" />
                </div>
                <div class="ft-field" style="margin: 0; min-width: 240px">
                    <label>{{ tr('files.to') }}</label>
                    <span data-testid="file-device-recipient">{{ recipientLabel }}</span>
                </div>
                <Button :label="tr('files.upload')" icon="pi pi-upload" :disabled="!chosen || !recipient || busy" data-testid="file-upload" @click="upload" />
            </div>
            <small class="ft-muted">{{ tr('files.hint') }}</small>
        </section>
        <section class="ft-card" data-testid="files">
            <h2>{{ tr('files.list') }}</h2>
            <div v-if="!files.length" class="ft-empty">{{ tr('files.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('files.size') }}</th><th>{{ tr('files.to') }}</th><th>{{ tr('files.from') }}</th><th>{{ tr('files.expires') }}</th><th>{{ tr('files.downloads') }}</th><th /></tr></thead>
                <tbody><tr v-for="file in files" :key="file.id" :data-file="file.name">
                    <td><strong>{{ file.name }}</strong></td>
                    <td>{{ formatBytes(file.size) }}</td>
                    <td>{{ recipientLabel }}</td>
                    <td>{{ uploader(file) }}</td>
                    <td class="ft-muted">{{ formatTime(file.expires_at) }}</td>
                    <td>{{ file.downloads }}</td>
                    <td style="white-space: nowrap">
                        <Button icon="pi pi-download" text rounded :aria-label="tr('files.download')" data-testid="file-download" @click="download(file)" />
                        <Button v-if="mayDelete(file)" icon="pi pi-trash" text rounded severity="danger" :aria-label="tr('common.delete')" data-testid="file-delete" @click="remove(file)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>
    </template>
</template>
