<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Select from 'primevue/select';
import { api, type FileDrop, type Member, type NodeInfo, type TerminalInfo } from '../api';
import { currentOrg, session } from '../session';
import { tr } from '../i18n';
import { formatBytes, formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const files = ref<FileDrop[]>([]);
const members = ref<Member[]>([]);
const nodes = ref<NodeInfo[]>([]);
const terminals = ref<TerminalInfo[]>([]);
const chosen = ref<File | null>(null);
const target = ref('org');
const busy = ref(false);

const targets = computed(() => [
    { value: 'org', label: tr('files.everyone') },
    ...members.value.map(member => ({ value: `user:${member.id}`, label: member.display_name || member.email || member.username || member.id })),
    ...nodes.value.map(node => ({ value: `node:${node.id}`, label: `${node.name} · ${tr('files.node')}` })),
    ...terminals.value.map(terminal => ({ value: `terminal:${terminal.id}`, label: `${terminal.name} · ${tr('files.terminal')}` })),
]);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try {
        const [f, m, n, t] = await Promise.all([api.files(org.id), api.members(org.id), api.nodes(org.id), api.terminals(org.id)]);
        files.value = f.files;
        members.value = m.members;
        nodes.value = n.nodes;
        terminals.value = t.terminals;
    } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

function pick(event: Event) {
    chosen.value = (event.target as HTMLInputElement).files?.[0] ?? null;
}

async function upload() {
    const org = currentOrg.value;
    if (!org || !chosen.value) return;
    busy.value = true;
    try {
        await api.uploadFile(org.id, chosen.value, target.value);
        notify.ok(tr('files.uploaded'));
        chosen.value = null;
        const input = document.querySelector('[data-testid=file-input]') as HTMLInputElement | null;
        if (input) input.value = '';
        await load();
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function download(file: FileDrop) {
    try { await api.downloadFile(currentOrg.value!.id, file); } catch (error) { notify.fail(error); }
}

function remove(file: FileDrop) {
    confirmDelete(file.name, async () => {
        try { await api.deleteFile(currentOrg.value!.id, file.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const targetLabel = (file: FileDrop) => file.target_kind === 'org'
    ? tr('files.everyone')
    : targets.value.find(option => option.value === `${file.target_kind}:${file.target_id}`)?.label ?? file.target_id ?? tr('files.everyone');
const uploader = (file: FileDrop) => file.uploader_user_id === session.user?.id
    ? tr('files.you')
    : members.value.find(member => member.id === file.uploader_user_id)?.display_name ?? file.uploader_user_id.slice(0, 8);
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('files.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <template v-else>
        <section class="ft-card">
            <h2>{{ tr('files.drop') }}</h2>
            <div class="ft-row" style="gap: 12px; flex-wrap: wrap; align-items: flex-end">
                <div class="ft-field" style="margin: 0">
                    <label>{{ tr('files.choose') }}</label>
                    <input type="file" data-testid="file-input" @change="pick" />
                </div>
                <div class="ft-field" style="margin: 0; min-width: 240px">
                    <label>{{ tr('files.to') }}</label>
                    <Select v-model="target" :options="targets" option-label="label" option-value="value" data-testid="file-target" />
                </div>
                <Button :label="tr('files.upload')" icon="pi pi-upload" :disabled="!chosen || busy" data-testid="file-upload" @click="upload" />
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
                    <td>{{ targetLabel(file) }}</td>
                    <td>{{ uploader(file) }}</td>
                    <td class="ft-muted">{{ formatTime(file.expires_at) }}</td>
                    <td>{{ file.downloads }}</td>
                    <td style="white-space: nowrap">
                        <Button icon="pi pi-download" text rounded :aria-label="tr('files.download')" data-testid="file-download" @click="download(file)" />
                        <Button icon="pi pi-trash" text rounded severity="danger" :aria-label="tr('common.delete')" data-testid="file-delete" @click="remove(file)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>
    </template>
</template>
