<script setup lang="ts">
// Personal API tokens: a bearer credential for scripts, listed and revoked here.
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import { api, type ApiToken } from '../api';
import { tr } from '../i18n';
import { useConfirmDelete, useNotify } from '../use';

const props = defineProps<{ visible: boolean }>();
const emit = defineEmits<{ 'update:visible': [value: boolean] }>();

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const tokens = ref<ApiToken[]>([]);
const busy = ref(false);
const name = ref('');
const days = ref<string>('');
const created = ref('');

const shown = computed({
    get: () => props.visible,
    set: value => emit('update:visible', value),
});

watch(shown, async open => {
    if (!open) return;
    created.value = '';
    name.value = '';
    days.value = '';
    await load();
});

async function load() {
    try { tokens.value = (await api.tokens()).tokens; } catch (error) { notify.fail(error); }
}

async function create() {
    busy.value = true;
    try {
        const expires = days.value.trim() ? Number(days.value.trim()) : undefined;
        const result = await api.createToken({ name: name.value.trim(), ...(expires ? { expires_in: expires } : {}) });
        created.value = result.token;
        name.value = '';
        days.value = '';
        await load();
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

function remove(token: ApiToken) {
    confirmDelete(token.name, async () => {
        try { await api.deleteToken(token.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function copy() {
    try { await navigator.clipboard.writeText(created.value); notify.ok(tr('common.copied')); } catch { /* the token stays visible */ }
}

const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();
</script>

<template>
    <Dialog v-model:visible="shown" modal :header="tr('auth.tokens')" style="width: 560px" data-testid="tokens-dialog">
        <div class="ft-form">
            <template v-if="created">
                <p class="ft-muted" style="margin: 0">{{ tr('auth.token_once') }}</p>
                <div class="ft-row"><InputText :model-value="created" readonly class="ft-mono" data-testid="token-value" /><Button icon="pi pi-copy" text rounded aria-label="Copy" @click="copy" /></div>
            </template>
            <div class="ft-row">
                <InputText v-model="name" :placeholder="tr('auth.token_name')" data-testid="token-name" />
                <InputText v-model="days" inputmode="numeric" :placeholder="tr('auth.token_days')" style="max-width: 240px" data-testid="token-days" />
                <Button :label="tr('auth.token_create')" :loading="busy" :disabled="!name.trim()" data-testid="token-create" @click="create" />
            </div>
            <div v-if="!tokens.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="token-table">
                <thead><tr><th>{{ tr('auth.token_name') }}</th><th>Token</th><th>{{ tr('common.status') }}</th><th /></tr></thead>
                <tbody><tr v-for="token in tokens" :key="token.id">
                    <td>{{ token.name }}</td>
                    <td class="ft-mono">{{ token.prefix }}…</td>
                    <td>{{ token.last_used_at ? tr('auth.token_last_used', { when: when(token.last_used_at) }) : tr('auth.token_never') }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(token)" /></td>
                </tr></tbody>
            </table></div>
        </div>
    </Dialog>
</template>
