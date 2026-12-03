<script setup lang="ts">
// Temporary access: an email address may open one published app until its grant lapses.
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import { api, type AccessGrant, type GatewayApp } from '../api';
import { tr } from '../i18n';
import { useConfirmDelete, useNotify } from '../use';

const props = defineProps<{ visible: boolean; orgId: string; networkId: string; app: GatewayApp | null }>();
const emit = defineEmits<{ 'update:visible': [value: boolean] }>();

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const grants = ref<AccessGrant[]>([]);
const email = ref('');
const hours = ref('24');

const shown = computed({
    get: () => props.visible,
    set: value => emit('update:visible', value),
});

watch(shown, async open => {
    if (!open) return;
    email.value = '';
    hours.value = '24';
    await load();
});

async function load() {
    if (!props.app) { grants.value = []; return; }
    try { grants.value = (await api.grants(props.orgId, props.networkId, props.app.id)).grants; } catch (error) { notify.fail(error); }
}

async function add() {
    if (!props.app) return;
    try {
        await api.createGrant(props.orgId, props.networkId, props.app.id, { email: email.value.trim(), hours: Number(hours.value) || 24 });
        email.value = '';
        notify.ok(tr('apps.granted'));
        await load();
    } catch (error) { notify.fail(error); }
}

function remove(grant: AccessGrant) {
    if (!props.app) return;
    confirmDelete(grant.email, async () => {
        try { await api.deleteGrant(props.orgId, props.networkId, props.app!.id, grant.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();
</script>

<template>
    <Dialog v-model:visible="shown" modal :header="tr('apps.grants_title', { host: app?.host ?? '' })" style="width: 620px" data-testid="grants-dialog">
        <div class="ft-form">
            <p class="ft-muted" style="margin: 0">{{ tr('apps.grants_hint') }}</p>
            <div class="ft-row">
                <InputText v-model="email" :placeholder="tr('apps.grant_email')" data-testid="grant-email" />
                <InputText v-model="hours" inputmode="numeric" :placeholder="tr('apps.grant_hours')" style="max-width: 160px" data-testid="grant-hours" />
                <Button :label="tr('apps.grant_add')" :disabled="!email.trim()" data-testid="grant-add" @click="add" />
            </div>
            <div v-if="!grants.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="grant-table">
                <thead><tr><th>{{ tr('apps.grant_email') }}</th><th>{{ tr('apps.grant_expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="grant in grants" :key="grant.id">
                    <td class="ft-mono">{{ grant.email }}</td>
                    <td>{{ when(grant.expires_at) }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(grant)" /></td>
                </tr></tbody>
            </table></div>
        </div>
    </Dialog>
</template>
