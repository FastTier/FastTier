<script setup lang="ts">
// Passkeys bound to the signed-in account: add one with the device unlock,
// list the registered authenticators and revoke a lost one.
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import { api, type Passkey } from '../api';
import { tr } from '../i18n';
import { formatTime, useConfirmDelete, useNotify } from '../use';
import { createPasskey, passkeysSupported } from '../webauthn';

const props = defineProps<{ visible: boolean }>();
const emit = defineEmits<{ 'update:visible': [value: boolean] }>();

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const supported = passkeysSupported();
const keys = ref<Passkey[]>([]);
const name = ref('');
const busy = ref(false);

const shown = computed({
    get: () => props.visible,
    set: value => emit('update:visible', value),
});

watch(shown, async open => {
    if (!open) return;
    name.value = '';
    await load();
});

async function load() {
    try { keys.value = (await api.passkeys()).passkeys; } catch (error) { notify.fail(error); }
}

function remove(key: Passkey) {
    confirmDelete(key.name, async () => {
        try { await api.deletePasskey(key.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function add() {
    if (busy.value) return;
    busy.value = true;
    try {
        const options = await api.passkeyRegisterOptions();
        const label = name.value.trim() || `Passkey ${keys.value.length + 1}`;
        await api.addPasskey(await createPasskey(options, label));
        name.value = '';
        await load();
        notify.ok(tr('auth.passkey_added'));
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}
</script>

<template>
    <Dialog v-model:visible="shown" modal :header="tr('auth.passkeys')" style="width: 560px" data-testid="passkey-dialog">
        <div class="ft-form">
            <p v-if="!supported" class="ft-muted" style="margin: 0">{{ tr('auth.passkey_unsupported') }}</p>
            <template v-else>
                <p class="ft-muted" style="margin: 0">{{ tr('auth.passkey_hint') }}</p>
                <div class="ft-row">
                    <InputText v-model="name" :placeholder="`Passkey ${keys.length + 1}`" data-testid="passkey-name" />
                    <Button :label="tr('auth.passkey_add')" icon="pi pi-fingerprint" :loading="busy" data-testid="passkey-add" @click="add" />
                </div>
            </template>
            <div v-if="!keys.length" class="ft-empty" data-testid="passkey-empty">{{ tr('auth.passkey_empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="passkey-table">
                <thead><tr>
                    <th>{{ tr('auth.passkey_name') }}</th>
                    <th>{{ tr('auth.passkey_created') }}</th>
                    <th>{{ tr('auth.passkey_last_used') }}</th>
                    <th />
                </tr></thead>
                <tbody><tr v-for="key in keys" :key="key.id">
                    <td>{{ key.name }}</td>
                    <td>{{ formatTime(key.created_at) }}</td>
                    <td>{{ key.last_used_at ? formatTime(key.last_used_at) : tr('auth.passkey_never') }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" data-testid="passkey-delete" @click="remove(key)" /></td>
                </tr></tbody>
            </table></div>
        </div>
    </Dialog>
</template>
