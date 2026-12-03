<script setup lang="ts">
// Turns two-factor authentication on or off for the signed-in account.
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import { api } from '../api';
import { refreshSession, session } from '../session';
import { tr } from '../i18n';
import { useNotify } from '../use';

const props = defineProps<{ visible: boolean }>();
const emit = defineEmits<{ 'update:visible': [value: boolean] }>();

const notify = useNotify();
const busy = ref(false);
const secret = ref('');
const link = ref('');
const code = ref('');
const password = ref('');
const enabled = computed(() => session.user?.totp_enabled === true);

const shown = computed({
    get: () => props.visible,
    set: value => emit('update:visible', value),
});

watch(shown, open => {
    if (!open) return;
    secret.value = '';
    link.value = '';
    code.value = '';
    password.value = '';
});

async function start() {
    busy.value = true;
    try {
        const setup = await api.totpSetup();
        secret.value = setup.secret;
        link.value = setup.otpauth_url;
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function enable() {
    busy.value = true;
    try {
        await api.totpEnable(code.value.trim());
        await refreshSession();
        notify.ok(tr('common.saved'));
        shown.value = false;
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function disable() {
    busy.value = true;
    try {
        await api.totpDisable(password.value);
        await refreshSession();
        notify.ok(tr('common.saved'));
        shown.value = false;
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function copySecret() {
    try { await navigator.clipboard.writeText(secret.value); notify.ok(tr('common.copied')); } catch { /* the secret stays visible */ }
}
</script>

<template>
    <Dialog v-model:visible="shown" modal :header="tr('auth.two_factor')" style="width: 440px" data-testid="totp-dialog">
        <div class="ft-form">
            <template v-if="enabled">
                <p class="ft-muted" style="margin: 0">{{ tr('auth.totp_enabled_on') }}</p>
                <div class="ft-field"><label>{{ tr('auth.totp_password') }}</label>
                    <InputText v-model="password" type="password" autocomplete="current-password" data-testid="totp-password" />
                </div>
                <Button :label="tr('auth.totp_disable')" severity="danger" :loading="busy" :disabled="!password" data-testid="totp-disable" @click="disable" />
            </template>
            <template v-else-if="secret">
                <p class="ft-muted" style="margin: 0">{{ tr('auth.totp_scan') }}</p>
                <div class="ft-field"><label>{{ tr('auth.totp_secret') }}</label>
                    <div class="ft-row"><InputText :model-value="secret" readonly class="ft-mono" data-testid="totp-secret" /><Button icon="pi pi-copy" text rounded aria-label="Copy" @click="copySecret" /></div>
                </div>
                <div class="ft-field"><label>{{ tr('auth.totp_code') }}</label>
                    <InputText v-model="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="ft-mono" data-testid="totp-code" />
                </div>
                <Button :label="tr('auth.totp_confirm')" :loading="busy" :disabled="code.trim().length !== 6" data-testid="totp-enable" @click="enable" />
            </template>
            <template v-else>
                <Button :label="tr('auth.totp_enable')" :loading="busy" data-testid="totp-start" @click="start" />
            </template>
        </div>
    </Dialog>
</template>
