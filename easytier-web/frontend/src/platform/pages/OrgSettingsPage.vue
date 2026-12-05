<script setup lang="ts">
import { ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import ToggleSwitch from 'primevue/toggleswitch';
import { api } from '../api';
import { currentOrg, refreshSession } from '../session';
import { tr } from '../i18n';
import { useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const form = ref({ name: '', hidden: false, self_enroll: true, allow_pending: false, max_terminals_per_user: 3, device_key_days: 0 });

watch(currentOrg, org => {
    if (org) form.value = { name: org.name, hidden: org.hidden, self_enroll: org.self_enroll, allow_pending: org.allow_pending, max_terminals_per_user: org.max_terminals_per_user, device_key_days: org.device_key_days };
}, { immediate: true });

async function save() {
    try {
        await api.updateOrg(currentOrg.value!.id, { ...form.value, name: form.value.name.trim() });
        await refreshSession();
        notify.ok(tr('common.saved'));
    } catch (error) { notify.fail(error); }
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('orgs.settings') }}</h1>
        <Button icon="pi pi-plus" :label="tr('orgs.create')" severity="secondary" outlined @click="router.push({ name: 'p-orgs' })" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card" style="max-width: 560px">
        <form class="ft-form" @submit.prevent="save">
            <fieldset class="ft-form">
                <legend>{{ tr('orgs.general_settings') }}</legend>
                <div class="ft-field"><label for="s-name">{{ tr('orgs.name') }}</label><InputText id="s-name" v-model="form.name" fluid /></div>
                <div class="ft-field"><label for="s-slug">{{ tr('orgs.slug') }}</label><InputText id="s-slug" :model-value="currentOrg.slug" readonly class="ft-mono" fluid /></div>
                <div class="ft-row"><ToggleSwitch v-model="form.hidden" input-id="s-hidden" /><label for="s-hidden">{{ tr('orgs.hidden') }}</label></div>
            </fieldset>
            <fieldset class="ft-form">
                <legend>{{ tr('orgs.device_settings') }}</legend>
                <div class="ft-row"><ToggleSwitch v-model="form.self_enroll" input-id="s-self" /><label for="s-self">{{ tr('orgs.self_enroll') }}</label></div>
                <div class="ft-row"><ToggleSwitch v-model="form.allow_pending" input-id="s-pend" /><label for="s-pend">{{ tr('orgs.allow_pending') }}</label></div>
                <div class="ft-field"><label for="s-quota">{{ tr('orgs.max_terminals') }}</label><InputNumber v-model="form.max_terminals_per_user" input-id="s-quota" :min="0" fluid /></div>
                <div class="ft-field"><label for="s-key">{{ tr('orgs.device_key_days') }}</label><InputNumber v-model="form.device_key_days" input-id="s-key" :min="0" :max="3650" fluid data-testid="device-key-days" /></div>
                <RouterLink :to="{ name: 'p-devices' }">{{ tr('nav.devices') }}</RouterLink>
            </fieldset>
            <div><Button type="submit" :label="tr('common.save')" :disabled="!form.name.trim()" /></div>
        </form>
        <nav class="ft-row" :aria-label="tr('orgs.settings')" style="margin-top: 16px">
            <RouterLink :to="{ name: 'p-members' }">{{ tr('nav.members') }}</RouterLink>
            <RouterLink :to="{ name: 'p-audit' }">{{ tr('nav.audit') }}</RouterLink>
        </nav>
    </section>
</template>
