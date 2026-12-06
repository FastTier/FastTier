<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import ToggleSwitch from 'primevue/toggleswitch';
import { api } from '../api';
import { can, currentOrg, refreshSession } from '../session';
import { type MessageKey, locale, tr } from '../i18n';
import { useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const relatedLabel = computed(() => locale.value === 'zh' ? '相关管理' : 'Related settings');
const relatedLinks: { route: string; label: MessageKey; icon: string; show: () => boolean }[] = [
    { route: 'p-billing', label: 'nav.billing', icon: 'pi-wallet', show: can.billing },
    { route: 'p-usage', label: 'nav.usage', icon: 'pi-chart-line', show: can.network },
    { route: 'p-members', label: 'nav.members', icon: 'pi-users', show: () => true },
    { route: 'p-audit', label: 'nav.audit', icon: 'pi-history', show: can.audit },
    { route: 'p-webhooks', label: 'nav.webhooks', icon: 'pi-bolt', show: can.network },
];
const visibleLinks = computed(() => relatedLinks.filter(link => link.show()));
const form = ref({ name: '', hidden: false, self_enroll: true, allow_pending: false, max_terminals_per_user: 3, device_key_days: 0 });

watch(currentOrg, org => {
    if (org) form.value = { name: org.name, hidden: org.hidden, self_enroll: org.self_enroll, allow_pending: org.allow_pending, max_terminals_per_user: org.max_terminals_per_user, device_key_days: org.device_key_days };
}, { immediate: true });

async function save() {
    const org = currentOrg.value;
    if (!org || !can.manage() || !form.value.name.trim()) return;
    try {
        await api.updateOrg(org.id, { ...form.value, name: form.value.name.trim() });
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
    <div v-else class="org-settings">
        <form v-if="can.manage()" class="ft-card org-settings-form" @submit.prevent="save">
            <section class="ft-form" aria-labelledby="org-general-heading">
                <h2 id="org-general-heading">{{ tr('orgs.general_settings') }}</h2>
                <div class="ft-field"><label for="s-name">{{ tr('orgs.name') }}</label><InputText id="s-name" v-model="form.name" fluid /></div>
                <div class="ft-field"><label for="s-slug">{{ tr('orgs.slug') }}</label><InputText id="s-slug" :model-value="currentOrg.slug" readonly class="ft-mono" fluid /></div>
                <div class="ft-row"><ToggleSwitch v-model="form.hidden" input-id="s-hidden" /><label for="s-hidden">{{ tr('orgs.hidden') }}</label></div>
            </section>
            <section class="ft-form" aria-labelledby="org-device-heading">
                <h2 id="org-device-heading">{{ tr('orgs.device_settings') }}</h2>
                <div class="ft-row"><ToggleSwitch v-model="form.self_enroll" input-id="s-self" /><label for="s-self">{{ tr('orgs.self_enroll') }}</label></div>
                <div class="ft-row"><ToggleSwitch v-model="form.allow_pending" input-id="s-pend" /><label for="s-pend">{{ tr('orgs.allow_pending') }}</label></div>
                <div class="ft-field"><label for="s-quota">{{ tr('orgs.max_terminals') }}</label><InputNumber v-model="form.max_terminals_per_user" input-id="s-quota" :min="0" fluid /></div>
                <div class="ft-field"><label for="s-key">{{ tr('orgs.device_key_days') }}</label><InputNumber v-model="form.device_key_days" input-id="s-key" :min="0" :max="3650" fluid data-testid="device-key-days" /></div>
            </section>
            <div><Button type="submit" :label="tr('common.save')" :disabled="!form.name.trim()" /></div>
        </form>
        <section v-else class="ft-card ft-empty">{{ tr('err.forbidden') }}</section>
        <nav class="ft-card org-settings-links" aria-labelledby="org-related-heading">
            <h2 id="org-related-heading">{{ relatedLabel }}</h2>
            <RouterLink v-for="link in visibleLinks" :key="link.route" :to="{ name: link.route }">
                <i class="pi" :class="link.icon" aria-hidden="true" />
                <span>{{ tr(link.label) }}</span>
                <i class="pi pi-angle-right" aria-hidden="true" />
            </RouterLink>
        </nav>
    </div>
</template>

<style scoped>
.org-settings {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr));
    align-items: start;
    gap: 16px;
}
.org-settings > .ft-card { min-width: 0; margin: 0; }
.org-settings-form { display: grid; gap: 16px; }
.org-settings-form > section + section {
    border-top: 1px solid var(--ft-border);
    padding-top: 16px;
}
.org-settings-form .ft-form { gap: 12px; }
.org-settings-form .ft-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
}
.org-settings-form h2 { margin: 0; }
.org-settings-links a {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 8px;
    border-top: 1px solid var(--ft-border);
    color: var(--ft-primary);
    text-decoration: none;
}
.org-settings-links a > span { flex: 1; min-width: 0; }
.org-settings-links a:hover { background: var(--ft-muted); }
</style>
