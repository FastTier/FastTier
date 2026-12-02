<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputText from 'primevue/inputtext';
import ToggleSwitch from 'primevue/toggleswitch';
import { api, type DiscoveredOrg } from '../api';
import { refreshSession, selectOrg } from '../session';
import { tr } from '../i18n';
import { useNotify } from '../use';

const router = useRouter();
const notify = useNotify();

const name = ref('');
const slug = ref('');
const hidden = ref(false);
const selfEnroll = ref(true);
const allowPending = ref(false);
const code = ref('');
const query = ref('');
const found = ref<DiscoveredOrg[]>([]);
const searched = ref(false);

const slugify = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
function onName() {
    if (!slug.value || slug.value === slugify(name.value.slice(0, -1))) slug.value = slugify(name.value);
}

async function create() {
    try {
        const org = await api.createOrg({
            name: name.value.trim(), slug: slug.value.trim(),
            hidden: hidden.value, self_enroll: selfEnroll.value, allow_pending: allowPending.value,
        });
        await refreshSession();
        selectOrg(org.id);
        notify.ok(tr('common.created'));
        router.push({ name: 'p-overview' });
    } catch (error) { notify.fail(error); }
}

async function join(inviteCode: string) {
    try {
        const result = await api.acceptInvitation(inviteCode.trim());
        await refreshSession();
        selectOrg(result.org.id);
        notify.ok(tr('orgs.joined', { name: result.org.name }));
        router.push({ name: 'p-overview' });
    } catch (error) { notify.fail(error); }
}

async function search() {
    try {
        found.value = (await api.discover(query.value.trim())).orgs;
        searched.value = true;
    } catch (error) { notify.fail(error); }
}

onMounted(search);
</script>

<template>
    <div class="ft-page-head"><h1>{{ tr('nav.organization') }}</h1></div>
    <div class="ft-grid" style="grid-template-columns: repeat(auto-fit, minmax(320px, 1fr))">
        <section class="ft-card">
            <h2>{{ tr('orgs.create') }}</h2>
            <form class="ft-form" @submit.prevent="create">
                <div class="ft-field"><label>{{ tr('orgs.name') }}</label><InputText v-model="name" fluid @input="onName" /></div>
                <div class="ft-field"><label>{{ tr('orgs.slug') }}</label><InputText v-model="slug" fluid /></div>
                <div class="ft-row"><ToggleSwitch v-model="hidden" input-id="o-hidden" /><label for="o-hidden">{{ tr('orgs.hidden') }}</label></div>
                <div class="ft-row"><ToggleSwitch v-model="selfEnroll" input-id="o-self" /><label for="o-self">{{ tr('orgs.self_enroll') }}</label></div>
                <div class="ft-row"><ToggleSwitch v-model="allowPending" input-id="o-pend" /><label for="o-pend">{{ tr('orgs.allow_pending') }}</label></div>
                <Button type="submit" :label="tr('orgs.create')" :disabled="!name.trim() || !slug.trim()" />
            </form>
        </section>
        <section class="ft-card">
            <h2>{{ tr('orgs.join_code') }}</h2>
            <form class="ft-row" @submit.prevent="join(code)">
                <InputText v-model="code" style="flex: 1" :placeholder="tr('orgs.join_code')" />
                <Button type="submit" :label="tr('orgs.join')" :disabled="!code.trim()" />
            </form>
            <h2 style="margin-top: 22px">{{ tr('orgs.discover') }}</h2>
            <form class="ft-row" @submit.prevent="search">
                <InputText v-model="query" style="flex: 1" :placeholder="tr('orgs.search')" />
                <Button type="submit" icon="pi pi-search" severity="secondary" :aria-label="tr('orgs.discover')" />
            </form>
            <div v-if="searched && !found.length" class="ft-empty">{{ tr('orgs.discover_empty') }}</div>
            <ul v-else style="list-style: none; padding: 0; margin: 12px 0 0">
                <li v-for="org in found" :key="org.id" class="ft-row" style="padding: 8px 0; border-top: 1px solid var(--ft-border)">
                    <div style="flex: 1"><strong>{{ org.name }}</strong><div class="ft-muted ft-mono">{{ org.slug }}</div></div>
                    <span v-if="org.self_enroll" class="ft-tag ok">{{ tr('orgs.self_enroll') }}</span>
                </li>
            </ul>
        </section>
    </div>
</template>
