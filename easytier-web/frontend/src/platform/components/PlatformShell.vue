<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import Drawer from 'primevue/drawer';
import Menu from 'primevue/menu';
import ConfirmDialog from 'primevue/confirmdialog';
import Icon from '../../assets/fasttier.svg';
import AppearancePanel from './AppearancePanel.vue';
import TotpDialog from './TotpDialog.vue';
import TokensDialog from './TokensDialog.vue';
import PasskeysDialog from './PasskeysDialog.vue';
import { appearance, THEME_MODES } from '../theme';
import { brand, brandName } from '../branding';
import { can, currentOrg, selectOrg, session, signOut } from '../session';
import { locale, setLocale, tr, type MessageKey } from '../i18n';

const route = useRoute();
const router = useRouter();

const COLLAPSE_KEY = 'ft-sidebar-collapsed';
const collapsed = ref(localStorage.getItem(COLLAPSE_KEY) === '1');
const mobileOpen = ref(false);
const appearanceOpen = ref(false);
const totpOpen = ref(false);
const tokensOpen = ref(false);
const passkeysOpen = ref(false);
const orgMenu = ref();
const userMenu = ref();

function toggleCollapsed() {
    collapsed.value = !collapsed.value;
    localStorage.setItem(COLLAPSE_KEY, collapsed.value ? '1' : '0');
}

watch(() => route.fullPath, () => { mobileOpen.value = false; });

interface NavEntry { name: string; icon: string; label: MessageKey; show: () => boolean }

const nav: NavEntry[] = [
    { name: 'p-overview', icon: 'pi pi-home', label: 'nav.overview', show: () => true },
    { name: 'p-networks', icon: 'pi pi-sitemap', label: 'nav.networks', show: () => true },
    { name: 'p-nodes', icon: 'pi pi-server', label: 'nav.nodes', show: () => true },
    { name: 'p-terminals', icon: 'pi pi-mobile', label: 'nav.terminals', show: () => true },
    { name: 'p-ssh', icon: 'pi pi-desktop', label: 'nav.ssh', show: () => can.network() },
    { name: 'p-files', icon: 'pi pi-paperclip', label: 'nav.files', show: () => true },
    { name: 'p-usage', icon: 'pi pi-chart-line', label: 'nav.usage', show: () => can.network() },
    { name: 'p-billing', icon: 'pi pi-wallet', label: 'nav.billing', show: () => can.billing() },
    { name: 'p-members', icon: 'pi pi-users', label: 'nav.members', show: () => true },
    { name: 'p-audit', icon: 'pi pi-history', label: 'nav.audit', show: () => can.audit() },
    { name: 'p-webhooks', icon: 'pi pi-bolt', label: 'nav.webhooks', show: () => can.network() },
    { name: 'p-org', icon: 'pi pi-cog', label: 'nav.organization', show: () => can.manage() },
    { name: 'p-admin', icon: 'pi pi-shield', label: 'nav.platform', show: () => can.platform() },
];

const visibleNav = computed(() => nav.filter(item => item.show()));
const shortLabel = (key: MessageKey) => Array.from(tr(key)).slice(0, 2).join('');
const isActive = (name: string) => route.name === name || (name === 'p-networks' && route.name === 'p-network');
const pageTitle = computed(() => {
    const entry = nav.find(item => isActive(item.name));
    return entry ? tr(entry.label) : tr('app.name');
});

const orgItems = computed(() => [
    ...session.orgs.map(org => ({
        label: org.name,
        icon: org.id === currentOrg.value?.id ? 'pi pi-check' : 'pi pi-building',
        command: () => selectOrg(org.id),
    })),
    ...(session.orgs.length ? [{ separator: true }] : []),
    { label: `${tr('orgs.create')} / ${tr('orgs.discover')}`, icon: 'pi pi-plus', command: () => router.push({ name: 'p-orgs' }) },
]);

const userItems = computed(() => [
    { label: session.user?.display_name ?? '', icon: 'pi pi-user', disabled: true },
    { separator: true },
    { label: tr('auth.two_factor'), icon: 'pi pi-shield', command: () => { totpOpen.value = true; } },
    { label: tr('auth.passkeys'), icon: 'pi pi-fingerprint', command: () => { passkeysOpen.value = true; } },
    { label: tr('auth.tokens'), icon: 'pi pi-key', command: () => { tokensOpen.value = true; } },
    { label: tr('nav.legacy'), icon: 'pi pi-external-link', command: () => router.push({ name: 'dashboard' }) },
    {
        label: tr('auth.logout'), icon: 'pi pi-sign-out', command: async () => {
            await signOut();
            router.push({ name: 'p-login' });
        },
    },
]);

const modeIcon = computed(() => ({ auto: 'pi pi-desktop', light: 'pi pi-sun', dark: 'pi pi-moon' })[appearance.mode]);
function cycleMode() {
    appearance.mode = THEME_MODES[(THEME_MODES.indexOf(appearance.mode) + 1) % THEME_MODES.length];
}
const initial = computed(() => Array.from(session.user?.display_name || '?')[0]?.toUpperCase() ?? '?');
</script>

<template>
    <div class="ft-app" :class="{ 'is-collapsed': collapsed, 'is-mobile-open': mobileOpen }">
        <ConfirmDialog />

        <aside class="ft-sidebar" aria-label="Primary">
            <div class="ft-brand">
                <img :src="brand.logo_url || Icon" alt="" />
                <div><strong>{{ brandName() }}</strong><small>{{ tr('app.tagline') }}</small></div>
            </div>
            <nav class="ft-nav">
                <router-link v-for="item in visibleNav" :key="item.name" :to="{ name: item.name }" class="ft-nav-item"
                    :class="{ 'is-active': isActive(item.name) }" :title="tr(item.label)" :data-nav="item.name">
                    <i :class="item.icon" />
                    <span class="ft-nav-label">{{ tr(item.label) }}</span>
                    <span class="ft-nav-short">{{ shortLabel(item.label) }}</span>
                </router-link>
            </nav>
            <div class="ft-side-foot">
                <a class="ft-nav-item ft-collapse-toggle" role="button" tabindex="0" data-nav="collapse"
                    :title="collapsed ? tr('nav.expand') : tr('nav.collapse')" @click="toggleCollapsed"
                    @keydown.enter="toggleCollapsed">
                    <i :class="collapsed ? 'pi pi-angle-double-right' : 'pi pi-angle-double-left'" />
                    <span class="ft-nav-label">{{ collapsed ? tr('nav.expand') : tr('nav.collapse') }}</span>
                </a>
            </div>
        </aside>

        <div class="ft-workspace">
            <header class="ft-topbar">
                <Button class="ft-mobile-toggle" icon="pi pi-bars" text rounded aria-label="Menu" @click="mobileOpen = !mobileOpen" />
                <span class="ft-crumb">{{ pageTitle }}</span>
                <span class="spacer" />
                <button type="button" class="ft-org-switch" data-testid="org-switch" @click="orgMenu.toggle($event)">
                    <i class="pi pi-building" />
                    <span>{{ currentOrg?.name ?? tr('orgs.none') }}</span>
                    <i class="pi pi-chevron-down" style="font-size: 10px" />
                </button>
                <Menu ref="orgMenu" :model="orgItems" popup />
                <Button text rounded :label="locale === 'zh' ? 'EN' : '中'" aria-label="Language"
                    @click="setLocale(locale === 'zh' ? 'en' : 'zh')" />
                <Button text rounded :icon="modeIcon" aria-label="Colour mode" data-testid="mode-toggle" @click="cycleMode" />
                <Button text rounded icon="pi pi-palette" :aria-label="tr('appearance.title')" data-testid="appearance-open"
                    @click="appearanceOpen = true" />
                <button type="button" class="ft-avatar" style="border: 0; cursor: pointer" @click="userMenu.toggle($event)">{{ initial }}</button>
                <Menu ref="userMenu" :model="userItems" popup />
                <TotpDialog v-model:visible="totpOpen" />
                <PasskeysDialog v-model:visible="passkeysOpen" />
                <TokensDialog v-model:visible="tokensOpen" />
            </header>
            <main class="ft-content"><router-view /></main>
        </div>

        <Drawer v-model:visible="appearanceOpen" position="right" :header="tr('appearance.title')" style="width: 360px">
            <AppearancePanel />
        </Drawer>
    </div>
</template>
