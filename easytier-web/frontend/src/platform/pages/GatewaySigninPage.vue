<script setup lang="ts">
// The access gateway sends visitors here to sign in before it lets them reach a
// published application. Once signed in we ask the platform for a grant bound to
// the application's host and hand it back to the gateway, which sets a cookie.
import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import Toast from 'primevue/toast';
import { ApiError, api } from '../api';
import { session, signOut } from '../session';
import { tr } from '../i18n';

const CALLBACK = '/__fasttier/callback';
const route = useRoute();
const router = useRouter();

const host = ref('');
const problem = ref<'' | 'invalid' | 'denied' | 'failed'>('');
const detail = ref('');

/** Only a same-origin-as-the-host redirect may receive the grant. */
function target(): { host: string; origin: string; next: string } | null {
    const query = route.query;
    const host = typeof query.host === 'string' ? query.host.trim().toLowerCase() : '';
    const origin = typeof query.origin === 'string' ? query.origin : '';
    const next = typeof query.next === 'string' ? query.next : '/';
    if (!/^[a-z0-9.-]+$/.test(host) || !host.includes('.')) return null;
    let parsed: URL;
    try { parsed = new URL(origin); } catch { return null; }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.hostname.toLowerCase() !== host) return null;
    if (!next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return null;
    return { host, origin: `${parsed.protocol}//${parsed.host}`, next };
}

async function run() {
    const place = target();
    if (!place) { problem.value = 'invalid'; return; }
    host.value = place.host;
    try {
        const grant = await api.grant(place.host);
        const query = new URLSearchParams({ token: grant.token, next: place.next });
        window.location.replace(`${place.origin}${CALLBACK}?${query}`);
    } catch (error) {
        const code = error instanceof ApiError ? error.code : '';
        if (code === 'access_denied') problem.value = 'denied';
        else if (code === 'app_not_found') problem.value = 'invalid';
        else { problem.value = 'failed'; detail.value = error instanceof Error ? error.message : ''; }
    }
}

async function switchUser() {
    await signOut();
    router.replace({ name: 'p-login', query: { redirect: route.fullPath } });
}

onMounted(run);
</script>

<template>
    <div class="ft-app ft-auth">
        <Toast position="bottom-right" />
        <div class="ft-card" style="max-width: 460px">
            <div class="ft-form">
                <template v-if="problem === 'invalid'">
                    <h2 style="margin: 0">{{ tr('apps.signin_title', { app: host || 'app' }) }}</h2>
                    <p class="ft-muted">{{ tr('apps.signin_invalid') }}</p>
                </template>
                <template v-else-if="problem === 'denied'">
                    <h2 style="margin: 0">{{ tr('apps.signin_title', { app: host }) }}</h2>
                    <p class="ft-muted">{{ tr('apps.signin_denied') }}</p>
                    <p v-if="session.user" class="ft-mono" style="font-size: 13px">{{ session.user.email ?? session.user.username }}</p>
                    <Button :label="tr('apps.signin_switch')" severity="secondary" data-testid="signin-switch" @click="switchUser" />
                </template>
                <template v-else-if="problem === 'failed'">
                    <h2 style="margin: 0">{{ tr('apps.signin_title', { app: host }) }}</h2>
                    <p class="ft-muted">{{ tr('apps.signin_hint') }}</p>
                    <Button :label="tr('apps.signin_continue')" data-testid="signin-retry" @click="run" />
                </template>
                <template v-else>
                    <h2 style="margin: 0">{{ tr('apps.signin_title', { app: host || '…' }) }}</h2>
                    <p class="ft-muted">{{ tr('apps.signin_hint') }}</p>
                    <div class="ft-row"><i class="pi pi-spin pi-spinner" /><span class="ft-muted">{{ tr('common.loading') }}</span></div>
                </template>
            </div>
        </div>
    </div>
</template>
