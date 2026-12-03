<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import { api } from '../api';
import { refreshSession, startSession } from '../session';
import { errorText, tr } from '../i18n';

const route = useRoute();
const router = useRouter();
const failure = ref('');

onMounted(async () => {
    const ticket = typeof route.query.ticket === 'string' ? route.query.ticket : '';
    try {
        const result = await api.oidcExchange(ticket);
        startSession(result.token, result.user);
        await refreshSession();
        router.replace(result.redirect?.startsWith('/p') ? result.redirect : '/p');
    } catch (error) {
        failure.value = errorText(error);
    }
});
</script>

<template>
    <div class="ft-app ft-auth">
        <section class="ft-card ft-empty" data-testid="oidc-card">
            <template v-if="!failure">{{ tr('auth.sso_working') }}</template>
            <template v-else>
                <p style="margin: 0">{{ tr('auth.sso_failed') }}</p>
                <p class="ft-muted">{{ failure }}</p>
                <Button :label="tr('auth.back_to_login')" @click="router.replace({ name: 'p-login' })" />
            </template>
        </section>
    </div>
</template>
