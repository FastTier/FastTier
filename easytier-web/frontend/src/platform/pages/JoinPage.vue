<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import { api } from '../api';
import { refreshSession } from '../session';
import { errorText, tr } from '../i18n';

const route = useRoute();
const router = useRouter();
const failure = ref('');
const accepting = ref(true);

onMounted(async () => {
    try {
        await api.acceptInvitation(String(route.params.code ?? ''));
        await refreshSession();
        router.replace({ name: 'p-overview' });
    } catch (error) {
        failure.value = errorText(error);
        accepting.value = false;
    }
});
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('join.title') }}</h1>
    </div>
    <section class="ft-card ft-empty" data-testid="join-card">
        <template v-if="accepting">{{ tr('join.accepting') }}</template>
        <template v-else>
            <p style="margin: 0">{{ tr('join.failed') }}</p>
            <p class="ft-muted" data-testid="join-error">{{ failure }}</p>
            <Button :label="tr('join.organizations')" @click="router.push({ name: 'p-orgs' })" />
        </template>
    </section>
</template>
