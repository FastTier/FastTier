<script setup lang="ts">
import { computed, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputText from 'primevue/inputtext';
import Password from 'primevue/password';
import Toast from 'primevue/toast';
import Icon from '../../assets/fasttier.svg';
import { ApiError, api } from '../api';
import { refreshSession, startSession } from '../session';
import { locale, setLocale, tr } from '../i18n';
import { appearance, THEME_MODES } from '../theme';
import { useNotify } from '../use';

const props = defineProps<{ registering: boolean }>();
const route = useRoute();
const router = useRouter();
const notify = useNotify();

const identifier = ref('');
const email = ref('');
const username = ref('');
const password = ref('');
const totp = ref('');
const needsTotp = ref(false);
const inviteCode = ref('');
const busy = ref(false);

const canSubmit = computed(() => (props.registering ? email.value.trim() !== '' : identifier.value.trim() !== '') && password.value.length > 0 && (!needsTotp.value || totp.value.trim().length === 6));

async function submit() {
    if (!canSubmit.value || busy.value) return;
    busy.value = true;
    try {
        const result = props.registering
            ? await api.register({
                email: email.value.trim(),
                username: username.value.trim() || undefined,
                password: password.value,
                invite_code: inviteCode.value.trim() || undefined,
            })
            : await api.login(identifier.value.trim(), password.value, needsTotp.value ? totp.value.trim() : undefined);
        startSession(result.token, result.user);
        await refreshSession();
        const redirect = route.query.redirect;
        router.replace(typeof redirect === 'string' && redirect.startsWith('/p') ? redirect : '/p');
    } catch (error) {
        if (error instanceof ApiError && error.code === 'totp_required') {
            needsTotp.value = true;
            notify.ok(tr('auth.totp_required'));
        } else {
            notify.fail(error);
        }
    } finally {
        busy.value = false;
    }
}

function cycleMode() {
    appearance.mode = THEME_MODES[(THEME_MODES.indexOf(appearance.mode) + 1) % THEME_MODES.length];
}
</script>

<template>
    <div class="ft-app ft-auth">
        <Toast position="bottom-right" />
        <div class="ft-auth-top">
            <Button text rounded :label="locale === 'zh' ? 'EN' : '中'" @click="setLocale(locale === 'zh' ? 'en' : 'zh')" />
            <Button text rounded icon="pi pi-circle-half-fill" aria-label="Colour mode" @click="cycleMode" />
        </div>
        <form class="ft-card" @submit.prevent="submit">
            <div class="ft-auth-brand">
                <img :src="Icon" alt="" />
                <div>
                    <strong style="font-size: 20px">{{ tr('app.name') }}</strong>
                    <div class="ft-muted" style="font-size: 12px">{{ tr(registering ? 'auth.title_register' : 'auth.title_login') }}</div>
                </div>
            </div>
            <div class="ft-form">
                <template v-if="registering">
                    <div class="ft-field"><label>{{ tr('auth.email') }}</label><InputText v-model="email" type="email" autocomplete="email" fluid /></div>
                    <div class="ft-field"><label>{{ tr('auth.username') }}</label><InputText v-model="username" autocomplete="username" fluid /></div>
                </template>
                <div v-else class="ft-field"><label>{{ tr('auth.identifier') }}</label><InputText v-model="identifier" autocomplete="username" fluid /></div>
                <div v-if="needsTotp" class="ft-field"><label>{{ tr('auth.totp_code') }}</label>
                    <InputText v-model="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" class="ft-mono" data-testid="login-totp" />
                </div>
                <div class="ft-field"><label>{{ tr('auth.password') }}</label>
                    <Password v-model="password" :feedback="false" toggle-mask fluid
                        :input-props="{ autocomplete: registering ? 'new-password' : 'current-password' }" />
                </div>
                <div v-if="registering" class="ft-field"><label>{{ tr('auth.invite_code') }}</label><InputText v-model="inviteCode" fluid /></div>
                <Button type="submit" :label="tr(registering ? 'auth.register' : 'auth.login')" :loading="busy" :disabled="!canSubmit" fluid />
                <router-link :to="{ name: registering ? 'p-login' : 'p-register' }" class="ft-muted" style="text-align: center; font-size: 13px">
                    {{ tr(registering ? 'auth.to_login' : 'auth.to_register') }}
                </router-link>
            </div>
        </form>
    </div>
</template>
