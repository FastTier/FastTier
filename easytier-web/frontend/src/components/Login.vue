<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { InputText, Password, Button } from 'primevue';
import { useRouter } from 'vue-router';
import { useToast } from 'primevue/usetoast';
import { I18nUtils } from 'easytier-frontend-lib';
import { getApiBase } from "../modules/api-host"
import { useI18n } from 'vue-i18n'
import ApiClient, { Credential, RegisterData } from '../modules/api';
import Logo from '../assets/fasttier.svg'

const { t } = useI18n()

defineProps<{
    isRegistering: boolean;
}>();

const api = computed<ApiClient>(() => new ApiClient(getApiBase()));
const router = useRouter();
const toast = useToast();

const username = ref('');
const password = ref('');
const registerUsername = ref('');
const registerPassword = ref('');
const captcha = ref('');
const captchaSrc = computed(() => api.value.captcha_url());

const onSubmit = async () => {
    // Add your login logic here
    const credential: Credential = { username: username.value, password: password.value, };
    let ret = await api.value?.login(credential);
    if (ret.success) {
        router.push({ name: 'dashboard' });
    } else {
        toast.add({ severity: 'error', summary: 'Login Failed', detail: ret.message, life: 2000 });
    }
};

const onRegister = async () => {
    const credential: Credential = { username: registerUsername.value, password: registerPassword.value };
    const registerReq: RegisterData = { credentials: credential, captcha: captcha.value };
    let ret = await api.value?.register(registerReq);
    if (ret.success) {
        toast.add({ severity: 'success', summary: 'Register Success', detail: ret.message, life: 2000 });
        router.push({ name: 'login' });
    } else {
        toast.add({ severity: 'error', summary: 'Register Failed', detail: ret.message, life: 2000 });
    }
};

const oidcEnabled = ref(false);

const checkOidcConfig = async () => {
    oidcEnabled.value = (await api.value.getOidcConfig()).enabled;
};

const onSsoLogin = () => {
    window.location.href = api.value.oidcLoginUrl();
};

onMounted(async () => {
    await checkOidcConfig();
});

</script>

<template>
    <div class="auth-page">
        <aside class="auth-brand" aria-hidden="false">
            <div class="auth-brand-inner">
                <div class="auth-logo-row">
                    <img :src="Logo" alt="" class="auth-logo" />
                    <span>FastTier</span>
                </div>
                <h1>{{ t('web.login.tagline') }}</h1>
                <p>{{ t('web.login.subtitle') }}</p>
                <ul>
                    <li><i class="pi pi-bolt" aria-hidden="true"></i>{{ t('web.login.feature_direct') }}</li>
                    <li><i class="pi pi-shield" aria-hidden="true"></i>{{ t('web.login.feature_secure') }}</li>
                    <li><i class="pi pi-desktop" aria-hidden="true"></i>{{ t('web.login.feature_everywhere') }}</li>
                </ul>
            </div>
        </aside>

        <main class="auth-form-side">
            <Button icon="pi pi-language" type="button" class="auth-lang" severity="secondary" text rounded
                @click="I18nUtils.toggleLanguage" :aria-label="t('web.main.language')" />

            <div class="auth-card">
                <div class="auth-mobile-logo">
                    <img :src="Logo" alt="" />
                    <span>FastTier</span>
                </div>
                <h2>{{ isRegistering ? t('web.login.create_account') : t('web.login.welcome') }}</h2>
                <p class="auth-hint">{{ isRegistering ? t('web.login.create_account_hint') : t('web.login.welcome_hint') }}</p>

                <form v-if="!isRegistering" @submit.prevent="onSubmit" class="auth-form">
                    <div class="auth-field">
                        <label for="username">{{ t('web.login.username') }}</label>
                        <InputText id="username" v-model="username" required autocomplete="username" fluid />
                    </div>
                    <div class="auth-field">
                        <label for="password">{{ t('web.login.password') }}</label>
                        <Password inputId="password" v-model="password" required toggleMask :feedback="false"
                            autocomplete="current-password" fluid />
                    </div>
                    <Button :label="t('web.login.login')" type="submit" class="w-full" />
                    <div v-if="oidcEnabled" class="auth-divider"><span>{{ t('web.login.or') }}</span></div>
                    <Button v-if="oidcEnabled" :label="t('web.login.sso_login')" type="button" class="w-full"
                        severity="secondary" outlined icon="pi pi-key" @click="onSsoLogin" />
                    <p class="auth-switch">
                        <a href="#" @click.prevent="$router.replace({ name: 'register' })">{{ t('web.login.register') }}</a>
                    </p>
                </form>

                <form v-else @submit.prevent="onRegister" class="auth-form">
                    <div class="auth-field">
                        <label for="register-username">{{ t('web.login.username') }}</label>
                        <InputText id="register-username" v-model="registerUsername" required autocomplete="username" fluid />
                    </div>
                    <div class="auth-field">
                        <label for="register-password">{{ t('web.login.password') }}</label>
                        <Password inputId="register-password" v-model="registerPassword" required toggleMask
                            :feedback="false" autocomplete="new-password" fluid />
                    </div>
                    <div class="auth-field">
                        <label for="captcha">{{ t('web.login.captcha') }}</label>
                        <div class="auth-captcha">
                            <InputText id="captcha" v-model="captcha" required autocomplete="off" fluid />
                            <img :src="captchaSrc" alt="Captcha" />
                        </div>
                    </div>
                    <Button :label="t('web.login.register')" type="submit" class="w-full" />
                    <p class="auth-switch">
                        <a href="#" @click.prevent="$router.replace({ name: 'login' })">{{ t('web.login.back_to_login') }}</a>
                    </p>
                </form>
            </div>
        </main>
    </div>
</template>

<style scoped>
.auth-page {
    display: grid;
    grid-template-columns: minmax(0, 5fr) minmax(0, 6fr);
    min-height: 100vh;
    min-height: 100dvh;
    background: var(--p-content-background);
}

.auth-brand {
    position: relative;
    display: flex;
    align-items: center;
    padding: 64px;
    color: #fff;
    background:
        radial-gradient(90% 70% at 100% 0%, rgba(14, 165, 233, .55), transparent 60%),
        radial-gradient(80% 80% at 0% 100%, rgba(99, 102, 241, .55), transparent 60%),
        linear-gradient(135deg, #312e81 0%, #1e3a8a 100%);
    overflow: hidden;
}

.auth-brand::before {
    content: '';
    position: absolute;
    inset: 0;
    background-image: linear-gradient(rgba(255, 255, 255, .06) 1px, transparent 1px), linear-gradient(90deg, rgba(255, 255, 255, .06) 1px, transparent 1px);
    background-size: 40px 40px;
    mask-image: radial-gradient(70% 70% at 30% 40%, #000, transparent);
}

.auth-brand-inner {
    position: relative;
    max-width: 30rem;
}

.auth-logo-row {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 56px;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -.02em;
}

.auth-logo {
    width: 44px;
    height: 44px;
}

.auth-brand h1 {
    margin: 0 0 16px;
    font-size: 40px;
    font-weight: 700;
    line-height: 1.15;
    letter-spacing: -.03em;
}

.auth-brand p {
    margin: 0 0 32px;
    color: rgba(255, 255, 255, .8);
    font-size: 16px;
    line-height: 1.6;
}

.auth-brand ul {
    display: flex;
    flex-direction: column;
    gap: 14px;
    margin: 0;
    padding: 0;
    list-style: none;
}

.auth-brand li {
    display: flex;
    align-items: center;
    gap: 12px;
    color: rgba(255, 255, 255, .92);
    font-size: 14px;
}

.auth-brand li .pi {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 32px;
    height: 32px;
    flex: none;
    border-radius: 10px;
    background: rgba(255, 255, 255, .14);
    font-size: 14px;
}

.auth-form-side {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 32px 24px;
}

.auth-lang {
    position: absolute;
    top: 16px;
    right: 16px;
}

.auth-card {
    width: 100%;
    max-width: 24rem;
}

.auth-mobile-logo {
    display: none;
    align-items: center;
    gap: 10px;
    margin-bottom: 28px;
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -.02em;
}

.auth-mobile-logo img {
    width: 36px;
    height: 36px;
}

.auth-card h2 {
    margin: 0 0 6px;
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -.02em;
}

.auth-hint {
    margin: 0 0 28px;
    color: var(--p-text-muted-color);
}

.auth-form {
    display: flex;
    flex-direction: column;
    gap: 18px;
}

.auth-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
}

.auth-field label {
    font-size: 13px;
    font-weight: 600;
}

.auth-captcha {
    display: flex;
    align-items: center;
    gap: 10px;
}

.auth-captcha img {
    height: 40px;
    border-radius: 8px;
    border: 1px solid var(--p-content-border-color);
}

.auth-divider {
    display: flex;
    align-items: center;
    gap: 12px;
    color: var(--p-text-muted-color);
    font-size: 12px;
}

.auth-divider::before,
.auth-divider::after {
    content: '';
    flex: 1;
    height: 1px;
    background: var(--p-content-border-color);
}

.auth-switch {
    margin: 4px 0 0;
    text-align: center;
    font-size: 13px;
}

.auth-switch a {
    color: var(--p-primary-color);
    font-weight: 600;
    text-decoration: none;
}

.auth-switch a:hover {
    text-decoration: underline;
}

.auth-switch a:focus-visible {
    outline: 2px solid var(--p-primary-color);
    outline-offset: 3px;
    border-radius: 4px;
}

@media (max-width: 900px) {
    .auth-page {
        grid-template-columns: 1fr;
    }

    .auth-brand {
        display: none;
    }

    .auth-mobile-logo {
        display: flex;
    }
}
</style>
