<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Button from 'primevue/button';
import InputText from 'primevue/inputtext';
import Password from 'primevue/password';
import Toast from 'primevue/toast';
import Icon from '../../assets/fasttier.svg';
import { ApiError, api } from '../api';
import { refreshSession, startSession } from '../session';
import { assertPasskey, passkeysSupported } from '../webauthn';
import { locale, setLocale, tr } from '../i18n';
import { appearance, THEME_MODES } from '../theme';
import { brand, brandName } from '../branding';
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
const recovery = ref<'off' | 'forgot' | 'reset'>('off');
const resetEmail = ref('');
const resetCode = ref('');
const newPassword = ref('');
const sso = ref({ enabled: false, label: '' });
const passkey = ref({ enabled: false, rp_id: '', rp_name: '' });
const passkeySupported = passkeysSupported();
const captcha = ref({ enabled: false, site_key: '', script_url: '' });
const captchaToken = ref('');
const captchaHost = ref<HTMLElement | null>(null);
let captchaWidget: unknown = null;

function loadCaptchaScript(): Promise<void> {
    if ((window as any).turnstile) return Promise.resolve();
    return new Promise(resolve => {
        const script = document.createElement('script');
        script.src = captcha.value.script_url || 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        script.async = true;
        script.onload = () => resolve();
        script.onerror = () => resolve();
        document.head.appendChild(script);
    });
}

async function setupCaptcha() {
    try { captcha.value = await api.captchaMeta(); } catch { return; }
    if (!captcha.value.enabled) return;
    await loadCaptchaScript();
    await nextTick();
    renderWidget();
}

function renderWidget() {
    const turnstile = (window as any).turnstile;
    if (!turnstile || !captchaHost.value) return;
    captchaWidget = turnstile.render(captchaHost.value, {
        sitekey: captcha.value.site_key,
        callback: (token: string) => { captchaToken.value = token; },
        'expired-callback': () => { captchaToken.value = ''; },
        'error-callback': () => { captchaToken.value = ''; },
    });
}

watch(() => recovery.value, async value => {
    if (value === 'off') {
        await nextTick();
        renderWidget();
    }
});

function resetCaptcha() {
    captchaToken.value = '';
    const turnstile = (window as any).turnstile;
    if (turnstile && captchaWidget !== null) turnstile.reset(captchaWidget);
}

onMounted(() => {
    try { api.oidcMeta().then(meta => { sso.value = meta; }).catch(() => {}); } catch { /* single sign-on stays hidden */ }
    try { api.passkeyMeta().then(meta => { passkey.value = meta; }).catch(() => {}); } catch { /* passkeys stay hidden */ }
    setupCaptcha();
});

function targetPath(): string {
    const redirect = route.query.redirect;
    return typeof redirect === 'string' && redirect.startsWith('/p') ? redirect : '/p';
}

async function startSso() {
    if (busy.value) return;
    busy.value = true;
    try {
        const { url } = await api.oidcStart(targetPath());
        window.location.href = url;
    } catch (error) { notify.fail(error); busy.value = false; }
}

async function signInWithPasskey() {
    if (busy.value) return;
    busy.value = true;
    try {
        const options = await api.passkeyAssertionOptions(identifier.value.trim() || undefined);
        const result = await api.passkeyLogin(await assertPasskey(options));
        startSession(result.token, result.user);
        await refreshSession();
        router.replace(targetPath());
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

const canSubmit = computed(() => (props.registering ? email.value.trim() !== '' : identifier.value.trim() !== '') && password.value.length > 0 && (!needsTotp.value || totp.value.trim().length === 6) && (!captcha.value.enabled || captchaToken.value !== ''));
const canRecover = computed(() => recovery.value === 'forgot'
    ? resetEmail.value.trim() !== ''
    : resetCode.value.trim().length === 6 && newPassword.value.length >= 8);

async function sendCode() {
    if (!canRecover.value || busy.value) return;
    busy.value = true;
    try {
        await api.forgotPassword(resetEmail.value.trim());
        recovery.value = 'reset';
        notify.ok(tr('auth.reset_sent'));
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function resetPassword() {
    if (!canRecover.value || busy.value) return;
    busy.value = true;
    try {
        await api.resetPassword({ email: resetEmail.value.trim(), code: resetCode.value.trim(), password: newPassword.value });
        identifier.value = resetEmail.value.trim();
        password.value = '';
        resetCode.value = '';
        newPassword.value = '';
        recovery.value = 'off';
        notify.ok(tr('auth.reset_done'));
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

function openRecovery() {
    resetEmail.value = identifier.value.includes('@') ? identifier.value.trim() : '';
    recovery.value = 'forgot';
}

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
                captcha_token: captchaToken.value || undefined,
            })
            : await api.login(identifier.value.trim(), password.value, needsTotp.value ? totp.value.trim() : undefined, captchaToken.value || undefined);
        startSession(result.token, result.user);
        await refreshSession();
        router.replace(targetPath());
    } catch (error) {
        resetCaptcha();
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
        <form class="ft-card" @submit.prevent="recovery === 'forgot' ? sendCode() : recovery === 'reset' ? resetPassword() : submit()">
            <div class="ft-auth-brand">
                <img :src="brand.logo_url || Icon" alt="" />
                <div>
                    <strong style="font-size: 20px">{{ brandName() }}</strong>
                    <div class="ft-muted" style="font-size: 12px">{{ tr(recovery !== 'off' ? 'auth.forgot_title' : registering ? 'auth.title_register' : 'auth.title_login', { brand: brandName() }) }}</div>
                </div>
            </div>
            <div class="ft-form">
                <template v-if="recovery === 'forgot'">
                    <p class="ft-muted" style="margin: 0; font-size: 13px">{{ tr('auth.forgot_hint') }}</p>
                    <div class="ft-field"><label>{{ tr('auth.email') }}</label><InputText v-model="resetEmail" type="email" autocomplete="email" data-testid="forgot-email" fluid /></div>
                    <Button type="submit" :label="tr('auth.send_code')" :loading="busy" :disabled="!canRecover" fluid data-testid="forgot-send" />
                    <Button type="button" :label="tr('auth.back_to_login')" severity="secondary" text size="small" @click="recovery = 'off'" />
                </template>
                <template v-else-if="recovery === 'reset'">
                    <p class="ft-muted" style="margin: 0; font-size: 13px">{{ tr('auth.reset_hint') }}</p>
                    <div class="ft-field"><label>{{ tr('auth.reset_code') }}</label>
                        <InputText v-model="resetCode" inputmode="numeric" maxlength="6" class="ft-mono" data-testid="reset-code" />
                    </div>
                    <div class="ft-field"><label>{{ tr('auth.new_password') }}</label>
                        <Password v-model="newPassword" :feedback="false" toggle-mask fluid :input-props="{ autocomplete: 'new-password' }" data-testid="reset-password" />
                    </div>
                    <Button type="submit" :label="tr('auth.reset')" :loading="busy" :disabled="!canRecover" fluid data-testid="reset-submit" />
                    <Button type="button" :label="tr('auth.forgot_again')" severity="secondary" text size="small" @click="recovery = 'forgot'" />
                </template>
                <template v-else>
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
                    <div v-if="captcha.enabled" ref="captchaHost" style="display: flex; justify-content: center" data-testid="captcha" />
                    <Button type="submit" :label="tr(registering ? 'auth.register' : 'auth.login')" :loading="busy" :disabled="!canSubmit" fluid />
                    <router-link :to="{ name: registering ? 'p-login' : 'p-register' }" class="ft-muted" style="text-align: center; font-size: 13px">
                        {{ tr(registering ? 'auth.to_login' : 'auth.to_register') }}
                    </router-link>
                    <Button v-if="!registering" type="button" :label="tr('auth.forgot')" severity="secondary" text size="small" data-testid="forgot-link" @click="openRecovery" />
                    <Button v-if="!registering && sso.enabled" type="button" :label="sso.label || tr('auth.sso')" icon="pi pi-key" severity="secondary" outlined data-testid="oidc-login" @click="startSso" />
                    <Button v-if="!registering && passkey.enabled && passkeySupported" type="button" :label="tr('auth.passkey_login')" icon="pi pi-fingerprint" severity="secondary" outlined data-testid="passkey-login" @click="signInWithPasskey" />
                </template>
            </div>
        </form>
    </div>
</template>
