<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import Button from 'primevue/button';
import Checkbox from 'primevue/checkbox';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import Select from 'primevue/select';
import Textarea from 'primevue/textarea';
import ToggleSwitch from 'primevue/toggleswitch';
import { api, type AddonPayload, type AdminOrder, type AdminOrg, type AdminUser, type MailMessage, type PlanPayload, type Product, type RedeemCode, type SmsMessage } from '../api';
import { can, session } from '../session';
import { tr, type MessageKey } from '../i18n';
import { loadBranding } from '../branding';
import { formatTime, money, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const products = ref<Product[]>([]);
const codes = ref<RedeemCode[]>([]);
const enforce = ref(false);
const registration = ref('open');
const defaults = ref('{}');
const gateway = ref({ public_url: '', epay_url: '', epay_pid: '', epay_key: '', stripe_secret: '', stripe_webhook_secret: '', stripe_base_url: '', stripe_currency: '' });
const mail = ref({ provider: 'capture', from: '', key: '' });
const oidc = ref({ issuer: '', client_id: '', secret: '', label: '' });
const sms = ref({ provider: 'capture', url: '', token: '' });
const captcha = ref({ provider: 'off', site_key: '', secret: '', verify_url: '', script_url: '' });
const passkey = ref({ rp_id: '', rp_name: '', origin: '' });
const alerts = ref({ seconds: 0 });
const patrolSummary = ref('');
const identity = ref({ name: '', logo: '' });
const scim = ref({ token: '' });
const legacy = ref({ webhook: '', internal: '' });
const rustBackend = ref(false);
const smsMessages = ref<SmsMessage[]>([]);
const messages = ref<MailMessage[]>([]);
const orgRows = ref<AdminOrg[]>([]);
const userRows = ref<AdminUser[]>([]);
const orderRows = ref<AdminOrder[]>([]);
const orgQuery = ref('');
const userQuery = ref('');
const orderQuery = ref('');
const ready = ref(false);
const MASK = '********';
const productDialog = ref(false);
const codeDialog = ref(false);

const GB = 1_000_000_000;
const MBIT = 125_000;
const QUOTAS = [
    { key: 'networks', label: 'billing.networks' as MessageKey, scale: 1 },
    { key: 'nodes', label: 'billing.nodes' as MessageKey, scale: 1 },
    { key: 'terminals', label: 'billing.terminals' as MessageKey, scale: 1 },
    { key: 'traffic_bytes', label: 'billing.traffic' as MessageKey, scale: GB },
    { key: 'bandwidth_bps', label: 'billing.bandwidth' as MessageKey, scale: MBIT },
] as const;
const ADDON_KINDS = QUOTAS.map(q => q.key);

type QuotaDraft = { value: number | null; unlimited: boolean };
const blankQuotas = () => Object.fromEntries(QUOTAS.map(q => [q.key, { value: null, unlimited: false } as QuotaDraft]));
const blankProduct = () => ({
    code: '', name: '', description: '', kind: 'plan', price: 0, months: 1, sort: 0, active: true,
    quotas: blankQuotas() as Record<string, QuotaDraft>, features: '', addonKind: 'networks', addonAmount: 1,
});
const product = ref(blankProduct());
const codeForm = ref({ value: 10, max_uses: 1, days: null as number | null, code: '', note: '' });
const created = ref('');

async function load() {
    if (!can.platform()) return;
    try {
        const [p, s, c, m, x, health] = await Promise.all([api.adminProducts(), api.settings(), api.redeemCodes(), api.mail(), api.sms(), api.health()]);
        products.value = p.products; codes.value = c.codes; messages.value = m.messages; smsMessages.value = x.messages;
        rustBackend.value = health.backend === 'rust';
        enforce.value = s.settings.billing_enforce === '1';
        registration.value = s.settings.registration ?? 'open';
        defaults.value = s.settings.billing_default_entitlements ?? '{}';
        gateway.value = {
            public_url: s.settings.public_url ?? '',
            epay_url: s.settings.epay_url ?? '',
            epay_pid: s.settings.epay_pid ?? '',
            epay_key: s.settings.epay_key ?? '',
            stripe_secret: s.settings.stripe_secret ?? '',
            stripe_webhook_secret: s.settings.stripe_webhook_secret ?? '',
            stripe_base_url: s.settings.stripe_base_url ?? '',
            stripe_currency: s.settings.stripe_currency ?? '',
        };
        mail.value = { provider: s.settings.mail_provider ?? 'capture', from: s.settings.mail_from ?? '', key: s.settings.resend_key ?? '' };
        oidc.value = { issuer: s.settings.oidc_issuer ?? '', client_id: s.settings.oidc_client_id ?? '', secret: s.settings.oidc_client_secret ?? '', label: s.settings.oidc_label ?? '' };
        sms.value = { provider: s.settings.sms_provider ?? 'capture', url: s.settings.sms_webhook_url ?? '', token: s.settings.sms_webhook_token ?? '' };
        captcha.value = {
            provider: s.settings.captcha_provider ?? 'off',
            site_key: s.settings.turnstile_site_key ?? '',
            secret: s.settings.turnstile_secret ?? '',
            verify_url: s.settings.turnstile_verify_url ?? '',
            script_url: s.settings.turnstile_script_url ?? '',
        };
        passkey.value = {
            rp_id: s.settings.passkey_rp_id ?? '',
            rp_name: s.settings.passkey_rp_name ?? '',
            origin: s.settings.passkey_origin ?? '',
        };
        alerts.value = { seconds: Number(s.settings.alert_offline_seconds ?? 0) || 0 };
        identity.value = { name: s.settings.brand_name ?? '', logo: s.settings.brand_logo_url ?? '' };
        scim.value = { token: s.settings.scim_token ?? '' };
        legacy.value = { webhook: s.settings.legacy_webhook_secret ?? '', internal: s.settings.legacy_internal_token ?? '' };
    } catch (error) { notify.fail(error); } finally { ready.value = true; }
    void loadDirectory();
}
onMounted(load);

async function loadDirectory() {
    try {
        const [orgs, users, orders] = await Promise.all([
            api.adminOrgs(orgQuery.value.trim()),
            api.adminUsers(userQuery.value.trim()),
            api.adminOrders(orderQuery.value.trim()),
        ]);
        orgRows.value = orgs.orgs;
        userRows.value = users.users;
        orderRows.value = orders.orders;
    } catch (error) { notify.fail(error); }
}

let searchTimer: ReturnType<typeof setTimeout> | undefined;
watch([orgQuery, userQuery, orderQuery], () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { void loadDirectory(); }, 250);
});

async function toggleUser(user: AdminUser) {
    try {
        await api.setUserStatus(user.id, user.status === 'active' ? 'disabled' : 'active');
        await loadDirectory();
        notify.ok(tr('common.saved'));
    } catch (error) { notify.fail(error); }
}

async function saveGateway() {
    try {
        const secrets = ['epay_key', 'stripe_secret', 'stripe_webhook_secret'];
        for (const [key, value] of Object.entries(gateway.value)) {
            if (value && !(secrets.includes(key) && value === MASK)) await api.saveSetting(key, value.trim());
        }
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function setSetting(key: string, value: string) {
    try { await api.saveSetting(key, value); notify.ok(tr('common.saved')); } catch (error) { notify.fail(error); await load(); }
}

async function saveMail() {
    try {
        await api.saveSetting('mail_provider', mail.value.provider);
        if (mail.value.from) await api.saveSetting('mail_from', mail.value.from.trim());
        if (mail.value.key && mail.value.key !== MASK) await api.saveSetting('resend_key', mail.value.key.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveOidc() {
    try {
        if (oidc.value.issuer) await api.saveSetting('oidc_issuer', oidc.value.issuer.trim());
        if (oidc.value.client_id) await api.saveSetting('oidc_client_id', oidc.value.client_id.trim());
        if (oidc.value.label) await api.saveSetting('oidc_label', oidc.value.label.trim());
        if (oidc.value.secret && oidc.value.secret !== MASK) await api.saveSetting('oidc_client_secret', oidc.value.secret.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveSms() {
    try {
        await api.saveSetting('sms_provider', sms.value.provider);
        if (sms.value.url) await api.saveSetting('sms_webhook_url', sms.value.url.trim());
        if (sms.value.token && sms.value.token !== MASK) await api.saveSetting('sms_webhook_token', sms.value.token.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveCaptcha() {
    try {
        await api.saveSetting('captcha_provider', captcha.value.provider);
        if (captcha.value.site_key) await api.saveSetting('turnstile_site_key', captcha.value.site_key.trim());
        if (captcha.value.verify_url) await api.saveSetting('turnstile_verify_url', captcha.value.verify_url.trim());
        if (captcha.value.script_url) await api.saveSetting('turnstile_script_url', captcha.value.script_url.trim());
        if (captcha.value.secret && captcha.value.secret !== MASK) await api.saveSetting('turnstile_secret', captcha.value.secret.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function savePasskey() {
    try {
        if (passkey.value.rp_id) await api.saveSetting('passkey_rp_id', passkey.value.rp_id.trim());
        if (passkey.value.rp_name) await api.saveSetting('passkey_rp_name', passkey.value.rp_name.trim());
        if (passkey.value.origin) await api.saveSetting('passkey_origin', passkey.value.origin.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveAlerts() {
    try {
        await api.saveSetting('alert_offline_seconds', String(alerts.value.seconds ?? 0));
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function scanAlerts() {
    try {
        const result = await api.patrolAlerts();
        const offline = Object.values(result.offline).reduce((sum, n) => sum + n, 0);
        const recovered = Object.values(result.recovered).reduce((sum, n) => sum + n, 0);
        patrolSummary.value = tr('alerts.summary', { offline, recovered });
        notify.ok(tr('alerts.scanned'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveBranding() {
    try {
        if (identity.value.name.trim()) await api.saveSetting('brand_name', identity.value.name.trim());
        if (identity.value.logo.trim()) await api.saveSetting('brand_logo_url', identity.value.logo.trim());
        notify.ok(tr('common.saved'));
        await load();
        await loadBranding();
    } catch (error) { notify.fail(error); }
}

async function saveScim() {
    try {
        if (scim.value.token && scim.value.token !== MASK) await api.saveSetting('scim_token', scim.value.token.trim());
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveLegacy() {
    try {
        for (const [key, value] of [['legacy_webhook_secret', legacy.value.webhook], ['legacy_internal_token', legacy.value.internal]]) {
            if (value && value !== MASK) await api.saveSetting(key, value.trim());
        }
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

function planPayload(): PlanPayload {
    const payload: Record<string, unknown> = {};
    for (const quota of QUOTAS) {
        const draft = product.value.quotas[quota.key];
        if (draft.unlimited) payload[quota.key] = 'unlimited';
        else if (draft.value) payload[quota.key] = Math.round(draft.value * quota.scale);
    }
    const features = product.value.features.split(',').map(f => f.trim()).filter(Boolean);
    if (features.length) payload.features = features;
    return payload as PlanPayload;
}

async function saveProduct() {
    const p = product.value;
    const scale = QUOTAS.find(q => q.key === p.addonKind)?.scale ?? 1;
    const payload: PlanPayload | AddonPayload = p.kind === 'plan'
        ? planPayload()
        : { kind: p.addonKind as AddonPayload['kind'], amount: Math.max(1, Math.round(p.addonAmount * scale)) };
    try {
        await api.createProduct({
            code: p.code, kind: p.kind, name: p.name, description: p.description,
            price_cents: Math.round(p.price * 100), months: p.kind === 'addon' && p.months === 0 ? 0 : p.months,
            sort: p.sort, active: p.active, payload,
        });
        productDialog.value = false;
        product.value = blankProduct();
        notify.ok(tr('common.created'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function toggleProduct(item: Product) {
    try { await api.updateProduct(item.id, { active: !item.active }); await load(); } catch (error) { notify.fail(error); }
}

async function saveCode() {
    const f = codeForm.value;
    try {
        const result = await api.createRedeemCode({
            cents: Math.round(f.value * 100), max_uses: f.max_uses,
            expires_in: f.days ? f.days * 86400 : undefined, code: f.code.trim() || undefined, note: f.note || undefined,
        });
        codeDialog.value = false;
        created.value = result.code;
        codeForm.value = { value: 10, max_uses: 1, days: null, code: '', note: '' };
        notify.ok(tr('platform.code_created', { code: result.code }));
        await load();
    } catch (error) { notify.fail(error); }
}

function removeCode(code: RedeemCode) {
    confirmDelete(`${money(code.cents)} · ${code.note || code.id.slice(0, 8)}`, async () => {
        try { await api.deleteRedeemCode(code.id); await load(); } catch (error) { notify.fail(error); }
    });
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('platform.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
    </div>
    <section v-if="!can.platform()" class="ft-card ft-empty">{{ tr('err.forbidden') }}</section>
    <template v-else>
        <section class="ft-card">
            <h2>{{ tr('platform.settings') }}</h2>
            <div class="ft-form" style="max-width: 560px">
                <div class="ft-row"><ToggleSwitch v-model="enforce" input-id="enforce" data-testid="enforce" @update:model-value="v => setSetting('billing_enforce', v ? '1' : '0')" /><label for="enforce">{{ tr('platform.enforce') }}</label></div>
                <div class="ft-field"><label>{{ tr('platform.registration') }}</label>
                    <Select v-model="registration" :options="['open', 'invite_only', 'closed']" fluid @change="setSetting('registration', registration)">
                        <template #value="{ value }">{{ tr(`platform.reg_${value}` as MessageKey) }}</template>
                        <template #option="{ option }">{{ tr(`platform.reg_${option}` as MessageKey) }}</template>
                    </Select>
                </div>
                <div class="ft-field"><label>{{ tr('platform.default_ent') }}</label>
                    <Textarea v-model="defaults" rows="3" class="ft-mono" data-testid="default-ent" />
                    <div class="ft-row" style="justify-content: flex-end"><Button :label="tr('common.save')" size="small" @click="setSetting('billing_default_entitlements', defaults)" /></div>
                </div>
            </div>
        </section>

        <section class="ft-card">
            <h2>{{ tr('platform.gateway') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveGateway">
                <div class="ft-field"><label>{{ tr('platform.public_url') }}</label><InputText v-model="gateway.public_url" :disabled="!ready" placeholder="https://fasttier.example.com" data-testid="gw-public" /></div>
                <div class="ft-field"><label>{{ tr('platform.epay_url') }}</label><InputText v-model="gateway.epay_url" :disabled="!ready" placeholder="https://pay.example.com" data-testid="gw-url" /></div>
                <div class="ft-row">
                    <div class="ft-field" style="flex: 1"><label>{{ tr('platform.epay_pid') }}</label><InputText v-model="gateway.epay_pid" :disabled="!ready" data-testid="gw-pid" /></div>
                    <div class="ft-field" style="flex: 2"><label>{{ tr('platform.epay_key') }}</label><InputText v-model="gateway.epay_key" :disabled="!ready" type="password" autocomplete="new-password" data-testid="gw-key" /></div>
                </div>
                <div class="ft-field"><label>{{ tr('platform.stripe_secret') }}</label><InputText v-model="gateway.stripe_secret" :disabled="!ready" type="password" autocomplete="new-password" placeholder="sk_live_…" data-testid="gw-stripe-secret" /></div>
                <div class="ft-field"><label>{{ tr('platform.stripe_webhook_secret') }}</label><InputText v-model="gateway.stripe_webhook_secret" :disabled="!ready" type="password" autocomplete="new-password" placeholder="whsec_…" data-testid="gw-stripe-webhook" /></div>
                <div class="ft-row">
                    <div class="ft-field" style="flex: 2"><label>{{ tr('platform.stripe_base_url') }}</label><InputText v-model="gateway.stripe_base_url" :disabled="!ready" placeholder="https://api.stripe.com" data-testid="gw-stripe-base" /></div>
                    <div class="ft-field" style="flex: 1"><label>{{ tr('platform.stripe_currency') }}</label><InputText v-model="gateway.stripe_currency" :disabled="!ready" placeholder="cny" maxlength="3" data-testid="gw-stripe-currency" /></div>
                </div>
                <small class="ft-muted">{{ tr('platform.stripe_hint') }}</small>
                <small class="ft-muted">{{ tr('platform.key_kept') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="gw-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('mail.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveMail">
                <div class="ft-field"><label>{{ tr('mail.provider') }}</label>
                    <Select v-model="mail.provider" :options="['capture', 'resend']" fluid data-testid="mail-provider">
                        <template #value="{ value }">{{ tr(`mail.${value}` as MessageKey) }}</template>
                        <template #option="{ option }">{{ tr(`mail.${option}` as MessageKey) }}</template>
                    </Select>
                </div>
                <div class="ft-field"><label>{{ tr('mail.from') }}</label><InputText v-model="mail.from" placeholder="FastTier <no-reply@example.com>" data-testid="mail-from" /></div>
                <div class="ft-field"><label>{{ tr('mail.key') }}</label><InputText v-model="mail.key" type="password" autocomplete="new-password" data-testid="mail-key" /></div>
                <small class="ft-muted">{{ tr('mail.capture_hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="mail-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('oidc.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveOidc">
                <div class="ft-field"><label>{{ tr('oidc.issuer') }}</label><InputText v-model="oidc.issuer" placeholder="https://id.example.com" data-testid="oidc-issuer" /></div>
                <div class="ft-field"><label>{{ tr('oidc.client_id') }}</label><InputText v-model="oidc.client_id" data-testid="oidc-client" /></div>
                <div class="ft-field"><label>{{ tr('oidc.secret') }}</label><InputText v-model="oidc.secret" type="password" autocomplete="new-password" data-testid="oidc-secret" /></div>
                <div class="ft-field"><label>{{ tr('oidc.label') }}</label><InputText v-model="oidc.label" placeholder="Company SSO" data-testid="oidc-label" /></div>
                <small class="ft-muted">{{ tr('oidc.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="oidc-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('sms.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveSms">
                <div class="ft-field"><label>{{ tr('sms.provider') }}</label>
                    <Select v-model="sms.provider" :options="['capture', 'webhook']" fluid data-testid="sms-provider">
                        <template #value="{ value }">{{ tr(`sms.${value}` as MessageKey) }}</template>
                        <template #option="{ option }">{{ tr(`sms.${option}` as MessageKey) }}</template>
                    </Select>
                </div>
                <div class="ft-field"><label>{{ tr('sms.url') }}</label><InputText v-model="sms.url" placeholder="https://sms.example.com/send" data-testid="sms-url" /></div>
                <div class="ft-field"><label>{{ tr('sms.token') }}</label><InputText v-model="sms.token" type="password" autocomplete="new-password" data-testid="sms-token" /></div>
                <small class="ft-muted">{{ tr('sms.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="sms-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('captcha.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveCaptcha">
                <div class="ft-field"><label>{{ tr('captcha.provider') }}</label>
                    <Select v-model="captcha.provider" :options="['off', 'turnstile']" fluid data-testid="captcha-provider">
                        <template #value="{ value }">{{ tr(`captcha.${value}` as MessageKey) }}</template>
                        <template #option="{ option }">{{ tr(`captcha.${option}` as MessageKey) }}</template>
                    </Select>
                </div>
                <div class="ft-field"><label>{{ tr('captcha.site_key') }}</label><InputText v-model="captcha.site_key" data-testid="captcha-site" /></div>
                <div class="ft-field"><label>{{ tr('captcha.secret') }}</label><InputText v-model="captcha.secret" type="password" autocomplete="new-password" data-testid="captcha-secret" /></div>
                <div class="ft-field"><label>{{ tr('captcha.verify_url') }}</label><InputText v-model="captcha.verify_url" placeholder="https://challenges.cloudflare.com/turnstile/v0/siteverify" data-testid="captcha-verify" /></div>
                <div class="ft-field"><label>{{ tr('captcha.script_url') }}</label><InputText v-model="captcha.script_url" data-testid="captcha-script" /></div>
                <small class="ft-muted">{{ tr('captcha.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="captcha-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('passkey.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="savePasskey">
                <div class="ft-field"><label>{{ tr('passkey.rp_id') }}</label><InputText v-model="passkey.rp_id" placeholder="fasttier.example.com" data-testid="passkey-rp-id" /></div>
                <div class="ft-field"><label>{{ tr('passkey.rp_name') }}</label><InputText v-model="passkey.rp_name" data-testid="passkey-rp-name" /></div>
                <div class="ft-field"><label>{{ tr('passkey.origin') }}</label><InputText v-model="passkey.origin" placeholder="https://fasttier.example.com" data-testid="passkey-origin" /></div>
                <small class="ft-muted">{{ tr('passkey.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="passkey-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('alerts.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveAlerts">
                <div class="ft-field"><label>{{ tr('alerts.window') }}</label><InputNumber v-model="alerts.seconds" :min="0" :max="86400" fluid data-testid="alerts-window" /></div>
                <small class="ft-muted">{{ tr('alerts.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end; align-items: center">
                    <span v-if="patrolSummary" class="ft-muted" style="margin-right: auto" data-testid="alerts-summary">{{ patrolSummary }}</span>
                    <Button type="button" :label="tr('alerts.scan')" severity="secondary" :disabled="!alerts.seconds" data-testid="alerts-scan" @click="scanAlerts" />
                    <Button type="submit" :label="tr('common.save')" data-testid="alerts-save" />
                </div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('brand.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveBranding">
                <div class="ft-field"><label>{{ tr('brand.name') }}</label><InputText v-model="identity.name" maxlength="40" placeholder="FastTier" data-testid="brand-name" /></div>
                <div class="ft-field"><label>{{ tr('brand.logo') }}</label><InputText v-model="identity.logo" placeholder="https://cdn.example.com/logo.svg" data-testid="brand-logo" /></div>
                <small class="ft-muted">{{ tr('brand.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" data-testid="brand-save" /></div>
            </form>
        </section>

        <section class="ft-card">
            <h2>{{ tr('scim.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveScim">
                <div class="ft-field"><label>{{ tr('scim.token') }}</label><InputText v-model="scim.token" type="password" autocomplete="new-password" :disabled="!ready" data-testid="scim-token" /></div>
                <small class="ft-muted">{{ tr('scim.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" :disabled="!ready" data-testid="scim-save" /></div>
            </form>
        </section>

        <section v-if="rustBackend" class="ft-card" data-testid="admin-legacy">
            <h2>{{ tr('legacy.title') }}</h2>
            <form class="ft-form" style="max-width: 560px" @submit.prevent="saveLegacy">
                <div class="ft-field"><label>{{ tr('legacy.webhook') }}</label><InputText v-model="legacy.webhook" type="password" autocomplete="new-password" :disabled="!ready" data-testid="legacy-webhook" /></div>
                <div class="ft-field"><label>{{ tr('legacy.internal') }}</label><InputText v-model="legacy.internal" type="password" autocomplete="new-password" :disabled="!ready" data-testid="legacy-internal" /></div>
                <small class="ft-muted">{{ tr('legacy.hint') }}</small>
                <div class="ft-row" style="justify-content: flex-end"><Button type="submit" :label="tr('common.save')" :disabled="!ready" data-testid="legacy-save" /></div>
            </form>
        </section>

        <section class="ft-card" data-testid="admin-orgs">
            <div class="ft-row" style="justify-content: space-between; margin-bottom: 12px">
                <h2 style="margin: 0">{{ tr('dir.orgs') }}</h2>
                <InputText v-model="orgQuery" :placeholder="tr('dir.search')" style="max-width: 260px" data-testid="org-search" />
            </div>
            <div v-if="!orgRows.length" class="ft-empty">{{ tr('dir.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr>
                    <th>{{ tr('dir.name') }}</th><th>{{ tr('dir.slug') }}</th><th>{{ tr('dir.members') }}</th>
                    <th>{{ tr('dir.networks') }}</th><th>{{ tr('dir.nodes') }}</th><th>{{ tr('dir.balance') }}</th>
                    <th>{{ tr('dir.created') }}</th>
                </tr></thead>
                <tbody><tr v-for="row in orgRows" :key="row.id" :data-org="row.slug">
                    <td>{{ row.name }} <span v-if="row.hidden" class="ft-tag">{{ tr('dir.hidden') }}</span></td>
                    <td class="ft-mono">{{ row.slug }}</td>
                    <td>{{ row.members }}</td><td>{{ row.networks }}</td><td>{{ row.nodes }}</td>
                    <td class="ft-mono">{{ money(row.balance_cents) }}</td>
                    <td>{{ formatTime(row.created_at) }}</td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card" data-testid="admin-users">
            <div class="ft-row" style="justify-content: space-between; margin-bottom: 12px">
                <h2 style="margin: 0">{{ tr('dir.users') }}</h2>
                <InputText v-model="userQuery" :placeholder="tr('dir.search')" style="max-width: 260px" data-testid="user-search" />
            </div>
            <div v-if="!userRows.length" class="ft-empty">{{ tr('dir.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr>
                    <th>{{ tr('dir.user') }}</th><th>{{ tr('dir.email') }}</th><th>{{ tr('dir.orgs_count') }}</th>
                    <th>{{ tr('dir.terminals') }}</th><th>{{ tr('dir.status') }}</th><th>{{ tr('dir.created') }}</th><th />
                </tr></thead>
                <tbody><tr v-for="row in userRows" :key="row.id" :data-user="row.email ?? row.username ?? row.id">
                    <td>{{ row.display_name }} <span v-if="row.is_super_admin" class="ft-tag">{{ tr('dir.super_admin') }}</span></td>
                    <td>{{ row.email ?? row.username ?? '—' }}</td>
                    <td>{{ row.orgs }}</td><td>{{ row.terminals }}</td>
                    <td><span class="ft-tag">{{ tr(row.status === 'active' ? 'dir.active' : 'dir.disabled') }}</span></td>
                    <td>{{ formatTime(row.created_at) }}</td>
                    <td style="text-align: right">
                        <Button v-if="row.id !== session.user?.id" size="small" data-testid="toggle-user"
                            :severity="row.status === 'active' ? 'danger' : 'secondary'"
                            :label="tr(row.status === 'active' ? 'dir.disable' : 'dir.enable')" @click="toggleUser(row)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card" data-testid="admin-orders">
            <div class="ft-row" style="justify-content: space-between; margin-bottom: 12px">
                <h2 style="margin: 0">{{ tr('dir.orders') }}</h2>
                <InputText v-model="orderQuery" :placeholder="tr('dir.search')" style="max-width: 260px" data-testid="order-search" />
            </div>
            <div v-if="!orderRows.length" class="ft-empty">{{ tr('dir.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr>
                    <th>{{ tr('dir.organization') }}</th><th>{{ tr('dir.product') }}</th><th>{{ tr('dir.qty') }}</th>
                    <th>{{ tr('dir.total') }}</th><th>{{ tr('dir.status') }}</th><th>{{ tr('dir.created') }}</th>
                </tr></thead>
                <tbody><tr v-for="row in orderRows" :key="row.id">
                    <td>{{ row.org_name }}</td><td>{{ row.product_name }}</td><td>{{ row.qty }}</td>
                    <td class="ft-mono">{{ money(row.total_cents) }}</td>
                    <td><span class="ft-tag">{{ row.status }}</span></td>
                    <td>{{ formatTime(row.created_at) }}</td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card">
            <div class="ft-row" style="justify-content: space-between; margin-bottom: 12px">
                <h2 style="margin: 0">{{ tr('platform.products') }}</h2>
                <Button icon="pi pi-plus" :label="tr('platform.new_product')" size="small" data-testid="new-product" @click="productDialog = true" />
            </div>
            <div v-if="!products.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="products">
                <thead><tr><th>{{ tr('platform.name') }}</th><th>{{ tr('platform.code') }}</th><th>{{ tr('platform.kind') }}</th><th>{{ tr('platform.price') }}</th><th>{{ tr('platform.visible') }}</th></tr></thead>
                <tbody><tr v-for="item in products" :key="item.id" :data-product="item.code">
                    <td>{{ item.name }}</td><td class="ft-mono">{{ item.code }}</td>
                    <td><span class="ft-tag">{{ tr(item.kind === 'plan' ? 'billing.plan' : 'billing.addon') }}</span></td>
                    <td class="ft-mono">{{ money(item.price_cents) }} <span class="ft-muted">{{ item.months > 0 ? tr('billing.per_month') : tr('billing.one_off') }}</span></td>
                    <td><ToggleSwitch :model-value="item.active" @update:model-value="toggleProduct(item)" /></td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card">
            <div class="ft-row" style="justify-content: space-between; margin-bottom: 12px">
                <h2 style="margin: 0">{{ tr('platform.codes') }}</h2>
                <Button icon="pi pi-plus" :label="tr('platform.new_code')" size="small" data-testid="new-code" @click="codeDialog = true" />
            </div>
            <p v-if="created" class="ft-mono" data-testid="created-code">{{ created }}</p>
            <div v-if="!codes.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('platform.code_value') }}</th><th>{{ tr('platform.used') }}</th><th>{{ tr('billing.expires') }}</th><th>{{ tr('billing.note') }}</th><th /></tr></thead>
                <tbody><tr v-for="code in codes" :key="code.id">
                    <td class="ft-mono">{{ money(code.cents) }}</td><td>{{ code.used_count }} / {{ code.max_uses }}</td>
                    <td class="ft-muted">{{ code.expires_at ? formatTime(code.expires_at) : tr('billing.forever') }}</td>
                    <td class="ft-muted">{{ code.note }}</td>
                    <td><Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeCode(code)" /></td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card">
            <h2>{{ tr('mail.outbox') }}</h2>
            <div v-if="!messages.length" class="ft-empty">{{ tr('mail.none') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="mail-outbox">
                <thead><tr><th>{{ tr('mail.to') }}</th><th>{{ tr('mail.subject') }}</th><th>{{ tr('mail.provider') }}</th><th>{{ tr('mail.error') }}</th><th>{{ tr('common.time') }}</th></tr></thead>
                <tbody><tr v-for="item in messages" :key="item.id">
                    <td class="ft-mono">{{ item.to }}</td><td>{{ item.subject }}</td>
                    <td><span class="ft-tag">{{ tr(`mail.${item.provider}` as MessageKey) }}</span></td>
                    <td class="ft-muted">{{ item.error }}</td>
                    <td class="ft-muted">{{ formatTime(item.created_at) }}</td>
                </tr></tbody>
            </table></div>
        </section>

        <section class="ft-card">
            <h2>{{ tr('sms.outbox') }}</h2>
            <div v-if="!smsMessages.length" class="ft-empty">{{ tr('sms.none') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="sms-outbox">
                <thead><tr><th>{{ tr('sms.to') }}</th><th>{{ tr('sms.text') }}</th><th>{{ tr('sms.provider') }}</th><th>{{ tr('mail.error') }}</th><th>{{ tr('common.time') }}</th></tr></thead>
                <tbody><tr v-for="item in smsMessages" :key="item.id">
                    <td class="ft-mono">{{ item.to }}</td><td>{{ item.body.length > 80 ? `${item.body.slice(0, 80)}…` : item.body }}</td>
                    <td><span class="ft-tag">{{ tr(`sms.${item.provider}` as MessageKey) }}</span></td>
                    <td class="ft-muted">{{ item.error }}</td>
                    <td class="ft-muted">{{ formatTime(item.created_at) }}</td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog v-model:visible="productDialog" modal :header="tr('platform.new_product')" style="width: 520px">
        <form class="ft-form" @submit.prevent="saveProduct">
            <div class="ft-row">
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.code') }}</label><InputText v-model="product.code" data-testid="product-code" /></div>
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.kind') }}</label>
                    <Select v-model="product.kind" :options="['plan', 'addon']" fluid>
                        <template #value="{ value }">{{ tr(value === 'plan' ? 'billing.plan' : 'billing.addon') }}</template>
                        <template #option="{ option }">{{ tr(option === 'plan' ? 'billing.plan' : 'billing.addon') }}</template>
                    </Select>
                </div>
            </div>
            <div class="ft-field"><label>{{ tr('platform.name') }}</label><InputText v-model="product.name" data-testid="product-name" /></div>
            <div class="ft-field"><label>{{ tr('platform.description') }}</label><InputText v-model="product.description" /></div>
            <div class="ft-row">
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.price') }}</label><InputNumber v-model="product.price" :min="0" :max-fraction-digits="2" fluid data-testid="product-price" /></div>
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.months') }}</label><InputNumber v-model="product.months" :min="0" fluid /></div>
            </div>
            <template v-if="product.kind === 'plan'">
                <small class="ft-muted">{{ tr('platform.quota_hint') }}</small>
                <div v-for="quota in QUOTAS" :key="quota.key" class="ft-row" style="flex-wrap: nowrap">
                    <label style="width: 90px; flex: none">{{ tr(quota.label) }}</label>
                    <InputNumber v-model="product.quotas[quota.key].value" :min="0" :max-fraction-digits="quota.scale === 1 ? 0 : 2" :disabled="product.quotas[quota.key].unlimited" style="flex: 1" :data-testid="`quota-${quota.key}`" />
                    <Checkbox v-model="product.quotas[quota.key].unlimited" binary :input-id="`u-${quota.key}`" /><label :for="`u-${quota.key}`">{{ tr('billing.unlimited') }}</label>
                </div>
                <div class="ft-field"><label>{{ tr('billing.features') }}</label><InputText v-model="product.features" placeholder="acl, sso" /></div>
            </template>
            <div v-else class="ft-row">
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.addon_kind') }}</label>
                    <Select v-model="product.addonKind" :options="ADDON_KINDS" fluid>
                        <template #value="{ value }">{{ tr(QUOTAS.find(q => q.key === value)!.label) }}</template>
                        <template #option="{ option }">{{ tr(QUOTAS.find(q => q.key === option)!.label) }}</template>
                    </Select>
                </div>
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.addon_amount') }}</label><InputNumber v-model="product.addonAmount" :min="1" :max-fraction-digits="2" fluid data-testid="addon-amount" /></div>
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="productDialog = false" />
                <Button type="submit" :label="tr('common.save')" :disabled="!product.code || !product.name" data-testid="product-save" />
            </div>
        </form>
    </Dialog>

    <Dialog v-model:visible="codeDialog" modal :header="tr('platform.new_code')" style="width: 420px">
        <form class="ft-form" @submit.prevent="saveCode">
            <div class="ft-row">
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.code_value') }}</label><InputNumber v-model="codeForm.value" :min="0.01" :max-fraction-digits="2" fluid data-testid="code-value" /></div>
                <div class="ft-field" style="flex: 1"><label>{{ tr('platform.max_uses') }}</label><InputNumber v-model="codeForm.max_uses" :min="1" fluid /></div>
            </div>
            <div class="ft-field"><label>{{ tr('platform.expires_days') }}</label><InputNumber v-model="codeForm.days" :min="1" fluid /></div>
            <div class="ft-field"><label>{{ tr('platform.code') }}</label><InputText v-model="codeForm.code" /></div>
            <div class="ft-field"><label>{{ tr('billing.note') }}</label><InputText v-model="codeForm.note" maxlength="200" /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="codeDialog = false" />
                <Button type="submit" :label="tr('common.save')" data-testid="code-save" />
            </div>
        </form>
    </Dialog>
</template>
