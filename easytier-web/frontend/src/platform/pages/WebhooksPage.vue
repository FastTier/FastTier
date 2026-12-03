<script setup lang="ts">
import { ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import ToggleSwitch from 'primevue/toggleswitch';
import { api, type Webhook, type WebhookDelivery } from '../api';
import { can, currentOrg } from '../session';
import { tr } from '../i18n';
import { copyText, formatTime, useConfirmDelete, useNotify } from '../use';

const EVENTS = ['member.joined', 'node.enrolled', 'terminal.enrolled', 'plugin.run', 'app.grant', 'payment.paid'];

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const hooks = ref<Webhook[]>([]);

async function load() {
    const org = currentOrg.value;
    if (!org) return;
    try { hooks.value = (await api.webhooks(org.id)).webhooks; } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

const adding = ref(false);
const busy = ref(false);
const form = ref({ url: '', events: [...EVENTS] });
const secret = ref('');

function openAdd() {
    form.value = { url: '', events: [...EVENTS] };
    adding.value = true;
}

function toggleEvent(event: string) {
    const events = form.value.events;
    form.value.events = events.includes(event) ? events.filter(item => item !== event) : [...events, event];
}

async function create() {
    const org = currentOrg.value;
    if (!org || busy.value || !form.value.url.trim() || !form.value.events.length) return;
    busy.value = true;
    try {
        const created = await api.createWebhook(org.id, { url: form.value.url.trim(), events: form.value.events });
        secret.value = created.secret;
        adding.value = false;
        notify.ok(tr('webhooks.created'));
        await load();
    } catch (error) { notify.fail(error); } finally { busy.value = false; }
}

async function copySecret() {
    if (await copyText(secret.value)) notify.ok(tr('common.copied'));
}

async function setEnabled(hook: Webhook, value: unknown) {
    try {
        await api.updateWebhook(currentOrg.value!.id, hook.id, { enabled: value === true });
        await load();
    } catch (error) { notify.fail(error); }
}

async function test(hook: Webhook) {
    try {
        const result = await api.testWebhook(currentOrg.value!.id, hook.id);
        if (result.status === 'ok') notify.ok(tr('webhooks.test_ok', { code: result.response_code ?? '' }));
        else notify.fail({ code: 'webhook_failed' });
    } catch (error) { notify.fail(error); }
}

function remove(hook: Webhook) {
    confirmDelete(hook.url, async () => {
        try { await api.deleteWebhook(currentOrg.value!.id, hook.id); await load(); } catch (error) { notify.fail(error); }
    });
}

const viewing = ref<Webhook | null>(null);
const deliveries = ref<WebhookDelivery[]>([]);

async function openDeliveries(hook: Webhook) {
    viewing.value = hook;
    deliveries.value = [];
    try { deliveries.value = (await api.webhookDeliveries(currentOrg.value!.id, hook.id)).deliveries; } catch (error) { notify.fail(error); }
}

async function retryDelivery(delivery: WebhookDelivery) {
    const org = currentOrg.value;
    const hook = viewing.value;
    if (!org || !hook) return;
    try {
        const result = await api.retryWebhookDelivery(org.id, hook.id, delivery.id);
        notify.ok(tr('webhooks.retried', { status: result.status }));
        await openDeliveries(hook);
    } catch (error) { notify.fail(error); }
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('webhooks.title') }}</h1>
        <div class="ft-row">
            <Button v-if="currentOrg" :label="tr('webhooks.new')" icon="pi pi-plus" size="small" data-testid="webhook-add" @click="openAdd" />
            <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        </div>
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card">
        <p class="ft-muted" style="margin: 0 0 12px">{{ tr('webhooks.hint') }}</p>
        <div v-if="!hooks.length" class="ft-empty">{{ tr('webhooks.empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="webhook-table">
            <thead><tr><th>{{ tr('webhooks.url') }}</th><th>{{ tr('webhooks.events') }}</th><th>{{ tr('webhooks.enabled') }}</th><th /></tr></thead>
            <tbody><tr v-for="hook in hooks" :key="hook.id">
                <td><span class="ft-mono" style="word-break: break-all">{{ hook.url }}</span></td>
                <td>
                    <span v-if="!hook.events.length" class="ft-tag">{{ tr('webhooks.all_events') }}</span>
                    <template v-else>
                        <span v-for="event in hook.events" :key="event" class="ft-tag" style="margin: 0 4px 4px 0">{{ event }}</span>
                    </template>
                </td>
                <td><ToggleSwitch :model-value="hook.enabled" :aria-label="tr('webhooks.enabled')" @update:model-value="value => setEnabled(hook, value)" /></td>
                <td>
                    <Button icon="pi pi-send" text rounded :aria-label="tr('webhooks.test')" data-testid="webhook-test" @click="test(hook)" />
                    <Button icon="pi pi-list" text rounded :aria-label="tr('webhooks.deliveries')" data-testid="webhook-deliveries" @click="openDeliveries(hook)" />
                    <Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" data-testid="webhook-delete" @click="remove(hook)" />
                </td>
            </tr></tbody>
        </table></div>
    </section>

    <Dialog v-model:visible="adding" modal :header="tr('webhooks.new')" style="width: 460px; max-width: 95vw">
        <form class="ft-form" @submit.prevent="create">
            <div class="ft-field"><label>{{ tr('webhooks.url') }}</label><InputText v-model="form.url" maxlength="2048" placeholder="https://example.com/hooks/fasttier" data-testid="webhook-url" /></div>
            <div class="ft-field">
                <label>{{ tr('webhooks.events') }}</label>
                <p class="ft-muted" style="margin: 0">{{ tr('webhooks.events_hint') }}</p>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 6px">
                    <label v-for="event in EVENTS" :key="event" class="ft-row" style="gap: 8px; cursor: pointer">
                        <input type="checkbox" :checked="form.events.includes(event)" :data-testid="`webhook-event-${event}`" @change="toggleEvent(event)" />
                        <span class="ft-mono">{{ event }}</span>
                    </label>
                </div>
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="adding = false" />
                <Button type="submit" :label="tr('common.create')" :loading="busy" :disabled="!form.url.trim() || !form.events.length" data-testid="webhook-create" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!secret" modal :header="tr('webhooks.secret_title')" style="width: 520px; max-width: 95vw" @update:visible="value => { if (!value) secret = ''; }">
        <div class="ft-form">
            <p class="ft-muted" style="margin: 0">{{ tr('webhooks.secret_once') }}</p>
            <InputText :model-value="secret" readonly class="ft-mono" data-testid="webhook-secret" />
            <div class="ft-row" style="justify-content: flex-end">
                <Button :label="tr('common.copy')" icon="pi pi-copy" severity="secondary" size="small" @click="copySecret" />
                <Button :label="tr('common.close')" size="small" @click="secret = ''" />
            </div>
        </div>
    </Dialog>

    <Dialog :visible="!!viewing" modal :header="tr('webhooks.deliveries')" style="width: 680px; max-width: 95vw" @update:visible="value => { if (!value) viewing = null; }">
        <div v-if="!deliveries.length" class="ft-empty" data-testid="webhook-delivery-empty">{{ tr('webhooks.delivery_empty') }}</div>
        <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="webhook-delivery-table">
            <thead><tr><th>{{ tr('webhooks.event') }}</th><th>{{ tr('common.status') }}</th><th>{{ tr('webhooks.response') }}</th><th>{{ tr('common.time') }}</th><th /></tr></thead>
            <tbody><tr v-for="delivery in deliveries" :key="delivery.id">
                <td><span class="ft-tag">{{ delivery.event }}</span></td>
                <td><span class="ft-tag" :class="delivery.status === 'ok' ? 'ok' : 'warn'">{{ delivery.status }}</span></td>
                <td class="ft-muted">{{ delivery.response_code ?? delivery.error }}</td>
                <td class="ft-muted">{{ formatTime(delivery.created_at) }}</td>
                <td><Button v-if="can.network() && delivery.status !== 'ok'" icon="pi pi-replay" text rounded severity="secondary" :aria-label="tr('webhooks.retry')" data-testid="retry-delivery" @click="retryDelivery(delivery)" /></td>
            </tr></tbody>
        </table></div>
    </Dialog>
</template>
