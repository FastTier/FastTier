<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import ProgressBar from 'primevue/progressbar';
import Select from 'primevue/select';
import { api, type BillingSummary, type LedgerEntry, type Order, type Payment, type Product, type Quota } from '../api';
import { can, currentOrg } from '../session';
import { tr, type MessageKey } from '../i18n';
import { formatBytes, formatRate, formatTime, money, useNotify } from '../use';

const notify = useNotify();
const summary = ref<BillingSummary | null>(null);
const products = ref<Product[]>([]);
const ledger = ref<LedgerEntry[]>([]);
const orders = ref<Order[]>([]);
const code = ref('');
const buying = ref<Product | null>(null);
const buy = ref({ qty: 1, periods: 1 });
const adjusting = ref(false);
const adjust = ref({ amount: null as number | null, note: '' });
const providers = ref<{ id: string; channels: string[] }[]>([]);
const payments = ref<Payment[]>([]);
const topupDialog = ref(false);
const topup = ref({ amount: 10 as number | null, channel: 'alipay' });

async function load() {
    const org = currentOrg.value;
    if (!org || !can.billing()) return;
    try {
        const [s, p, l, o, v, y] = await Promise.all([api.billing(org.id), api.products(), api.ledger(org.id), api.orders(org.id), api.providers(), api.payments(org.id)]);
        summary.value = s; products.value = p.products; ledger.value = l.entries; orders.value = o.orders; providers.value = v.providers; payments.value = y.payments;
    } catch (error) { notify.fail(error); }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

const channels = computed(() => providers.value.flatMap(provider => provider.channels.map(channel => ({
    channel,
    provider: provider.id,
    label: tr(`billing.channel_${channel}` as MessageKey),
}))));
const selectedChannel = computed(() => channels.value.find(option => option.channel === topup.value.channel) ?? channels.value[0]);
watch(channels, (options) => {
    if (options.length && !options.some(option => option.channel === topup.value.channel)) topup.value.channel = options[0].channel;
}, { immediate: true });

async function startTopup() {
    const option = selectedChannel.value;
    if (!currentOrg.value || !topup.value.amount || !option) return;
    try {
        const result = await api.topup(currentOrg.value.id, { provider: option.provider, channel: option.channel, cents: Math.round(topup.value.amount * 100) });
        topupDialog.value = false;
        window.open(result.pay_url, '_blank', 'noopener');
        await load();
    } catch (error) { notify.fail(error); }
}

const quotaRows = computed(() => {
    const s = summary.value;
    if (!s) return [];
    const e = s.entitlements;
    return [
        { key: 'networks', label: 'billing.networks' as MessageKey, quota: e.networks, used: s.usage.networks, format: (n: number) => String(n) },
        { key: 'nodes', label: 'billing.nodes' as MessageKey, quota: e.nodes, used: s.usage.nodes, format: (n: number) => String(n) },
        { key: 'terminals', label: 'billing.terminals' as MessageKey, quota: e.terminals, used: s.usage.terminals, format: (n: number) => String(n) },
        { key: 'traffic', label: 'billing.traffic' as MessageKey, quota: e.traffic_bytes, used: null, format: formatBytes },
        { key: 'bandwidth', label: 'billing.bandwidth' as MessageKey, quota: e.bandwidth_bps, used: null, format: formatRate },
    ];
});

const quotaText = (quota: Quota, format: (n: number) => string) => quota === 'unlimited' ? tr('billing.unlimited') : format(quota);
const percent = (used: number | null, quota: Quota) => used === null || quota === 'unlimited' || quota === 0 ? 0 : Math.min(100, Math.round(used / quota * 100));

const price = (product: Product) => `${money(product.price_cents)} ${product.months > 0 ? tr('billing.per_month') : tr('billing.one_off')}`;
const subtotal = computed(() => buying.value ? buying.value.price_cents * buy.value.qty * (buying.value.months > 0 ? buy.value.periods : 1) : 0);

function startBuy(product: Product) {
    buying.value = product;
    buy.value = { qty: 1, periods: 1 };
}

async function confirmBuy() {
    const product = buying.value;
    if (!product || !currentOrg.value) return;
    try {
        await api.purchase(currentOrg.value.id, {
            product_id: product.id,
            qty: product.kind === 'plan' ? 1 : buy.value.qty,
            periods: product.months > 0 ? buy.value.periods : 1,
        });
        buying.value = null;
        notify.ok(tr('billing.bought'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function redeem() {
    if (!currentOrg.value || !code.value.trim()) return;
    try {
        const result = await api.redeem(currentOrg.value.id, code.value.trim());
        code.value = '';
        notify.ok(tr('billing.redeemed', { amount: money(result.credited_cents) }));
        await load();
    } catch (error) { notify.fail(error); }
}

async function saveAdjust() {
    if (!currentOrg.value || adjust.value.amount === null || adjust.value.amount === 0) return;
    try {
        await api.adjustWallet(currentOrg.value.id, Math.round(adjust.value.amount * 100), adjust.value.note || undefined);
        adjusting.value = false;
        adjust.value = { amount: null, note: '' };
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('billing.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        <Button v-if="can.platform() && currentOrg" icon="pi pi-wallet" severity="secondary" :label="tr('billing.adjust')" data-testid="adjust-wallet" @click="adjusting = true" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else-if="!can.billing()" class="ft-card ft-empty">{{ tr('err.forbidden') }}</section>
    <template v-else-if="summary">
        <section v-if="!summary.enforce" class="ft-card ft-muted" data-testid="enforce-off">{{ tr('billing.enforce_off') }}</section>

        <div class="ft-grid">
            <div class="ft-card ft-stat">
                <strong data-testid="balance">{{ money(summary.balance_cents) }}</strong><span>{{ tr('billing.balance') }}</span>
                <form class="ft-row" style="margin-top: 14px; flex-wrap: nowrap" @submit.prevent="redeem">
                    <InputText v-model="code" :placeholder="tr('billing.redeem_placeholder')" data-testid="redeem-input" style="flex: 1; min-width: 0" />
                    <Button type="submit" :label="tr('billing.redeem')" :disabled="!code.trim()" data-testid="redeem-submit" />
                </form>
                <Button v-if="channels.length" :label="tr('billing.topup')" icon="pi pi-credit-card" severity="secondary" size="small" style="margin-top: 10px" data-testid="topup" @click="topupDialog = true" />
            </div>
            <div class="ft-card" style="grid-column: span 2">
                <h2>{{ tr('billing.entitlements') }}</h2>
                <div class="ft-table-wrap"><table class="ft-table" data-testid="entitlements">
                    <tbody>
                        <tr v-for="row in quotaRows" :key="row.key" :data-quota="row.key">
                            <td>{{ tr(row.label) }}</td>
                            <td style="min-width: 160px">
                                <ProgressBar v-if="row.used !== null && row.quota !== 'unlimited'" :value="percent(row.used, row.quota)" :show-value="false" style="height: 6px" />
                            </td>
                            <td class="ft-mono" style="text-align: right">
                                <template v-if="row.used !== null">{{ row.used }} / </template>{{ quotaText(row.quota, row.format) }}
                            </td>
                        </tr>
                        <tr v-if="summary.entitlements.features.length">
                            <td>{{ tr('billing.features') }}</td>
                            <td colspan="2" style="text-align: right"><span v-for="feature in summary.entitlements.features" :key="feature" class="ft-tag">{{ feature }}</span></td>
                        </tr>
                    </tbody>
                </table></div>
            </div>
        </div>

        <section class="ft-card">
            <h2>{{ tr('billing.store') }}</h2>
            <div v-if="!products.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-grid">
                <div v-for="product in products" :key="product.id" class="ft-card" :data-product="product.code" style="margin-top: 0">
                    <span class="ft-tag" :class="product.kind === 'plan' ? 'ok' : ''">{{ tr(product.kind === 'plan' ? 'billing.plan' : 'billing.addon') }}</span>
                    <h2 style="margin: 8px 0 4px">{{ product.name }}</h2>
                    <p class="ft-muted" style="margin: 0 0 10px; min-height: 1.4em">{{ product.description }}</p>
                    <div class="ft-row" style="justify-content: space-between">
                        <strong>{{ price(product) }}</strong>
                        <Button :label="tr('billing.buy')" size="small" data-testid="buy" @click="startBuy(product)" />
                    </div>
                </div>
            </div>
        </section>

        <section class="ft-card">
            <h2>{{ tr('billing.subscriptions') }}</h2>
            <div v-if="!summary.subscriptions.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('billing.product') }}</th><th>{{ tr('billing.qty') }}</th><th>{{ tr('billing.expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="sub in summary.subscriptions" :key="sub.id">
                    <td>{{ sub.product_name }}</td><td>{{ sub.qty }}</td>
                    <td class="ft-muted">{{ sub.expires_at ? formatTime(sub.expires_at) : tr('billing.forever') }}</td>
                    <td><span class="ft-tag" :class="sub.active ? 'ok' : 'bad'">{{ tr(sub.active ? 'billing.active' : 'billing.expired') }}</span></td>
                </tr></tbody>
            </table></div>
        </section>

        <div class="ft-grid" style="grid-template-columns: repeat(auto-fit, minmax(380px, 1fr))">
            <section class="ft-card">
                <h2>{{ tr('billing.ledger') }}</h2>
                <div v-if="!ledger.length" class="ft-empty">{{ tr('common.empty') }}</div>
                <div v-else class="ft-table-wrap"><table class="ft-table" data-testid="ledger">
                    <thead><tr><th>{{ tr('billing.time') }}</th><th>{{ tr('billing.type') }}</th><th>{{ tr('billing.amount') }}</th><th>{{ tr('billing.after') }}</th></tr></thead>
                    <tbody><tr v-for="entry in ledger" :key="entry.id">
                        <td class="ft-muted">{{ formatTime(entry.created_at) }}</td>
                        <td>{{ tr(`billing.kind_${entry.kind}` as MessageKey) }}<small v-if="entry.note" class="ft-muted"> · {{ entry.note }}</small></td>
                        <td class="ft-mono" :style="{ color: entry.delta_cents < 0 ? 'var(--ft-danger, #dc2626)' : 'inherit' }">{{ entry.delta_cents > 0 ? '+' : '' }}{{ money(entry.delta_cents) }}</td>
                        <td class="ft-mono">{{ money(entry.balance_after) }}</td>
                    </tr></tbody>
                </table></div>
            </section>
            <section class="ft-card">
                <h2>{{ tr('billing.orders') }}</h2>
                <div v-if="!orders.length" class="ft-empty">{{ tr('common.empty') }}</div>
                <div v-else class="ft-table-wrap"><table class="ft-table">
                    <thead><tr><th>{{ tr('billing.time') }}</th><th>{{ tr('billing.product') }}</th><th>{{ tr('billing.total') }}</th></tr></thead>
                    <tbody><tr v-for="order in orders" :key="order.id">
                        <td class="ft-muted">{{ formatTime(order.created_at) }}</td>
                        <td>{{ order.product_name }} <span class="ft-muted">× {{ order.qty }}<template v-if="order.periods > 1"> · {{ order.periods }}</template></span></td>
                        <td class="ft-mono">{{ money(order.total_cents) }}</td>
                    </tr></tbody>
                </table></div>
            </section>
        </div>

        <section v-if="payments.length" class="ft-card" data-testid="payments">
            <h2>{{ tr('billing.payments') }}</h2>
            <div class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('billing.time') }}</th><th>{{ tr('billing.channel') }}</th><th>{{ tr('billing.amount') }}</th><th /></tr></thead>
                <tbody><tr v-for="payment in payments" :key="payment.id">
                    <td class="ft-muted">{{ formatTime(payment.created_at) }}</td>
                    <td>{{ tr(`billing.channel_${payment.channel}` as MessageKey) }}</td>
                    <td class="ft-mono">{{ money(payment.amount_cents) }}</td>
                    <td><span class="ft-tag" :class="payment.status === 'paid' ? 'ok' : 'warn'">{{ tr(`billing.status_${payment.status}` as MessageKey) }}</span></td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog v-model:visible="topupDialog" modal :header="tr('billing.topup')" style="width: 380px">
        <form class="ft-form" @submit.prevent="startTopup">
            <div class="ft-field"><label>{{ tr('billing.topup_amount') }}</label><InputNumber v-model="topup.amount" :min="0.01" :max-fraction-digits="2" fluid data-testid="topup-amount" /></div>
            <div class="ft-field"><label>{{ tr('billing.channel') }}</label>
                <Select v-model="topup.channel" :options="channels" option-label="label" option-value="channel" fluid data-testid="topup-channel" />
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="topupDialog = false" />
                <Button type="submit" :label="tr('billing.topup_go')" :disabled="!topup.amount" data-testid="topup-go" />
            </div>
        </form>
    </Dialog>

    <Dialog :visible="!!buying" modal :header="buying?.name" style="width: 400px" @update:visible="v => { if (!v) buying = null; }">
        <form v-if="buying" class="ft-form" @submit.prevent="confirmBuy">
            <div v-if="buying.kind === 'addon'" class="ft-field"><label>{{ tr('billing.qty') }}</label><InputNumber v-model="buy.qty" :min="1" :max="1000" fluid /></div>
            <div v-if="buying.months > 0" class="ft-field"><label>{{ tr('billing.periods') }}</label><InputNumber v-model="buy.periods" :min="1" :max="120" fluid /></div>
            <div class="ft-row" style="justify-content: space-between"><span class="ft-muted">{{ tr('billing.total') }}</span><strong data-testid="buy-total">{{ money(subtotal) }}</strong></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="buying = null" />
                <Button type="submit" :label="tr('billing.buy')" data-testid="buy-confirm" />
            </div>
        </form>
    </Dialog>

    <Dialog v-model:visible="adjusting" modal :header="tr('billing.adjust')" style="width: 400px">
        <form class="ft-form" @submit.prevent="saveAdjust">
            <div class="ft-field"><label>{{ tr('billing.adjust_amount') }}</label><InputNumber v-model="adjust.amount" :max-fraction-digits="2" fluid data-testid="adjust-amount" /></div>
            <div class="ft-field"><label>{{ tr('billing.note') }}</label><InputText v-model="adjust.note" maxlength="200" /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="adjusting = false" />
                <Button type="submit" :label="tr('common.save')" :disabled="!adjust.amount" data-testid="adjust-save" />
            </div>
        </form>
    </Dialog>
</template>
