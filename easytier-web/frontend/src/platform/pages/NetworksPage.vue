<script setup lang="ts">
import { ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import Button from 'primevue/button';
import Dialog from 'primevue/dialog';
import InputText from 'primevue/inputtext';
import Select from 'primevue/select';
import ToggleSwitch from 'primevue/toggleswitch';
import { api, type Network } from '../api';
import { can, currentOrg } from '../session';
import { tr, type MessageKey } from '../i18n';
import { useConfirmDelete, useNotify } from '../use';

const router = useRouter();
const notify = useNotify();
const confirmDelete = useConfirmDelete();
const networks = ref<Network[]>([]);
const loading = ref(false);
const dialog = ref(false);
const form = ref({ name: '', cidr: '10.144.0.0/24', topology: 'mesh', discovery: true });
const topologies = ['mesh', 'hub_spoke', 'custom'];

async function load() {
    const org = currentOrg.value;
    if (!org) { networks.value = []; return; }
    loading.value = true;
    try { networks.value = (await api.networks(org.id)).networks; }
    catch (error) { notify.fail(error); }
    finally { loading.value = false; }
}
watch(() => currentOrg.value?.id, load, { immediate: true });

async function create() {
    try {
        const network = await api.createNetwork(currentOrg.value!.id, { ...form.value, name: form.value.name.trim() });
        dialog.value = false;
        notify.ok(tr('common.created'));
        router.push({ name: 'p-network', params: { id: network.id } });
    } catch (error) { notify.fail(error); }
}

function remove(network: Network) {
    confirmDelete(network.name, async () => {
        try { await api.deleteNetwork(currentOrg.value!.id, network.id); notify.ok(tr('common.deleted')); await load(); }
        catch (error) { notify.fail(error); }
    });
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('networks.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        <Button v-if="can.network() && currentOrg" icon="pi pi-plus" :label="tr('networks.new')" data-testid="new-network" @click="dialog = true" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <section v-else class="ft-card">
        <div v-if="!networks.length && !loading" class="ft-empty">{{ tr('common.empty') }}</div>
        <div v-else class="ft-table-wrap">
            <table class="ft-table">
                <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('networks.cidr') }}</th><th>{{ tr('networks.topology') }}</th><th>{{ tr('common.actions') }}</th></tr></thead>
                <tbody>
                    <tr v-for="network in networks" :key="network.id" style="cursor: pointer" @click="router.push({ name: 'p-network', params: { id: network.id } })">
                        <td><strong>{{ network.name }}</strong></td>
                        <td class="ft-mono">{{ network.cidr }}</td>
                        <td><span class="ft-tag">{{ tr(`networks.${network.topology}` as MessageKey) }}</span></td>
                        <td @click.stop><Button v-if="can.network()" icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="remove(network)" /></td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>

    <Dialog v-model:visible="dialog" modal :header="tr('networks.new')" style="width: 420px">
        <form class="ft-form" @submit.prevent="create">
            <div class="ft-field"><label>{{ tr('common.name') }}</label><InputText v-model="form.name" fluid /></div>
            <div class="ft-field"><label>{{ tr('networks.cidr') }}</label><InputText v-model="form.cidr" class="ft-mono" fluid /></div>
            <div class="ft-field"><label>{{ tr('networks.topology') }}</label>
                <Select v-model="form.topology" :options="topologies" fluid>
                    <template #value="{ value }">{{ tr(`networks.${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`networks.${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div class="ft-row"><ToggleSwitch v-model="form.discovery" input-id="n-disc" /><label for="n-disc">{{ tr('networks.discovery') }}</label></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="dialog = false" />
                <Button type="submit" :label="tr('common.create')" :disabled="!form.name.trim() || !form.cidr.trim()" />
            </div>
        </form>
    </Dialog>
</template>
