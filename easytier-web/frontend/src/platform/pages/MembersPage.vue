<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import Button from 'primevue/button';
import MemberGroups from './MemberGroups.vue';
import Dialog from 'primevue/dialog';
import InputNumber from 'primevue/inputnumber';
import InputText from 'primevue/inputtext';
import Select from 'primevue/select';
import { api, type Invitation, type Member } from '../api';
import { can, currentOrg, session } from '../session';
import { tr, type MessageKey } from '../i18n';
import { copyText, formatTime, useConfirmDelete, useNotify } from '../use';

const notify = useNotify();
const confirmDelete = useConfirmDelete();
const members = ref<Member[]>([]);
const invitations = ref<Invitation[]>([]);
const dialog = ref(false);
const createdCode = ref('');
const form = ref({ kind: 'code', target: '', role: 'member', max_uses: 1, days: 7 });
const roles = ['admin', 'network_admin', 'billing_admin', 'auditor', 'member'];
const canManageOwners = () => can.platform() || currentOrg.value?.role === 'owner';
const canEditMember = (member: Member) => can.manage() && member.id !== session.user?.id && (member.role !== 'owner' || canManageOwners());
const availableRoles = () => canManageOwners() ? ['owner', ...roles] : roles;
const kinds = ['code', 'link', 'email', 'phone'];

const search = ref('');
const roleFilter = ref<string | null>(null);
const loading = ref(false);
const loadFailed = ref(false);
const visibleMembers = computed(() => {
    const query = search.value.trim().toLowerCase();
    return members.value.filter(member => {
        const matchesRole = !roleFilter.value || member.role === roleFilter.value;
        const matchesSearch = [member.display_name, member.email, member.username]
            .some(field => field?.toLowerCase().includes(query));
        return matchesRole && matchesSearch;
    });
});

let loadSequence = 0;
async function load() {
    const sequence = ++loadSequence;
    const org = currentOrg.value;
    loadFailed.value = false;
    loading.value = !!org;
    if (!org) return;
    try {
        const [roster, invitationsResult] = await Promise.all([
            api.members(org.id),
            can.manage() ? api.invitations(org.id) : null,
        ]);
        if (sequence !== loadSequence || currentOrg.value?.id !== org.id) return;
        members.value = roster.members;
        invitations.value = invitationsResult?.invitations ?? [];
    } catch (error) {
        if (sequence !== loadSequence) return;
        loadFailed.value = true;
        notify.fail(error);
    } finally {
        if (sequence === loadSequence) loading.value = false;
    }
}

const label = (member: Member) => member.display_name || member.email || member.username || member.id;

async function setRole(member: Member, role: string) {
    try { await api.setRole(currentOrg.value!.id, member.id, role); notify.ok(tr('common.saved')); } catch (error) { notify.fail(error); }
    await load();
}

async function toggleStatus(member: Member) {
    const orgId = currentOrg.value?.id;
    if (!orgId || !canEditMember(member)) return;
    try {
        await api.setMemberStatus(orgId, member.id, member.status === 'suspended' ? 'active' : 'suspended');
        await load();
    } catch (error) { notify.fail(error); }
}

function remove(member: Member) {
    const orgId = currentOrg.value?.id;
    if (!orgId || !canEditMember(member)) return;
    confirmDelete(label(member), async () => {
        if (currentOrg.value?.id !== orgId) return;
        try { await api.removeMember(orgId, member.id); await load(); } catch (error) { notify.fail(error); }
    });
}

function openInvite() {
    createdCode.value = '';
    form.value = { kind: 'code', target: '', role: 'member', max_uses: 1, days: 7 };
    dialog.value = true;
}

const addDialog = ref(false);
const addForm = ref({ email: '', display_name: '', role: 'member' });

watch(() => currentOrg.value?.id, () => {
    members.value = [];
    invitations.value = [];
    search.value = '';
    roleFilter.value = null;
    dialog.value = false;
    addDialog.value = false;
    createdCode.value = '';
    void load();
}, { immediate: true });

function openAdd() {
    addForm.value = { email: '', display_name: '', role: 'member' };
    addDialog.value = true;
}

async function addAccount() {
    const email = addForm.value.email.trim();
    if (!email) { notify.fail({ code: 'invalid_email' }); return; }
    try {
        await api.addMember(currentOrg.value!.id, {
            email,
            display_name: addForm.value.display_name.trim() || undefined,
            role: addForm.value.role,
        });
        addDialog.value = false;
        notify.ok(tr('common.saved'));
        await load();
    } catch (error) { notify.fail(error); }
}

async function invite() {
    const f = form.value;
    const orgId = currentOrg.value?.id;
    if (!orgId) return;
    try {
        const result = await api.createInvitation(orgId, {
            kind: f.kind, role: f.role, max_uses: f.max_uses, expires_in: f.days * 86400,
            target: f.kind === 'email' || f.kind === 'phone' ? f.target.trim() : undefined,
        });
        if (currentOrg.value?.id !== orgId || form.value !== f || !dialog.value) return;
        createdCode.value = result.code;
        await load();
    } catch (error) { notify.fail(error); }
}

function removeInvite(item: Invitation) {
    const orgId = currentOrg.value?.id;
    if (!orgId) return;
    confirmDelete(item.code, async () => {
        if (currentOrg.value?.id !== orgId) return;
        try { await api.deleteInvitation(orgId, item.id); await load(); } catch (error) { notify.fail(error); }
    });
}

async function copyCode(code: string) {
    if (await copyText(code)) notify.ok(tr('common.copied'));
}
</script>

<template>
    <div class="ft-page-head">
        <h1>{{ tr('members.title') }}</h1>
        <Button icon="pi pi-refresh" text rounded :aria-label="tr('common.refresh')" @click="load" />
        <Button v-if="can.manage() && currentOrg" icon="pi pi-user-plus" :label="tr('members.new_invite')" data-testid="new-invite" @click="openInvite" />
        <Button v-if="can.manage() && currentOrg" icon="pi pi-plus" severity="secondary" :label="tr('members.add')" data-testid="add-member" @click="openAdd" />
    </div>
    <section v-if="!currentOrg" class="ft-card ft-empty">{{ tr('common.no_org') }}</section>
    <template v-else>
        <MemberGroups v-if="can.manage()" :key="currentOrg.id" :org="currentOrg.id" :members="members" />
        <section class="ft-card">
            <div class="ft-row" style="margin-bottom: 14px">
                <InputText v-model="search" :placeholder="tr('members.search')" :aria-label="tr('members.search')" />
                <Select v-model="roleFilter" :options="['owner', ...roles].map(role => ({ value: role, label: tr(`role.${role}` as MessageKey) }))"
                    option-value="value" option-label="label" :placeholder="tr('members.all_roles')" :aria-label="tr('members.all_roles')" show-clear />
            </div>
            <p v-if="loading || loadFailed || !visibleMembers.length" class="ft-empty" role="status">{{ tr(loading ? 'members.loading' : loadFailed ? 'members.load_failed' : 'common.empty') }}</p>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('common.name') }}</th><th>{{ tr('members.email') }}</th><th>{{ tr('common.role') }}</th><th /></tr></thead>
                <tbody><tr v-for="member in visibleMembers" :key="member.id">
                    <td><strong>{{ member.display_name }}</strong></td>
                    <td class="ft-muted">{{ member.email || member.username }}</td>
                    <td>
                        <Select v-if="canEditMember(member)" :model-value="member.role" :options="availableRoles()" size="small" @update:model-value="setRole(member, $event)">
                            <template #value="{ value }">{{ tr(`role.${value}` as MessageKey) }}</template>
                            <template #option="{ option }">{{ tr(`role.${option}` as MessageKey) }}</template>
                        </Select>
                        <span v-else class="ft-tag">{{ tr(`role.${member.role}` as MessageKey) }}</span>
                    </td>
                    <td><span v-if="member.status === 'suspended'" class="ft-tag">{{ tr('members.suspended') }}</span>
                        <Button v-if="canEditMember(member)" text :label="tr(member.status === 'suspended' ? 'members.restore' : 'members.suspend')" @click="toggleStatus(member)" />
                        <Button v-if="canEditMember(member)" icon="pi pi-user-minus" severity="danger" text rounded :aria-label="tr('members.remove')" @click="remove(member)" /></td>
                </tr></tbody>
            </table></div>
        </section>

        <section v-if="can.manage()" class="ft-card">
            <h2>{{ tr('members.invites') }}</h2>
            <div v-if="!invitations.length" class="ft-empty">{{ tr('common.empty') }}</div>
            <div v-else class="ft-table-wrap"><table class="ft-table">
                <thead><tr><th>{{ tr('members.code') }}</th><th>{{ tr('members.kind') }}</th><th>{{ tr('common.role') }}</th><th>{{ tr('members.uses') }}</th><th>{{ tr('members.expires') }}</th><th /></tr></thead>
                <tbody><tr v-for="item in invitations" :key="item.id">
                    <td class="ft-mono">{{ item.code }}</td>
                    <td>{{ tr(`members.kind_${item.kind}` as MessageKey) }}<span v-if="item.target" class="ft-muted"> · {{ item.target }}</span></td>
                    <td><span class="ft-tag">{{ tr(`role.${item.role}` as MessageKey) }}</span></td>
                    <td>{{ item.used_count }} / {{ item.max_uses }}</td>
                    <td class="ft-muted">{{ item.expires_at ? formatTime(item.expires_at) : tr('common.none') }}</td>
                    <td style="white-space: nowrap">
                        <Button icon="pi pi-copy" text rounded :aria-label="tr('common.copy')" @click="copyCode(item.code)" />
                        <Button icon="pi pi-trash" severity="danger" text rounded :aria-label="tr('common.delete')" @click="removeInvite(item)" />
                    </td>
                </tr></tbody>
            </table></div>
        </section>
    </template>

    <Dialog v-model:visible="addDialog" modal :header="tr('members.add')" style="width: 440px">
        <form class="ft-form" @submit.prevent="addAccount">
            <p class="ft-muted" style="margin: 0">{{ tr('members.add_hint') }}</p>
            <div class="ft-field"><label>{{ tr('members.add_email') }}</label><InputText v-model="addForm.email" type="email" data-testid="member-email" fluid /></div>
            <div class="ft-field"><label>{{ tr('members.display_name') }}</label><InputText v-model="addForm.display_name" maxlength="100" data-testid="member-name" fluid /></div>
            <div class="ft-field"><label>{{ tr('common.role') }}</label>
                <Select v-model="addForm.role" :options="roles" data-testid="member-role" fluid>
                    <template #value="{ value }">{{ tr(`role.${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`role.${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="addDialog = false" />
                <Button type="submit" :label="tr('common.save')" data-testid="member-save" />
            </div>
        </form>
    </Dialog>

    <Dialog v-model:visible="dialog" modal :header="tr('members.new_invite')" style="width: 440px">
        <div v-if="createdCode" class="ft-form">
            <InputText :model-value="createdCode" readonly class="ft-mono" data-testid="invite-code" fluid />
            <Button icon="pi pi-copy" :label="tr('common.copy')" @click="copyCode(createdCode)" />
        </div>
        <form v-else class="ft-form" @submit.prevent="invite">
            <div class="ft-field"><label>{{ tr('members.kind') }}</label>
                <Select v-model="form.kind" :options="kinds" fluid data-testid="invite-kind">
                    <template #value="{ value }">{{ tr(`members.kind_${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`members.kind_${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div v-if="form.kind === 'email' || form.kind === 'phone'" class="ft-field"><label>{{ tr('members.target') }}</label><InputText v-model="form.target" fluid /></div>
            <div class="ft-field"><label>{{ tr('common.role') }}</label>
                <Select v-model="form.role" :options="roles" fluid>
                    <template #value="{ value }">{{ tr(`role.${value}` as MessageKey) }}</template>
                    <template #option="{ option }">{{ tr(`role.${option}` as MessageKey) }}</template>
                </Select>
            </div>
            <div class="ft-field"><label>{{ tr('members.max_uses') }}</label><InputNumber v-model="form.max_uses" :min="1" :max="100000" fluid /></div>
            <div class="ft-field"><label>{{ tr('members.expires_days') }}</label><InputNumber v-model="form.days" :min="1" fluid /></div>
            <div class="ft-row" style="justify-content: flex-end">
                <Button type="button" :label="tr('common.cancel')" severity="secondary" text @click="dialog = false" />
                <Button type="submit" :label="tr('common.create')" />
            </div>
        </form>
    </Dialog>
</template>
