<script setup lang="ts">
import { onMounted, ref } from 'vue';
import Button from 'primevue/button';
import InputText from 'primevue/inputtext';
import Select from 'primevue/select';
import { api, type Member, type NodeInfo } from '../api';
import { locale } from '../i18n';
import { useConfirmDelete, useNotify } from '../use';
const props = defineProps<{org: string; members: Member[]}>();
const text = (zh: string, en: string) => locale.value === 'zh' ? zh : en;
const data = ref<Awaited<ReturnType<typeof api.memberGroups>>>({groups:[],members:[],devices:[]});
const nodes = ref<NodeInfo[]>([]);
const name = ref('');
const selected = ref('');
const busy = ref(false);
const notify = useNotify();
const confirmDelete = useConfirmDelete();
async function load() {
    const [groups, inventory] = await Promise.all([api.memberGroups(props.org), api.nodes(props.org)]);
    data.value = groups;
    nodes.value = inventory.nodes;
    if (!groups.groups.some(g => g.id === selected.value)) selected.value = groups.groups[0]?.id ?? '';
}
async function change(action: () => Promise<unknown>) {
    if (busy.value) return;
    busy.value = true;
    try { await action(); await load(); } catch (e) { notify.fail(e); } finally { busy.value = false; }
}
async function create() {
    await change(async () => { selected.value = (await api.createMemberGroup(props.org,name.value.trim())).id; name.value = ''; });
}
function remove() {
    const id = selected.value;
    const org = props.org;
    confirmDelete(data.value.groups.find(g => g.id === id)!.name, () => change(() => api.removeMemberGroup(org,id)));
}
function toggle(kind: 'members'|'devices', id: string, event: Event) {
    const add = (event.target as HTMLInputElement).checked;
    (event.target as HTMLInputElement).checked = !add;
    void change(() => api.bindMemberGroup(props.org,selected.value,kind,id,add));
}
onMounted(() => load().catch(e => notify.fail(e)));
</script>
<template>
  <section class="ft-card">
    <h2>{{ text('成员组与设备授权','Member groups and device access') }}</h2>
    <form class="ft-row" @submit.prevent="create">
      <InputText v-model="name" maxlength="64" :aria-label="text('组名','Group name')" :placeholder="text('组名','Group name')" />
      <Button type="submit" :disabled="busy || !name.trim()" :label="text('创建组','Create group')" />
    </form>
    <div v-if="data.groups.length" class="ft-row">
      <Select v-model="selected" :disabled="busy" :options="data.groups" option-value="id" option-label="name" :aria-label="text('选择组','Select group')" />
      <Button text severity="danger" :disabled="busy" :label="text('删除组','Delete group')" @click="remove" />
    </div>
    <template v-if="selected">
      <fieldset :disabled="busy"><legend>{{ text('组成员','Group members') }}</legend>
        <label v-for="m in members" :key="m.id"><input type="checkbox" :checked="data.members.some(x => x.group_id === selected && x.user_id === m.id)" @change="toggle('members', m.id, $event)" />{{ m.display_name || m.email || m.username || m.id }}</label>
      </fieldset>
      <fieldset :disabled="busy"><legend>{{ text('允许查看的设备','Devices members can view') }}</legend>
        <label v-for="n in nodes" :key="n.id"><input type="checkbox" :checked="data.devices.some(x => x.group_id === selected && x.device_id === n.id)" @change="toggle('devices', n.id, $event)" />{{ n.name }}</label>
      </fieldset>
    </template>
  </section>
</template>
<style scoped>
.ft-row, fieldset { margin-block: .75rem; }
fieldset { display: flex; flex-wrap: wrap; gap: .75rem; }
</style>
