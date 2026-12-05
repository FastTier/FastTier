<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue';
import { request } from '../api';
const props = defineProps<{org:string; node:string}>();
type Listing = {entries:{name:string;kind:'dir'|'file'}[]; truncated:boolean; denied:boolean};
const path = ref<string[]>([]), result = ref<Listing | null>(null), busy = ref(false), message = ref('');
let alive = true;
onBeforeUnmount(() => { alive = false; });
async function browse(parts:string[]) {
    if (busy.value) return;
    busy.value = true;
    message.value = '等待节点响应…';
    result.value = null;
    path.value = parts;
    const base = `/orgs/${encodeURIComponent(props.org)}/nodes/${encodeURIComponent(props.node)}/directory`;
    try {
        const {id} = await request<{id:string}>('POST', base, {path: parts.join('/')});
        const end = Date.now() + 45000;
        while (alive && Date.now() < end) {
            await new Promise(resolve => setTimeout(resolve, 1000));
            if (!alive) return;
            const reply = await request<{result: Listing | null}>('GET', `${base}/${encodeURIComponent(id)}`);
            if (reply.result) {
                result.value = reply.result;
                message.value = reply.result.denied ? '节点拒绝访问此目录。' : '';
                return;
            }
        }
        message.value = '请求已过期，请重新加载。';
    } catch { message.value = '目录暂不可用。请确认节点已启用导出、当前账户有权限，或稍后重试。'; }
    finally { busy.value = false; }
}
</script>
<template>
    <section>
        <h3>远端目录（只读）</h3>
        <p>仅显示节点导出目录中的名称和类型。</p>
        <button :disabled="busy" @click="browse(path)">{{ result ? '刷新目录' : '浏览目录' }}</button>
        <button v-if="path.length" :disabled="busy" @click="browse(path.slice(0,-1))">上一级</button>
        <p v-if="result || path.length">导出目录 / {{ path.join(' / ') }}</p>
        <p role="status">{{ message }}</p>
        <template v-if="result && !result.denied">
            <p v-if="!result.entries.length">没有可显示的条目</p>
            <ul><li v-for="entry in result.entries" :key="entry.name"><button v-if="entry.kind === 'dir'" :disabled="busy" @click="browse([...path,entry.name])">{{ entry.name }} /</button><span v-else>{{ entry.name }}</span></li></ul>
            <small v-if="result.truncated">目录较大，仅检查前 100 项。</small>
        </template>
    </section>
</template>
