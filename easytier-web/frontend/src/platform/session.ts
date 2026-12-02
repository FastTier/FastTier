import { computed, reactive } from 'vue';
import { api, tokenStore, type Org, type User } from './api';

interface State {
    user: User | null;
    orgs: Org[];
    currentOrgId: string | null;
    loaded: boolean;
}

const ORG_KEY = 'ft-platform-org';

export const session = reactive<State>({ user: null, orgs: [], currentOrgId: localStorage.getItem(ORG_KEY), loaded: false });

export const currentOrg = computed(() => session.orgs.find(org => org.id === session.currentOrgId) ?? session.orgs[0] ?? null);

const MANAGE = ['owner', 'admin'];
const NETWORK = [...MANAGE, 'network_admin'];

export const can = {
    manage: () => !!session.user && (session.user.is_super_admin || MANAGE.includes(currentOrg.value?.role ?? '')),
    network: () => !!session.user && (session.user.is_super_admin || NETWORK.includes(currentOrg.value?.role ?? '')),
    audit: () => can.manage() || currentOrg.value?.role === 'auditor',
    billing: () => can.manage() || currentOrg.value?.role === 'billing_admin',
    platform: () => !!session.user?.is_super_admin,
};

export function selectOrg(id: string) {
    session.currentOrgId = id;
    localStorage.setItem(ORG_KEY, id);
}

export async function refreshSession(): Promise<boolean> {
    if (!tokenStore.get()) {
        session.user = null;
        session.orgs = [];
        session.loaded = true;
        return false;
    }
    try {
        const me = await api.me();
        session.user = me.user;
        session.orgs = me.orgs;
        if (!me.orgs.some(org => org.id === session.currentOrgId)) {
            session.currentOrgId = me.orgs[0]?.id ?? null;
        }
        session.loaded = true;
        return true;
    } catch {
        session.user = null;
        session.orgs = [];
        session.loaded = true;
        return false;
    }
}

export function startSession(token: string, user: User) {
    tokenStore.set(token);
    session.user = user;
}

export async function signOut() {
    try { await api.logout(); } catch { /* the token is dropped locally regardless */ }
    tokenStore.clear();
    session.user = null;
    session.orgs = [];
    session.loaded = true;
}
