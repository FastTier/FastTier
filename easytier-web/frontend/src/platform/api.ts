// Client for the platform HTTP contract (`platform/spec`, implemented by both
// the Rust server and the Cloudflare Worker).

import { getApiBase } from '../modules/api-host';

export class ApiError extends Error {
    constructor(public status: number, public code: string, message?: string) {
        super(message ?? code);
    }
}

const TOKEN_KEY = 'ft-platform-token';

export const tokenStore = {
    get: () => localStorage.getItem(TOKEN_KEY),
    set: (token: string) => localStorage.setItem(TOKEN_KEY, token),
    clear: () => localStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: (() => void) | null = null;
export const setUnauthorizedHandler = (handler: (() => void) | null) => { onUnauthorized = handler; };

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = tokenStore.get();
    const response = await fetch(`${getApiBase()}/api/platform/v1${path}`, {
        method,
        headers: {
            ...(body === undefined ? {} : { 'content-type': 'application/json' }),
            ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let data: any = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!response.ok) {
        const code = data?.error?.code ?? `http_${response.status}`;
        if (response.status === 401 && token && !path.startsWith('/auth/login')) {
            tokenStore.clear();
            onUnauthorized?.();
        }
        throw new ApiError(response.status, code, data?.error?.message);
    }
    return data as T;
}

const get = <T>(path: string) => request<T>('GET', path);
const post = <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {});
const patch = <T>(path: string, body: unknown) => request<T>('PATCH', path, body);
const put = <T>(path: string, body: unknown) => request<T>('PUT', path, body);
const del = <T>(path: string) => request<T>('DELETE', path);

export interface User { id: string; email: string | null; username: string | null; phone: string | null; display_name: string; is_super_admin: boolean; locale: string }
export interface Org { id: string; slug: string; name: string; hidden: boolean; self_enroll: boolean; allow_pending: boolean; max_terminals_per_user: number; revision: number; role?: string }
export interface Network { id: string; org_id: string; name: string; cidr: string; topology: string; discovery: boolean; created_at: number; members?: NetworkMember[] }
export interface NetworkMember { id: string; name: string; kind: 'node' | 'terminal'; ip: string }
export interface NodeInfo { id: string; name: string; status: string; online: boolean; last_seen: number | null; os: string; version: string; public_addrs: string[]; tags: string[]; allow_relay: boolean; allow_terminal: boolean; max_terminals: number | null; load: number; owner_user_id: string | null }
export interface TerminalInfo { id: string; user_id: string; name: string; protocol: string; node_id: string | null; status: string; last_seen: number | null }
export interface Member { id: string; email: string | null; username: string | null; display_name: string; role: string; created_at: number }
export interface Invitation { id: string; code: string; kind: string; target: string | null; role: string; max_uses: number; used_count: number; expires_at: number | null; created_at: number }
export interface Route { id: string; cidr: string; kind: string; via_node_id: string; backup_node_id: string | null; approved: boolean; enabled: boolean }
export interface DnsRecord { id: string; name: string; type: string; value: string; ttl: number }
export interface JoinKey { id: string; label: string; network_ids: string[]; tags: string[]; max_uses: number | null; used_count: number; expires_at: number | null; created_at: number }
export interface AuditLog { id: string; actor_user_id: string | null; action: string; target_kind: string; target_id: string; detail: Record<string, unknown>; created_at: number }
export type ResetCycle = { kind: 'never' } | { kind: 'daily' } | { kind: 'weekly'; weekday: number } | { kind: 'monthly'; day: number };
export type OnExceed = { kind: 'block' } | { kind: 'throttle'; rate_bps: number };
export interface LimitPolicy { id: string; scope_kind: string; scope_id: string; traffic_bytes: number | null; bandwidth_up_bps: number | null; bandwidth_down_bps: number | null; cycle: ResetCycle; on_exceed: OnExceed; used_bytes: number; period: { start: number | null; end: number | null } }
export interface UsageTotal { scope_kind: string; scope_id: string; up_bytes: number; down_bytes: number; updated_at: number }
export interface Acl { default_action: 'allow' | 'deny'; rules: unknown[] }
export interface DiscoveredOrg { id: string; slug: string; name: string; self_enroll: boolean; allow_pending: boolean }

const o = (org: string) => `/orgs/${org}`;

export const api = {
    health: () => get<{ status: string; backend: string }>('/health'),
    register: (b: { email?: string; username?: string; password: string; invite_code?: string }) => post<{ token: string; user: User }>('/auth/register', b),
    login: (identifier: string, password: string) => post<{ token: string; user: User }>('/auth/login', { identifier, password }),
    logout: () => post<{ ok: boolean }>('/auth/logout'),
    me: () => get<{ user: User; orgs: Org[] }>('/me'),
    discover: (q = '') => get<{ orgs: DiscoveredOrg[] }>(`/orgs/discover?q=${encodeURIComponent(q)}`),
    createOrg: (b: { name: string; slug: string; hidden?: boolean; self_enroll?: boolean; allow_pending?: boolean }) => post<Org>('/orgs', b),
    getOrg: (org: string) => get<Org>(o(org)),
    updateOrg: (org: string, b: Partial<Pick<Org, 'name' | 'hidden' | 'self_enroll' | 'allow_pending' | 'max_terminals_per_user'>>) => patch<Org>(o(org), b),
    acceptInvitation: (code: string) => post<{ org: Org; role: string }>('/invitations/accept', { code }),

    members: (org: string) => get<{ members: Member[] }>(`${o(org)}/members`),
    setRole: (org: string, user: string, role: string) => patch<{ ok: boolean }>(`${o(org)}/members/${user}`, { role }),
    removeMember: (org: string, user: string) => del<{ ok: boolean }>(`${o(org)}/members/${user}`),
    invitations: (org: string) => get<{ invitations: Invitation[] }>(`${o(org)}/invitations`),
    createInvitation: (org: string, b: { kind: string; target?: string; role?: string; max_uses?: number; expires_in?: number }) =>
        post<{ id: string; code: string; link: string }>(`${o(org)}/invitations`, b),
    deleteInvitation: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/invitations/${id}`),

    networks: (org: string) => get<{ networks: Network[] }>(`${o(org)}/networks`),
    network: (org: string, id: string) => get<Network>(`${o(org)}/networks/${id}`),
    createNetwork: (org: string, b: { name: string; cidr: string; topology?: string; discovery?: boolean }) => post<Network>(`${o(org)}/networks`, b),
    updateNetwork: (org: string, id: string, b: Partial<Pick<Network, 'name' | 'topology' | 'discovery'>>) => patch<Network>(`${o(org)}/networks/${id}`, b),
    deleteNetwork: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}`),
    acl: (org: string, id: string) => get<Acl>(`${o(org)}/networks/${id}/acl`),
    saveAcl: (org: string, id: string, b: Acl) => put<Acl>(`${o(org)}/networks/${id}/acl`, b),
    testAcl: (org: string, id: string, b: unknown) => post<{ action: string; rule_id: string | null }>(`${o(org)}/networks/${id}/acl/test`, b),
    routes: (org: string, id: string) => get<{ routes: Route[] }>(`${o(org)}/networks/${id}/routes`),
    createRoute: (org: string, id: string, b: { cidr?: string; kind: string; via_node_id: string; backup_node_id?: string; approved?: boolean }) =>
        post<{ id: string }>(`${o(org)}/networks/${id}/routes`, b),
    approveRoute: (org: string, id: string, rid: string) => post<{ ok: boolean }>(`${o(org)}/networks/${id}/routes/${rid}/approve`),
    deleteRoute: (org: string, id: string, rid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/routes/${rid}`),
    dns: (org: string, id: string) => get<{ records: DnsRecord[] }>(`${o(org)}/networks/${id}/dns`),
    createDns: (org: string, id: string, b: { name: string; type: string; value: string; ttl?: number }) => post<{ id: string }>(`${o(org)}/networks/${id}/dns`, b),
    deleteDns: (org: string, id: string, rid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/dns/${rid}`),

    nodes: (org: string) => get<{ nodes: NodeInfo[] }>(`${o(org)}/nodes`),
    updateNode: (org: string, id: string, b: Record<string, unknown>) => patch<NodeInfo>(`${o(org)}/nodes/${id}`, b),
    deleteNode: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/nodes/${id}`),
    approveNode: (org: string, id: string, b: { owner_user_id?: string; network_ids?: string[] }) => post<NodeInfo>(`${o(org)}/nodes/${id}/approve`, b),
    joinNode: (org: string, id: string, b: { network_id: string; ip?: string }) => post<{ ip: string }>(`${o(org)}/nodes/${id}/networks`, b),
    leaveNode: (org: string, id: string, network: string) => del<{ ok: boolean }>(`${o(org)}/nodes/${id}/networks/${network}`),
    joinKeys: (org: string) => get<{ keys: JoinKey[] }>(`${o(org)}/join-keys`),
    createJoinKey: (org: string, b: { label?: string; network_ids?: string[]; tags?: string[]; max_uses?: number | null; expires_in?: number | null }) =>
        post<{ id: string; key: string }>(`${o(org)}/join-keys`, b),
    deleteJoinKey: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/join-keys/${id}`),

    terminals: (org: string) => get<{ terminals: TerminalInfo[] }>(`${o(org)}/terminals`),
    updateTerminal: (org: string, id: string, b: Record<string, unknown>) => patch<TerminalInfo>(`${o(org)}/terminals/${id}`, b),
    deleteTerminal: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/terminals/${id}`),

    limits: (org: string) => get<{ policies: LimitPolicy[] }>(`${o(org)}/limits`),
    saveLimit: (org: string, b: { scope_kind: string; scope_id?: string; traffic_bytes?: number | null; bandwidth_up_bps?: number | null; bandwidth_down_bps?: number | null; cycle: ResetCycle; on_exceed: OnExceed }) => put<LimitPolicy>(`${o(org)}/limits`, b),
    deleteLimit: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/limits/${id}`),
    usage: (org: string) => get<{ totals: UsageTotal[] }>(`${o(org)}/usage`),

    audit: (org: string, limit = 100) => get<{ logs: AuditLog[] }>(`${o(org)}/audit?limit=${limit}`),
};
