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

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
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

export interface User { id: string; email: string | null; username: string | null; phone: string | null; display_name: string; is_super_admin: boolean; locale: string; totp_enabled: boolean }
export interface Org { id: string; slug: string; name: string; hidden: boolean; self_enroll: boolean; allow_pending: boolean; max_terminals_per_user: number; device_key_days: number; revision: number; role?: string }
export interface Network { id: string; org_id: string; name: string; cidr: string; topology: string; discovery: boolean; created_at: number; members?: NetworkMember[] }
export interface NetworkMember { id: string; name: string; kind: 'node' | 'terminal'; ip: string }
export interface DeviceHealth { disk_encrypted?: boolean; firewall?: boolean; os_version?: string; agent_version?: string; uptime?: number }
export interface NodeUpgrade { version: string; url: string; sha256: string; status: 'pending' | 'downloaded' | 'failed'; detail: string | null; requested_at: number; reported_at: number | null }
export interface NodeInfo { local_ssh_ready?: boolean; local_ssh_allowed?: boolean; id: string; name: string; status: string; online: boolean; alerted: boolean; last_seen: number | null; os: string; version: string; public_addrs: string[]; tags: string[]; allow_relay: boolean; allow_terminal: boolean; max_terminals: number | null; load: number; wg_port: number; owner_user_id: string | null; key_expires_at: number | null; expires_at: number | null; health: DeviceHealth | null; health_at: number | null; warnings: string[]; upgrade: NodeUpgrade | null }
export interface NodeTemplateConfig { allow_relay: boolean; allow_terminal: boolean; max_terminals: number | null; tags: string[] }
export interface NodeTemplate { id: string; org_id: string; name: string; config: NodeTemplateConfig; created_at: number }
export interface FileDrop { id: string; name: string; size: number; sha256: string; content_type: string; target_kind: string; target_id: string | null; uploader_user_id: string; downloads: number; created_at: number; expires_at: number }
export interface LanAsset { id: string; org_id: string; name: string; address: string; gateway_id: string; network_id: string; mac: string | null }
export interface TerminalInfo { id: string; user_id: string; name: string; protocol: string; node_id: string | null; status: string; alerted: boolean; last_seen: number | null; key_expires_at: number | null; expires_at: number | null; health: DeviceHealth | null; health_at: number | null; warnings: string[] }
export interface SshSession { mode?: string; id: string; org_id: string; device_id: string; device_name: string | null; user_id: string | null; user: string | null; target: string; title: string; status: 'pending' | 'open' | 'closed'; exit_code: number | null; output_bytes: number; input_bytes: number; created_at: number; opened_at: number | null; closed_at: number | null }
export interface SshChunk { seq: number; data: string }
export interface SshDetail { session: SshSession; output: SshChunk[]; input: SshChunk[] }
export interface Member { status: 'active' | 'suspended'; id: string; email: string | null; username: string | null; display_name: string; role: string; created_at: number }
export interface Invitation { id: string; code: string; kind: string; target: string | null; role: string; max_uses: number; used_count: number; expires_at: number | null; created_at: number }
export interface Route { forwarding_node_id: string | null; id: string; generation?: number; receipt_generation?: number | null; receipt_status?: 'applied' | 'failed' | null; receipt_at?: number | null; cidr: string; mapped_cidr: string | null; kind: string; via_node_id: string; backup_node_id: string | null; approved: boolean; enabled: boolean }
export interface Forward { id: string; node_id: string; proto: 'tcp' | 'udp'; public_port: number; target_ip: string; target_port: number; label: string; enabled: boolean }
export interface AppPolicy { require: 'public' | 'login' | 'org' | 'rules'; roles: string[]; emails: string[]; email_domains: string[] }
export interface GatewayApp { id: string; network_id: string; node_id: string; host: string; scheme: 'http' | 'https'; target_ip: string; target_port: number; label: string; policy: AppPolicy; enabled: boolean; created_at: number }
export interface AccessGrant { id: string; email: string; expires_at: number; created_at: number }
export interface ApiToken { id: string; name: string; prefix: string; expires_at: number | null; created_at: number; last_used_at: number | null }
export interface Passkey { id: string; name: string; aaguid: string; transports: string[]; sign_count: number; created_at: number; last_used_at: number | null }
export interface PasskeyRegistrationOptions {
    challenge_id: string;
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; display_name: string };
    exclude: { id: string; transports: string[] }[];
}
export interface PasskeyAssertionOptions {
    challenge_id: string;
    challenge: string;
    rp_id: string;
    allow: { id: string; transports: string[] }[];
}
export interface PasskeyRegistration {
    challenge_id: string;
    id: string;
    client_data_json: string;
    attestation_object: string;
    transports: string[];
    name?: string;
}
export interface PasskeyAssertion {
    challenge_id: string;
    id: string;
    client_data_json: string;
    authenticator_data: string;
    signature: string;
}
export interface PluginConfig { mac?: string; broadcast?: string; port?: number; host?: string; protocol?: 'raw' | 'ipp' | 'rdp' | 'vnc'; display_name?: string; busid?: string }
export interface DnsSd { service: string; instance: string; ptr: string; fqdn: string; srv: { target: string; port: number }; txt: string[] }
export interface DesktopLink { protocol: 'rdp' | 'vnc'; address: string; uri: string }
export interface Plugin { id: string; network_id: string; node_id: string; kind: 'wol' | 'printer' | 'desktop' | 'usb'; name: string; config: PluginConfig; enabled: boolean; created_at: number; dns_sd: DnsSd | null; desktop: DesktopLink | null }
export interface DnsRecord { id: string; name: string; type: string; value: string; ttl: number }
export interface JoinKey { id: string; label: string; network_ids: string[]; tags: string[]; max_uses: number | null; used_count: number; expires_at: number | null; device_ttl: number | null; created_at: number }
export interface AuditLog { id: string; actor_user_id: string | null; action: string; target_kind: string; target_id: string; detail: Record<string, unknown>; created_at: number }
export type ResetCycle = { kind: 'never' } | { kind: 'daily' } | { kind: 'weekly'; weekday: number } | { kind: 'monthly'; day: number };
export type OnExceed = { kind: 'block' } | { kind: 'throttle'; rate_bps: number };
export interface LimitPolicy { id: string; scope_kind: string; scope_id: string; traffic_bytes: number | null; bandwidth_up_bps: number | null; bandwidth_down_bps: number | null; cycle: ResetCycle; on_exceed: OnExceed; used_bytes: number; period: { start: number | null; end: number | null } }
export interface UsageTotal { scope_kind: string; scope_id: string; up_bytes: number; down_bytes: number; updated_at: number }
export type Quota = number | 'unlimited';
export interface Entitlements { networks: Quota; nodes: Quota; terminals: Quota; traffic_bytes: Quota; bandwidth_bps: Quota; features: string[] }
export type PlanPayload = Partial<Omit<Entitlements, 'features'>> & { features?: string[] };
export type AddonPayload = { kind: 'networks' | 'nodes' | 'terminals' | 'traffic_bytes' | 'bandwidth_bps'; amount: number };
export interface Product { id: string; code: string; kind: 'plan' | 'addon'; name: string; description: string; price_cents: number; months: number; payload: PlanPayload | AddonPayload; active: boolean; sort: number }
export interface Subscription { id: string; product_id: string; product_name: string; kind: string; qty: number; starts_at: number; expires_at: number | null; active: boolean }
export interface BillingSummary { balance_cents: number; enforce: boolean; entitlements: Entitlements; usage: { networks: number; nodes: number; terminals: number }; subscriptions: Subscription[] }
export interface LedgerEntry { id: string; delta_cents: number; balance_after: number; kind: string; ref: string; note: string; created_at: number }
export interface Order { id: string; product_id: string; product_name: string; qty: number; periods: number; subtotal_cents: number; discount_cents: number; total_cents: number; status: string; created_at: number }
export interface Payment { id: string; provider: string; channel: string; amount_cents: number; status: 'pending' | 'paid'; created_at: number; paid_at: number | null }
export interface RedeemCode { id: string; cents: number; max_uses: number; used_count: number; expires_at: number | null; note: string; created_at: number }
export interface Acl { default_action: 'allow' | 'deny'; rules: unknown[] }
export interface DiscoveredOrg { id: string; slug: string; name: string; self_enroll: boolean; allow_pending: boolean }
export interface Webhook { id: string; url: string; events: string[]; enabled: boolean; created_at: number }
export interface WebhookDelivery { id: string; event: string; status: 'ok' | 'failed'; response_code: number | null; error: string; created_at: number }
export interface MailMessage { id: string; to: string; subject: string; body: string; provider: string; error: string; created_at: number }
export interface SmsMessage { id: string; to: string; body: string; provider: string; error: string; created_at: number }
export interface AdminOrg { id: string; slug: string; name: string; hidden: boolean; created_at: number; members: number; networks: number; nodes: number; terminals: number; balance_cents: number }
export interface AdminUser { id: string; email: string | null; username: string | null; phone: string | null; display_name: string; is_super_admin: boolean; status: string; created_at: number; orgs: number; terminals: number }
export interface AdminOrder { id: string; org_id: string; org_name: string; user_id: string | null; product_name: string; qty: number; periods: number; total_cents: number; status: string; created_at: number }
export interface TrafficPoint { hour: number; up_bytes: number; down_bytes: number }
export interface TrafficScope { id: string; up_bytes: number; down_bytes: number }
export interface TrafficSeries {
    hours: number; from: number; to: number;
    total: { up_bytes: number; down_bytes: number };
    series: TrafficPoint[];
    top: { network: TrafficScope[]; node: TrafficScope[]; terminal: TrafficScope[] };
}

const o = (org: string) => `/orgs/${org}`;

export const api = {
    health: () => get<{ status: string; backend: string }>('/health'),
    branding: () => get<{ name: string; logo_url: string }>('/branding'),
    register: (b: { email?: string; username?: string; password: string; invite_code?: string; captcha_token?: string }) => post<{ token: string; user: User }>('/auth/register', b),
    login: (identifier: string, password: string, totp?: string, captchaToken?: string) => post<{ token: string; user: User }>('/auth/login', { identifier, password, ...(totp ? { totp } : {}), ...(captchaToken ? { captcha_token: captchaToken } : {}) }),
    captchaMeta: () => get<{ enabled: boolean; site_key: string; script_url: string }>('/auth/captcha'),
    passkeyMeta: () => get<{ enabled: boolean; rp_id: string; rp_name: string }>('/auth/passkeys/meta'),
    passkeys: () => get<{ passkeys: Passkey[] }>('/auth/passkeys'),
    passkeyRegisterOptions: () => post<PasskeyRegistrationOptions>('/auth/passkeys/options/register'),
    addPasskey: (b: PasskeyRegistration) => post<{ passkey: Passkey }>('/auth/passkeys/register', b),
    passkeyAssertionOptions: (identifier?: string) => post<PasskeyAssertionOptions>('/auth/passkeys/options/authenticate', identifier ? { identifier } : {}),
    passkeyLogin: (b: PasskeyAssertion) => post<{ token: string; user: User }>('/auth/passkeys/authenticate', b),
    deletePasskey: (id: string) => del<{ ok: boolean }>(`/auth/passkeys/${id}`),
    totpSetup: () => post<{ secret: string; otpauth_url: string }>('/auth/totp/setup'),
    totpEnable: (code: string) => post<{ ok: boolean }>('/auth/totp/enable', { code }),
    totpDisable: (password: string) => post<{ ok: boolean }>('/auth/totp/disable', { password }),
    forgotPassword: (email: string) => post<{ ok: boolean }>('/auth/password/forgot', { email }),
    resetPassword: (b: { email: string; code: string; password: string }) => post<{ ok: boolean }>('/auth/password/reset', b),
    oidcMeta: () => get<{ enabled: boolean; label: string }>('/auth/oidc/meta'),
    oidcStart: (redirect: string) => post<{ url: string; state: string }>('/auth/oidc/start', { redirect }),
    oidcExchange: (ticket: string) => post<{ token: string; user: User; redirect: string }>('/auth/oidc/exchange', { ticket }),
    tokens: () => get<{ tokens: ApiToken[] }>('/auth/tokens'),
    createToken: (b: { name: string; expires_in?: number }) => post<{ id: string; token: string; prefix: string }>('/auth/tokens', b),
    deleteToken: (id: string) => del<{ ok: boolean }>(`/auth/tokens/${id}`),
    logout: () => post<{ ok: boolean }>('/auth/logout'),
    me: () => get<{ user: User; orgs: Org[] }>('/me'),
    discover: (q = '') => get<{ orgs: DiscoveredOrg[] }>(`/orgs/discover?q=${encodeURIComponent(q)}`),
    createOrg: (b: { name: string; slug: string; hidden?: boolean; self_enroll?: boolean; allow_pending?: boolean }) => post<Org>('/orgs', b),
    getOrg: (org: string) => get<Org>(o(org)),
    updateOrg: (org: string, b: Partial<Pick<Org, 'name' | 'hidden' | 'self_enroll' | 'allow_pending' | 'max_terminals_per_user' | 'device_key_days'>>) => patch<Org>(o(org), b),
    acceptInvitation: (code: string) => post<{ org: Org; role: string }>('/invitations/accept', { code }),

    memberGroups: (org: string) => get<{ groups: {id:string;name:string}[]; members: {group_id:string;user_id:string}[]; devices: {group_id:string;device_id:string;local_ssh:boolean|0|1}[] }>(`${o(org)}/member-groups`),
    createMemberGroup: (org: string,name: string) => post<{id:string;name:string}>(`${o(org)}/member-groups`,{name}),
    removeMemberGroup: (org: string,id: string) => del(`${o(org)}/member-groups/${encodeURIComponent(id)}`),
    bindMemberGroup: (org: string,id: string,kind: 'members'|'devices'|'local-ssh',target: string,add: boolean) => {
        const path = `${o(org)}/member-groups/${encodeURIComponent(id)}/${kind}/${encodeURIComponent(target)}`;
        return add ? put(path,{}) : del(path);
    },
    members: (org: string) => get<{ members: Member[] }>(`${o(org)}/members`),
    addMember: (org: string, b: { email: string; display_name?: string; role?: string }) => post<Member>(`${o(org)}/members`, b),
    setMemberStatus: (org: string, user: string, status: Member['status']) => patch<{ ok: boolean }>(`${o(org)}/members/${user}`, { status }),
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
    createRoute: (org: string, id: string, b: { cidr?: string; mapped_cidr?: string; kind: string; via_node_id: string; backup_node_id?: string; approved?: boolean }) =>
        post<{ id: string }>(`${o(org)}/networks/${id}/routes`, b),
    approveRoute: (org: string, id: string, rid: string) => post<{ ok: boolean }>(`${o(org)}/networks/${id}/routes/${rid}/approve`),
    setRouteEnabled: (org: string, id: string, rid: string, enabled: boolean) => patch<{ ok: boolean }>(`${o(org)}/networks/${id}/routes/${rid}`, { enabled }),
    deleteRoute: (org: string, id: string, rid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/routes/${rid}`),
    forwards: (org: string, id: string) => get<{ forwards: Forward[] }>(`${o(org)}/networks/${id}/forwards`),
    createForward: (org: string, id: string, b: { node_id: string; proto: string; public_port: number; target_ip: string; target_port: number; label?: string }) =>
        post<{ id: string }>(`${o(org)}/networks/${id}/forwards`, b),
    deleteForward: (org: string, id: string, fid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/forwards/${fid}`),
    apps: (org: string, id: string) => get<{ apps: GatewayApp[] }>(`${o(org)}/networks/${id}/apps`),
    createApp: (org: string, id: string, b: { node_id: string; host: string; scheme?: string; target_ip: string; target_port: number; label?: string; policy?: Partial<AppPolicy> }) =>
        post<{ id: string }>(`${o(org)}/networks/${id}/apps`, b),
    updateApp: (org: string, id: string, aid: string, b: { label?: string; enabled?: boolean; policy?: AppPolicy }) =>
        patch<{ ok: boolean }>(`${o(org)}/networks/${id}/apps/${aid}`, b),
    deleteApp: (org: string, id: string, aid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/apps/${aid}`),
    grants: (org: string, id: string, aid: string) => get<{ grants: AccessGrant[] }>(`${o(org)}/networks/${id}/apps/${aid}/grants`),
    createGrant: (org: string, id: string, aid: string, b: { email: string; hours: number }) =>
        post<{ id: string; email: string; expires_at: number }>(`${o(org)}/networks/${id}/apps/${aid}/grants`, b),
    deleteGrant: (org: string, id: string, aid: string, gid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/apps/${aid}/grants/${gid}`),
    plugins: (org: string, id: string) => get<{ plugins: Plugin[] }>(`${o(org)}/networks/${id}/plugins`),
    createPlugin: (org: string, id: string, b: { node_id: string; kind: string; name: string; config: Record<string, unknown> }) =>
        post<{ id: string }>(`${o(org)}/networks/${id}/plugins`, b),
    updatePlugin: (org: string, id: string, pid: string, b: { name?: string; enabled?: boolean }) =>
        patch<{ ok: boolean }>(`${o(org)}/networks/${id}/plugins/${pid}`, b),
    deletePlugin: (org: string, id: string, pid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/plugins/${pid}`),
    runPlugin: (org: string, id: string, pid: string) => post<{ id: string; status: string }>(`${o(org)}/networks/${id}/plugins/${pid}/run`, {}),
    grant: (host: string) => post<{ token: string; expires_at: number }>('/gateway/grant', { host }),
    dns: (org: string, id: string) => get<{ records: DnsRecord[] }>(`${o(org)}/networks/${id}/dns`),
    createDns: (org: string, id: string, b: { name: string; type: string; value: string; ttl?: number }) => post<{ id: string }>(`${o(org)}/networks/${id}/dns`, b),
    deleteDns: (org: string, id: string, rid: string) => del<{ ok: boolean }>(`${o(org)}/networks/${id}/dns/${rid}`),

    nodes: (org: string) => get<{ nodes: NodeInfo[] }>(`${o(org)}/nodes`),
    updateNode: (org: string, id: string, b: Record<string, unknown>) => patch<NodeInfo>(`${o(org)}/nodes/${id}`, b),
    deleteNode: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/nodes/${id}`),
    rotateNode: (org: string, id: string, expires_in?: number) => post<{ device_token: string; key_expires_at: number | null }>(`${o(org)}/nodes/${id}/rotate`, expires_in ? { expires_in } : {}),
    requestNodeUpgrade: (org: string, id: string, b: { version: string; url: string; sha256: string }) => put<NodeInfo>(`${o(org)}/nodes/${id}/upgrade`, b),
    cancelNodeUpgrade: (org: string, id: string) => del<NodeInfo>(`${o(org)}/nodes/${id}/upgrade`),
    approveNode: (org: string, id: string, b: { owner_user_id?: string; network_ids?: string[] }) => post<NodeInfo>(`${o(org)}/nodes/${id}/approve`, b),
    joinNode: (org: string, id: string, b: { network_id: string; ip?: string }) => post<{ ip: string }>(`${o(org)}/nodes/${id}/networks`, b),
    leaveNode: (org: string, id: string, network: string) => del<{ ok: boolean }>(`${o(org)}/nodes/${id}/networks/${network}`),
    joinKeys: (org: string) => get<{ keys: JoinKey[] }>(`${o(org)}/join-keys`),
    nodeTemplates: (org: string) => get<{ templates: NodeTemplate[] }>(`${o(org)}/node-templates`),
    createNodeTemplate: (org: string, b: { name: string; config: NodeTemplateConfig }) => post<NodeTemplate>(`${o(org)}/node-templates`, b),
    updateNodeTemplate: (org: string, id: string, b: { name?: string; config?: NodeTemplateConfig }) => patch<NodeTemplate>(`${o(org)}/node-templates/${id}`, b),
    deleteNodeTemplate: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/node-templates/${id}`),
    applyNodeTemplate: (org: string, id: string, node_ids: string[]) => post<{ applied: number }>(`${o(org)}/node-templates/${id}/apply`, { node_ids }),
    files: (org: string) => get<{ files: FileDrop[] }>(`${o(org)}/files`),
    uploadFile: async (org: string, file: File, to: string) => {
        const token = tokenStore.get();
        const response = await fetch(`${getApiBase()}/api/platform/v1${o(org)}/files?${new URLSearchParams({ name: file.name, to })}`, {
            method: 'POST',
            headers: { 'content-type': file.type || 'application/octet-stream', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: file,
        });
        const data = await response.json().catch(() => null);
        if (!response.ok) throw new ApiError(response.status, data?.error?.code ?? `http_${response.status}`, data?.error?.message);
        return data as FileDrop;
    },
    downloadFile: async (org: string, file: FileDrop) => {
        const token = tokenStore.get();
        const response = await fetch(`${getApiBase()}/api/platform/v1${o(org)}/files/${file.id}`, {
            headers: token ? { authorization: `Bearer ${token}` } : {},
        });
        if (!response.ok) {
            const data = await response.json().catch(() => null);
            throw new ApiError(response.status, data?.error?.code ?? `http_${response.status}`, data?.error?.message);
        }
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement('a');
        link.href = url;
        link.download = file.name;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    deleteFile: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/files/${id}`),
    createJoinKey: (org: string, b: { label?: string; network_ids?: string[]; tags?: string[]; max_uses?: number | null; expires_in?: number | null; device_ttl?: number | null }) =>
        post<{ id: string; key: string }>(`${o(org)}/join-keys`, b),
    deleteJoinKey: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/join-keys/${id}`),

    lanAssets: (org: string) => get<{ assets: LanAsset[] }>(`${o(org)}/lan-assets`),
    registerAsset: (org: string, b: Omit<LanAsset, 'id' | 'org_id'>) => post<LanAsset>(`${o(org)}/lan-assets`, b),
    deleteAsset: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/lan-assets/${id}`),
    terminals: (org: string) => get<{ terminals: TerminalInfo[] }>(`${o(org)}/terminals`),
    updateTerminal: (org: string, id: string, b: Record<string, unknown>) => patch<TerminalInfo>(`${o(org)}/terminals/${id}`, b),
    deleteTerminal: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/terminals/${id}`),
    rotateTerminal: (org: string, id: string, expires_in?: number) => post<{ device_token: string; key_expires_at: number | null }>(`${o(org)}/terminals/${id}/rotate`, expires_in ? { expires_in } : {}),
    enrollTerminal: (b: { org_id: string; identifier: string; password: string; name: string }) =>
        post<{ device_id: string; status: string; device_token: string; wg_private_key: string; wg_config: string | null }>('/control/v2/enroll', { kind: 'terminal', method: 'user_login', generate_key: true, ...b }),

    sshSessions: (org: string) => get<{ sessions: SshSession[] }>(`${o(org)}/ssh-sessions`),
    createSshSession: (org: string, b: { device_id: string; target: string; title?: string } | { device_id: string; mode: 'member_local' }) => post<SshSession>(`${o(org)}/ssh-sessions`, b),
    sshSession: (org: string, id: string, afterOutput = 0, afterInput = 0) =>
        get<SshDetail>(`${o(org)}/ssh-sessions/${id}?after_output=${afterOutput}&after_input=${afterInput}`),
    sendSshInput: (org: string, id: string, data: string) => post<{ seq: number }>(`${o(org)}/ssh-sessions/${id}/input`, { data }),
    closeSshSession: (org: string, id: string) => post<SshSession>(`${o(org)}/ssh-sessions/${id}/close`),
    deleteSshSession: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/ssh-sessions/${id}`),

    limits: (org: string) => get<{ policies: LimitPolicy[] }>(`${o(org)}/limits`),
    saveLimit: (org: string, b: { scope_kind: string; scope_id?: string; traffic_bytes?: number | null; bandwidth_up_bps?: number | null; bandwidth_down_bps?: number | null; cycle: ResetCycle; on_exceed: OnExceed }) => put<LimitPolicy>(`${o(org)}/limits`, b),
    deleteLimit: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/limits/${id}`),
    usage: (org: string) => get<{ totals: UsageTotal[] }>(`${o(org)}/usage`),

    billing: (org: string) => get<BillingSummary>(`${o(org)}/billing`),
    ledger: (org: string) => get<{ entries: LedgerEntry[] }>(`${o(org)}/billing/ledger`),
    orders: (org: string) => get<{ orders: Order[] }>(`${o(org)}/billing/orders`),
    purchase: (org: string, b: { product_id: string; qty?: number; periods?: number }) =>
        post<{ order_id: string; total_cents: number; balance_cents: number }>(`${o(org)}/billing/purchase`, b),
    redeem: (org: string, code: string) => post<{ credited_cents: number; balance_cents: number }>(`${o(org)}/billing/redeem`, { code }),
    products: () => get<{ products: Product[] }>('/billing/products'),
    providers: () => get<{ providers: { id: string; channels: string[] }[] }>('/billing/providers'),
    topup: (org: string, b: { provider: string; channel: string; cents: number }) => post<{ payment_id: string; pay_url: string }>(`${o(org)}/billing/topup`, b),
    payments: (org: string) => get<{ payments: Payment[] }>(`${o(org)}/billing/payments`),

    adminProducts: () => get<{ products: Product[] }>('/admin/products'),
    createProduct: (b: { code: string; kind: string; name: string; description?: string; price_cents: number; months: number; payload: unknown; active?: boolean; sort?: number }) =>
        post<Product>('/admin/products', b),
    updateProduct: (id: string, b: Partial<Pick<Product, 'name' | 'description' | 'price_cents' | 'active' | 'sort'>>) => patch<Product>(`/admin/products/${id}`, b),
    settings: () => get<{ settings: Record<string, string> }>('/admin/settings'),
    saveSetting: (key: string, value: string) => put<{ key: string; value: string }>('/admin/settings', { key, value }),
    patrolAlerts: () => post<{ threshold_seconds: number; offline: Record<string, number>; recovered: Record<string, number> }>('/admin/alerts/patrol', {}),
    traffic: (org: string, hours = 24) => get<TrafficSeries>(`${o(org)}/traffic?hours=${hours}`),
    adjustWallet: (org: string, cents: number, note?: string) => post<{ balance_cents: number }>(`/admin/orgs/${org}/wallet`, { cents, note }),
    redeemCodes: () => get<{ codes: RedeemCode[] }>('/admin/redeem-codes'),
    createRedeemCode: (b: { cents: number; max_uses?: number; expires_in?: number; code?: string; note?: string }) =>
        post<{ id: string; code: string; cents: number; max_uses: number }>('/admin/redeem-codes', b),
    deleteRedeemCode: (id: string) => del<{ ok: boolean }>(`/admin/redeem-codes/${id}`),
    mail: (limit = 50) => get<{ messages: MailMessage[] }>(`/admin/mail?limit=${limit}`),
    sms: (limit = 50) => get<{ messages: SmsMessage[] }>(`/admin/sms?limit=${limit}`),
    adminOrgs: (q = '') => get<{ orgs: AdminOrg[]; total: number }>(`/admin/orgs?q=${encodeURIComponent(q)}`),
    adminUsers: (q = '') => get<{ users: AdminUser[]; total: number }>(`/admin/users?q=${encodeURIComponent(q)}`),
    adminOrders: (q = '') => get<{ orders: AdminOrder[]; total: number }>(`/admin/orders?q=${encodeURIComponent(q)}`),
    setUserStatus: (id: string, status: 'active' | 'disabled') => patch<{ user: { id: string; status: string } }>(`/admin/users/${id}`, { status }),

    audit: (org: string, limit = 100) => get<{ logs: AuditLog[] }>(`${o(org)}/audit?limit=${limit}`),

    webhooks: (org: string) => get<{ webhooks: Webhook[] }>(`${o(org)}/webhooks`),
    createWebhook: (org: string, b: { url: string; events: string[] }) => post<{ id: string; secret: string }>(`${o(org)}/webhooks`, b),
    updateWebhook: (org: string, id: string, b: { url?: string; events?: string[]; enabled?: boolean }) => patch<{ ok: boolean }>(`${o(org)}/webhooks/${id}`, b),
    deleteWebhook: (org: string, id: string) => del<{ ok: boolean }>(`${o(org)}/webhooks/${id}`),
    webhookDeliveries: (org: string, id: string) => get<{ deliveries: WebhookDelivery[] }>(`${o(org)}/webhooks/${id}/deliveries`),
    retryWebhookDelivery: (org: string, id: string, delivery: string) =>
        post<{ id: string; status: string; response_code: number | null; error: string }>(`${o(org)}/webhooks/${id}/deliveries/${delivery}/retry`, {}),
    testWebhook: (org: string, id: string) => post<{ status: string; response_code: number | null; error: string }>(`${o(org)}/webhooks/${id}/test`),
};
