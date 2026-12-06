import type { RouteRecordRaw, Router } from 'vue-router';
import PlatformShell from './components/PlatformShell.vue';
import AuthPage from './pages/AuthPage.vue';
import OverviewPage from './pages/OverviewPage.vue';
import NetworksPage from './pages/NetworksPage.vue';
import NetworkDetailPage from './pages/NetworkDetailPage.vue';
import NodesPage from './pages/NodesPage.vue';
import DevicesPage from './pages/DevicesPage.vue';
import TerminalsPage from './pages/TerminalsPage.vue';
import SshPage from './pages/SshPage.vue';
import FilesPage from './pages/FilesPage.vue';
import MembersPage from './pages/MembersPage.vue';
import UsagePage from './pages/UsagePage.vue';
import BillingPage from './pages/BillingPage.vue';
import AdminPage from './pages/AdminPage.vue';
import AuditPage from './pages/AuditPage.vue';
import WebhooksPage from './pages/WebhooksPage.vue';
import OrgSettingsPage from './pages/OrgSettingsPage.vue';
import OrgsPage from './pages/OrgsPage.vue';
import GatewaySigninPage from './pages/GatewaySigninPage.vue';
import JoinPage from './pages/JoinPage.vue';
import OidcPage from './pages/OidcPage.vue';
import { applyAppearance, clearAppearance } from './theme';
import { refreshSession, session } from './session';
import { setUnauthorizedHandler } from './api';
import { applyThemeMode, storedThemeMode } from '../modules/theme';

export const platformRoutes: RouteRecordRaw[] = [
    { path: '/p/login', name: 'p-login', component: AuthPage, props: { registering: false }, meta: { platform: true } },
    { path: '/p/register', name: 'p-register', component: AuthPage, props: { registering: true }, meta: { platform: true } },
    { path: '/p/gateway', name: 'p-gateway', component: GatewaySigninPage, meta: { platform: true, auth: true } },
    { path: '/p/oidc', name: 'p-oidc', component: OidcPage, meta: { platform: true } },
    {
        path: '/p', component: PlatformShell, meta: { platform: true, auth: true }, children: [
            { path: '', name: 'p-overview', component: OverviewPage },
            { path: 'networks', name: 'p-networks', component: NetworksPage },
            { path: 'networks/:id', name: 'p-network', component: NetworkDetailPage },
            { path: 'nodes', name: 'p-nodes', component: NodesPage },
            { path: 'nodes/:id', name: 'p-node', component: DevicesPage, props: { kind: 'node' } },
            { path: 'nodes/:id/ssh', name: 'p-node-ssh', component: SshPage },
            { path: 'nodes/:id/files', name: 'p-node-files', component: FilesPage, props: { kind: 'node' } },
            { path: 'terminals', name: 'p-terminals', component: TerminalsPage },
            { path: 'terminals/:id', name: 'p-terminal', component: DevicesPage, props: { kind: 'terminal' } },
            { path: 'terminals/:id/files', name: 'p-terminal-files', component: FilesPage, props: { kind: 'terminal' } },
            { path: 'members', name: 'p-members', component: MembersPage },
            { path: 'organization/usage', name: 'p-usage', component: UsagePage },
            { path: 'organization/billing', name: 'p-billing', component: BillingPage },
            { path: 'devices', redirect: { name: 'p-nodes' } },
            { path: 'devices/node/:id', redirect: to => ({ name: 'p-node', params: { id: to.params.id } }) },
            { path: 'devices/terminal/:id', redirect: to => ({ name: 'p-terminal', params: { id: to.params.id } }) },
            { path: 'devices/lan/:id', redirect: { name: 'p-networks' } },
            {
                path: 'ssh', redirect: to => {
                    const { device, org } = to.query;
                    return typeof device === 'string' && device && typeof org === 'string' && org
                        ? { name: 'p-node-ssh', params: { id: device }, query: { org } }
                        : { name: 'p-nodes', query: {} };
                },
            },
            {
                path: 'files', redirect: to => {
                    const { device, org } = to.query;
                    const match = typeof device === 'string' ? /^(node|terminal):([^:]+)$/.exec(device) : null;
                    return match && typeof org === 'string' && org
                        ? { name: match[1] === 'node' ? 'p-node-files' : 'p-terminal-files', params: { id: match[2]! }, query: { org } }
                        : { name: 'p-nodes', query: {} };
                },
            },
            { path: 'usage', redirect: { name: 'p-usage' } },
            { path: 'billing', redirect: { name: 'p-billing' } },
            { path: 'admin', name: 'p-admin', component: AdminPage },
            { path: 'audit', name: 'p-audit', component: AuditPage },
            { path: 'webhooks', name: 'p-webhooks', component: WebhooksPage },
            { path: 'organization', name: 'p-org', component: OrgSettingsPage },
            { path: 'organizations', name: 'p-orgs', component: OrgsPage },
            { path: 'join/:code', name: 'p-join', component: JoinPage },
        ],
    },
];

export function installPlatformGuard(router: Router) {
    setUnauthorizedHandler(() => {
        session.user = null;
        router.push({ name: 'p-login' });
    });

    let wasPlatform = false;
    router.beforeEach(async to => {
        const platform = to.matched.some(record => record.meta.platform);
        if (!platform) return true;
        if (!session.loaded) await refreshSession();
        if (to.matched.some(record => record.meta.auth) && !session.user) {
            return { name: 'p-login', query: { redirect: to.fullPath } };
        }
        if ((to.name === 'p-login' || to.name === 'p-register') && session.user) return { name: 'p-overview' };
        return true;
    });
    router.afterEach(to => {
        const platform = to.matched.some(record => record.meta.platform);
        if (platform) {
            applyAppearance();
        } else if (wasPlatform) {
            clearAppearance();
            applyThemeMode(storedThemeMode());
        }
        wasPlatform = platform;
    });
}
