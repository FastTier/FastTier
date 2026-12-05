// Build easytier-core, easytier-cli and fasttier-platform-server first.
// Set FASTTIER_SMOKE_ADDRESS to a local IPv4 address on an isolated test host.
import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as tcpServer, isIPv4 } from 'node:net';
import { networkInterfaces } from 'node:os';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';

const root = fileURLToPath(new URL('../../', import.meta.url));
const real = process.env.FASTTIER_SMOKE_ADDRESS;
assert.ok(isIPv4(real ?? '') && Object.values(networkInterfaces()).flat().some(i => i.address === real), 'Set FASTTIER_SMOKE_ADDRESS to a local IPv4 address');
const alias = '10.247.52.19';
assert.notEqual(real, alias);
const bin = name => resolve(root, name, process.platform === 'win32' ? '' : '.');
const suffix = process.platform === 'win32' ? '.exe' : '';
const core = bin(`target/debug/easytier-core${suffix}`);
const cli = bin(`target/debug/easytier-cli${suffix}`);
const server = bin(`target/platform/debug/fasttier-platform-server${suffix}`);
const run = promisify(execFile);
const children = [];
const ports = new Set();
const resource = randomUUID();
const http = createServer((req, res) => { res.end(req.url === `/${resource}` ? resource : ''); });
const directory = await mkdtemp(join(root, 'target', 'subnet-smoke-'));

async function freePort() {
    const socket = tcpServer().listen(0, '127.0.0.1');
    await once(socket, 'listening');
    const port = socket.address().port;
    await new Promise(resolve => socket.close(resolve));
    if (ports.has(port)) return freePort();
    ports.add(port);
    return port;
}
function launch(exe, args, env = {}) {
    const child = spawn(exe, args, { env: { ...process.env, ...env }, stdio: 'ignore' });
    const closed = once(child, 'close').catch(() => {});
    children.push({ child, closed });
}
async function until(label, probe) {
    const deadline = Date.now() + 30000;
    let failure;
    while (Date.now() < deadline) {
        if (children.some(({ child }) => child.exitCode !== null || !child.pid)) throw Error(`Process exited before ${label}`);
        try { const result = await probe(); if (result) return result; } catch (error) { failure = error; }
        await delay(250);
    }
    throw Error(`Timed out waiting for ${label}`, { cause: failure });
}
try {
    http.listen(0, real);
    await once(http, 'listening');
    ports.add(http.address().port);
    const port = await freePort();
    const origin = `http://127.0.0.1:${port}`;
    launch(server, ['--listen', `127.0.0.1:${port}`, '--database', ':memory:']);
    let token;
    async function api(path, method = 'GET', body) {
        const response = await fetch(`${origin}/api/platform/v1${path}`, {
            method, headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: JSON.stringify(body), signal: AbortSignal.timeout(3000),
        });
        assert.ok(response.ok, `${method} ${path}: ${response.status}`);
        return response.json();
    }
    await until('API', () => api('/health'));
    token = (await api('/auth/register', 'POST', { username: 'smoke', password: randomUUID() })).token;
    const org = (await api('/orgs', 'POST', { name: 'Smoke', slug: 'smoke' })).id;
    const net = (await api(`/orgs/${org}/networks`, 'POST', { name: 'Smoke', cidr: '10.247.19.0/24' })).id;
    const base = `/orgs/${org}/networks/${net}`;
    const { key } = await api(`/orgs/${org}/join-keys`, 'POST', { network_ids: [net], max_uses: 2 });
    async function enrol(name) {
        const rpc = await freePort();
        const state = join(directory, name);
        await mkdir(state);
        launch(core, ['--control-url', origin, '--public-host', '127.0.0.1', '--hostname', name, '--rpc-portal', String(rpc), '--state-dir', state, '--no-tun', '--bind-device', 'false'], { ET_JOIN_KEY: key });
        const node = await until(`${name} online`, async () => (await api(`/orgs/${org}/nodes`)).nodes.find(n => n.name === name && n.online));
        return { id: node.id, rpc };
    }
    const gateway = await enrol('gateway');
    const visitor = await enrol('visitor');
    const route = await api(`${base}/routes`, 'POST', { via_node_id: gateway.id, cidr: `${real}/32`, mapped_cidr: `${alias}/32`, approved: true });
    const entry = await freePort();
    await api(`${base}/forwards`, 'POST', { node_id: visitor.id, proto: 'tcp', public_port: entry, target_ip: alias, target_port: http.address().port });
    const hasRoute = async () => {
        const { stdout } = await run(cli, ['-p', `127.0.0.1:${visitor.rpc}`, '-o', 'json', 'route', 'list'], { timeout: 3000 });
        const rows = JSON.parse(stdout);
        assert.ok(Array.isArray(rows), 'expected a JSON route table');
        return rows.some(row => String(row.proxy_cidrs ?? '').split(',').some(value => [alias, `${alias}/32`].includes(value.trim())));
    };
    const reaches = async () => {
        try {
            const response = await fetch(`http://127.0.0.1:${entry}/${resource}`, { signal: AbortSignal.timeout(2000) });
            return (await response.text()) === resource;
        } catch { return false; }
    };
    await until('advertised mapping', hasRoute);
    await until('HTTP payload through mapped route', reaches);
    await api(`${base}/routes/${route.id}`, 'PATCH', { enabled: false });
    await until('withdrawn mapping', async () => !(await hasRoute()));
    assert.equal(await reaches(), false, 'payload still delivered after withdrawal');
    await api(`${base}/routes/${route.id}`, 'PATCH', { enabled: true });
    await until('restored mapping', hasRoute);
    await until('HTTP payload after restore', reaches);
    console.log('PASS: two managed Core processes delivered HTTP, withdrew the subnet and restored delivery');
} finally {
    for (const { child, closed } of children.reverse()) { child.kill(); await closed; }
    http.closeAllConnections();
    if (http.listening) await new Promise(resolve => http.close(resolve));
    await rm(directory, { recursive: true, force: true });
}
