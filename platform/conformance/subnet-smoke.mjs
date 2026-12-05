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
const staticRoute = process.argv.includes('--static');
const failover = process.argv.includes('--failover');
assert.ok(!(staticRoute && failover), '--failover requires a subnet route');
const alias = '10.247.52.19';
const destination = staticRoute ? real : alias;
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
    const handle = { child, closed, stopped: false };
    children.push(handle);
    return handle;
}
async function until(label, probe, timeout = 30000) {
    const deadline = Date.now() + timeout;
    let failure;
    while (Date.now() < deadline) {
        if (children.some(({ child, stopped }) => !stopped && (child.exitCode !== null || child.signalCode || !child.pid))) throw Error(`Process exited before ${label}`);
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
    const { key } = await api(`/orgs/${org}/join-keys`, 'POST', { network_ids: [net], max_uses: failover ? 3 : 2 });
    async function enrol(name) {
        const rpc = await freePort();
        const state = join(directory, name);
        await mkdir(state);
        const start = () => launch(core, ['--control-url', origin, '--public-host', '127.0.0.1', '--hostname', name, '--rpc-portal', String(rpc), '--state-dir', state, '--no-tun', '--bind-device', 'false'], { ET_JOIN_KEY: key });
        const handle = start();
        const node = await until(`${name} online`, async () => (await api(`/orgs/${org}/nodes`)).nodes.find(n => n.name === name && n.online));
        return { id: node.id, rpc, handle, start };
    }
    const gateway = await enrol('gateway');
    const backup = failover ? await enrol('backup') : null;
    const visitor = await enrol('visitor');
    const route = await api(`${base}/routes`, 'POST', { via_node_id: gateway.id, backup_node_id: backup?.id, cidr: `${real}/32`, ...(staticRoute ? { kind: 'static' } : { mapped_cidr: `${alias}/32` }), approved: true });
    const entry = await freePort();
    await api(`${base}/forwards`, 'POST', { node_id: visitor.id, proto: 'tcp', public_port: entry, target_ip: destination, target_port: http.address().port });
    const routes = async rpc => {
        const { stdout } = await run(cli, ['-p', `127.0.0.1:${rpc}`, '-o', 'json', 'route', 'list'], { timeout: 3000 });
        const rows = JSON.parse(stdout);
        assert.ok(Array.isArray(rows), 'expected a JSON route table');
        return rows;
    };
    const gatewayIp = await until('gateway overlay address', async () => (await routes(gateway.rpc)).find(row => row.next_hop_hostname === 'Local' && row.ipv4)?.ipv4);
    const advertisers = async () => (await routes(visitor.rpc)).filter(row => String(row.proxy_cidrs ?? '').split(',').some(value => [destination, `${destination}/32`].includes(value.trim())));
    const hasRoute = async (ip = gatewayIp) => {
        const rows = await advertisers();
        return rows.length === 1 && rows[0].ipv4 === ip && rows[0].next_hop_ipv4 === 'DIRECT';
    };
    const reaches = async () => {
        try {
            const response = await fetch(`http://127.0.0.1:${entry}/${resource}`, { signal: AbortSignal.timeout(2000) });
            return (await response.text()) === resource;
        } catch { return false; }
    };
    await until('advertised mapping', hasRoute);
    await until('HTTP payload through mapped route', reaches);
    if (backup) {
        const backupIp = await until('backup overlay address', async () => (await routes(backup.rpc)).find(row => row.next_hop_hostname === 'Local' && row.ipv4)?.ipv4);
        assert.notEqual(backupIp, gatewayIp);
        const prove = async (phase, ip, started) => {
            await until(phase, async () => await hasRoute(ip) && await reaches() && await hasRoute(ip), 180000);
            console.log(JSON.stringify({ phase, at: new Date().toISOString(), elapsed_ms: Date.now() - started, sole_direct_owner: ip, destination, real, http_body: resource }));
        };
        await prove('primary', gatewayIp, Date.now());
        const outage = Date.now();
        gateway.handle.stopped = true;
        gateway.handle.child.kill();
        await gateway.handle.closed;
        await prove('primary process stopped; heartbeat expired', backupIp, outage);
        const recovery = Date.now();
        gateway.start(); // Reuse the enrolled identity and listener state.
        await prove('primary process restarted; preemptive recovery', gatewayIp, recovery);
    }
    await api(`${base}/routes/${route.id}`, 'PATCH', { enabled: false });
    await until('withdrawn route', async () => (await advertisers()).length === 0);
    assert.equal(await reaches(), false, 'payload still delivered after withdrawal');
    await api(`${base}/routes/${route.id}`, 'PATCH', { enabled: true });
    await until('restored mapping', hasRoute);
    await until('HTTP payload after restore', reaches);
    console.log(`PASS: ${staticRoute ? 'static' : 'mapped subnet'} via ${gatewayIp}: HTTP delivered, blocked after pause, delivered after restore`);
} finally {
    for (const { child, closed } of children.reverse()) { child.kill(); await closed; }
    http.closeAllConnections();
    if (http.listening) await new Promise(resolve => http.close(resolve));
    await rm(directory, { recursive: true, force: true });
}
