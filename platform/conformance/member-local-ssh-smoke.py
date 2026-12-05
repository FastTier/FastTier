"""Loopback-only end-to-end smoke. Build the managed Core and Rust server first.
Requires Python paramiko + psutil, the frontend pnpm dependencies and a Playwright browser.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from urllib.request import Request, urlopen

import paramiko
import psutil
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
FRONT = ROOT / 'easytier-web/frontend'
EXE = '.exe' if os.name == 'nt' else ''


class Fixture(paramiko.ServerInterface):
    def __init__(self, key):
        self.key = key
        self.shell = threading.Event()

    def get_allowed_auths(self, username):
        return 'publickey'

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL if username == 'ftfixture' and key == self.key else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' and chanid == 0 else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def until(label, probe, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(.15)
    raise TimeoutError(label)


def main():
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        if os.name == 'nt':
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(('127.0.0.1', 22))  # Fail before starting children if occupied.
        listener.listen(1)
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ft-ssh-')))
        profile = temp / 'fasttier-platform.json.member-ssh'
        profile.mkdir()
        identity = profile / 'identity'
        identity.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
        identity.chmod(0o600)
        fixture = Fixture(paramiko.Ed25519Key.from_private_key_file(str(identity)))
        host = paramiko.RSAKey.generate(2048)
        (profile / 'known_hosts').write_text('127.0.0.1 ssh-rsa ' + host.get_base64() + '\n', encoding='ascii')
        (profile / 'config.json').write_text(json.dumps({'enabled': True, 'user': 'ftfixture'}), encoding='ascii')
        nonce = 'fixture-' + secrets.token_hex(12)
        channel_closed = threading.Event()

        def serve():
            connection, _ = listener.accept()
            with connection, paramiko.Transport(connection) as transport:
                transport.add_server_key(host)
                transport.start_server(server=fixture)
                channel = transport.accept(20)
                assert channel and fixture.shell.wait(10)
                channel.sendall((nonce + '\r\n').encode())
                while channel.recv(1024):
                    pass  # Deliberately ignore all input.
                channel_closed.set()

        threading.Thread(target=serve, daemon=True).start()

        def start(args, **kwargs):
            proc = subprocess.Popen(args, **kwargs)
            def close():
                if proc.poll() is None:
                    proc.kill()
                proc.wait(10)
            stack.callback(close)
            return proc

        def healthy(url):
            try:
                with urlopen(url, timeout=2) as res:
                    return res.status == 200
            except OSError:
                return False

        origin = 'http://127.0.0.1:' + str(port())
        base = origin + '/api/platform/v1'
        start([ROOT / ('target/platform/debug/fasttier-platform-server' + EXE), '--listen', origin.split('//')[1], '--database', ':memory:'])
        until('platform readiness', lambda: healthy(base + '/health'))

        def api(method, path, token=None, body=None):
            headers = {'Content-Type': 'application/json'}
            if token:
                headers['Authorization'] = 'Bearer ' + token
            req = Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers=headers)
            with urlopen(req, timeout=5) as res:
                return json.load(res)

        def register(name):
            return api('POST', '/auth/register', body={'username': name, 'password': secrets.token_urlsafe(20)})

        admin = register('fixtureowner')['token']
        member = register('fixturemember')
        org = api('POST', '/orgs', admin, {'slug': 'fixture', 'name': 'Fixture'})['id']
        prefix = '/orgs/' + org
        invite = api('POST', prefix + '/invitations', admin, {'kind': 'code', 'max_uses': 1})
        assert api('POST', '/invitations/accept', member['token'], {'code': invite['code']})['role'] == 'member'
        key = api('POST', prefix + '/join-keys', admin, {'max_uses': 1})['key']
        core = start([ROOT / ('target/debug/easytier-core' + EXE), '--control-url', origin, '--public-host', '127.0.0.1', '--hostname', 'fixture-device', '--rpc-portal', str(port()), '--state-dir', temp, '--no-tun'], env={**os.environ, 'ET_JOIN_KEY': key}, stdout=subprocess.DEVNULL)
        device = until('ready managed node', lambda: next((n['id'] for n in api('GET', prefix + '/nodes', admin)['nodes'] if n['online'] and n.get('local_ssh_ready')), None))
        group = api('POST', prefix + '/member-groups', admin, {'name': 'Operators'})['id']
        binding = prefix + '/member-groups/' + group
        grant = binding + '/local-ssh/' + device
        for path in [binding + '/members/' + member['user']['id'], binding + '/devices/' + device, grant]:
            api('PUT', path, admin)
        web_port = port()
        web = 'http://127.0.0.1:' + str(web_port)
        start(['node', 'node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', str(web_port), '--strictPort'], cwd=FRONT, env={**os.environ, 'API_BASE_URL': origin}, stdout=subprocess.DEVNULL)
        until('frontend readiness', lambda: healthy(web))
        browser = r'''
const {chromium} = require('playwright');
(async () => {
 const [web, device, org, nonce] = process.argv.slice(1);
 const browser = await chromium.launch({channel: process.env.PLAYWRIGHT_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined)});
 try {
  const page = await browser.newPage();
  await page.addInitScript(([token,org]) => { localStorage.setItem('ft-platform-token',token); localStorage.setItem('ft-platform-org',org); localStorage.setItem('ft-locale','en'); }, [process.env.FIXTURE_TOKEN,org]);
  await page.goto(`${web}/#/p/devices/node/${device}`);
  await page.getByRole('link',{name:'Connect to device via SSH'}).click();
  await page.getByRole('dialog').getByTestId('ssh-local-create').click();
  await page.getByTestId('ssh-terminal').filter({hasText:nonce}).waitFor({timeout:70000});
 } finally { await browser.close(); }
})().catch(e => {console.error(e); process.exitCode=1;});'''
        subprocess.run(['node', '-e', browser, web, device, org, nonce], cwd=FRONT, env={**os.environ, 'FIXTURE_TOKEN': member['token']}, timeout=140, check=True)
        children = [p for p in psutil.Process(core.pid).children(recursive=True) if p.name().lower() in ('ssh', 'ssh.exe') and str(identity) in p.cmdline()]
        assert len(children) == 1 and not channel_closed.is_set(), 'expected a live fixture SSH child and open channel'
        ssh = children[0]
        start_time = time.monotonic()
        api('DELETE', grant, admin)
        ssh.wait(10)
        assert channel_closed.wait(10), 'target channel still open'
        assert core.poll() is None
        print(f'Browser received {nonce}. Revoke stopped SSH PID {ssh.pid} and closed the target channel in {time.monotonic()-start_time:.2f}s; Core remained running.')


if __name__ == '__main__':
    main()
