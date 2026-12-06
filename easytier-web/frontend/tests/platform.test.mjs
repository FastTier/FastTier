// Browser test for the multi-tenant platform UI. Needs a running platform backend
// reachable through the same origin as the web app, e.g.
//
//   PORT=18787 tsx platform/worker/src/node-server.ts
//   API_BASE_URL=http://127.0.0.1:18787 vite --port 15173
//   WEB_TEST_URL=http://127.0.0.1:15173 PLAYWRIGHT_CHANNEL=msedge node --test tests/platform.test.mjs
//
// WEB_SCREENSHOT_DIR collects one screenshot per theme and colour mode.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdir } from 'node:fs/promises';
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { chromium } from 'playwright';

const base = process.env.WEB_TEST_URL;
const screenshotDir = process.env.WEB_SCREENSHOT_DIR;
const presets = ['minimal', 'executive', 'tech', 'gold', 'cute', 'glass'];
const suffix = Date.now().toString(36);
let browser;
let page;
const errors = [];

before(async () => {
    assert.ok(base, 'WEB_TEST_URL is required');
    browser = await chromium.launch({ headless: true, channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
    page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(`${message.text()} ${message.location().url}`.trim()); });
    if (screenshotDir) await mkdir(screenshotDir, { recursive: true });
    await page.addInitScript(() => { try { if (!localStorage.getItem('ft-locale')) localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
});

after(async () => { await browser?.close(); });

const shot = name => screenshotDir ? page.screenshot({ path: `${screenshotDir}/${name}.png`, animations: 'disabled' }) : Promise.resolve();
const setMobileViewport = async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForFunction(() => {
        const sidebar = document.querySelector('.ft-sidebar');
        const workspace = document.querySelector('.ft-workspace');
        return sidebar?.getBoundingClientRect().right <= 1 && workspace?.getBoundingClientRect().left === 0;
    });
    const widths = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        document: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
    }));
    assert.ok(widths.document <= widths.viewport && widths.body <= widths.viewport,
        `mobile page must fit without horizontal overflow: ${JSON.stringify(widths)}`);
};

const checkDeviceLayout = async name => {
    const cards = page.locator('.device-detail > .ft-card');
    await cards.first().waitFor();
    const assertCardsFit = async () => {
        const viewport = page.viewportSize().width;
        const bounds = await cards.evaluateAll(elements => elements.map(element => {
            const { left, right } = element.getBoundingClientRect();
            return { left, right };
        }));
        assert.equal(bounds.length, 3);
        assert.ok(bounds.every(({ left, right }) => left >= 0 && right <= viewport),
            `${name} cards must fit within ${viewport}px: ${JSON.stringify(bounds)}`);
    };
    await assertCardsFit();
    await shot(`${name}-desktop`);
    try {
        await setMobileViewport();
        await assertCardsFit();
        await shot(`${name}-mobile`);
    } finally {
        await page.setViewportSize({ width: 1440, height: 900 });
    }
};

test('redirects anonymous visitors to the platform login', async () => {
    for (const [path, destination] of [['/', '/p'], ['/#/h', '/p'], ['/#/h/networks/old-id', '/p/networks'], ['/#/h/deviceList/device/old-id', '/p/nodes']]) {
        await page.goto(`${base}${path}`);
        await page.waitForURL(url => url.hash.startsWith('#/p/login?') && new URLSearchParams(url.hash.split('?')[1]).get('redirect') === destination);
        await page.getByText('Sign in to FastTier').waitFor();
    }
    await page.goto(`${base}/#/auth/register`);
    await page.waitForURL('**/#/p/register');
});

test('registers, creates an organisation and a network', async () => {
    await page.goto(`${base}/#/p/register`);
    await page.locator('input[type=email]').fill(`admin-${suffix}@example.com`);
    await page.locator('input[type=password]').fill('correct-horse-battery');
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.waitForURL(/#\/p$/);

    await page.goto(`${base}/#/p/organizations`);
    await page.locator('form').first().locator('input[type=text]').first().fill(`Acme ${suffix}`);
    await page.getByRole('button', { name: 'Create organisation' }).click();
    await page.waitForURL(/#\/p$/);
    await page.locator('[data-testid=org-switch]').getByText(`Acme ${suffix}`).waitFor();

    await page.locator('[data-nav=p-org]').click();
    await page.getByRole('region', { name: 'Organisation profile' }).waitFor();
    await page.getByRole('region', { name: 'Device enrolment and security' }).waitFor();
    await shot('organization-desktop');
    try {
        await setMobileViewport();
        await shot('organization-mobile');
    } finally {
        await page.setViewportSize({ width: 1440, height: 900 });
    }
    await page.getByRole('button', { name: 'Save', exact: true }).click();

    await page.locator('[data-nav=p-networks]').click();
    await page.locator('[data-testid=new-network]').click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('input').first().fill('Office');
    await dialog.getByRole('button', { name: 'Create' }).click();
    await page.getByRole('heading', { name: /Office/ }).waitFor();
});

test('adds a DNS record and evaluates an access rule', async () => {
    await page.getByRole('tab', { name: 'DNS' }).click();
    await page.getByPlaceholder('Name', { exact: true }).fill('printer');
    await page.getByPlaceholder('Value').fill('10.144.0.20');
    await page.getByRole('button', { name: 'Add record' }).click();
    await page.getByText('10.144.0.20').first().waitFor();

    await page.getByRole('tab', { name: 'Access rules' }).click();
    await page.getByRole('button', { name: 'Test a packet' }).click();
    await page.locator('[data-testid=acl-result]').getByText(/Result: allow/).waitFor();
});

test('creates a join key and an invitation', async () => {
    await page.locator('[data-nav=p-nodes]').click();
    await page.locator('[data-testid=new-key]').click();
    await page.getByRole('dialog').locator('.ft-field', { hasText: 'Label' }).locator('input').fill('contractors');
    await page.getByRole('dialog').locator('[data-testid=join-key-device-days] input').fill('2');
    await page.getByTestId('join-key-networks').click();
    await page.getByRole('option', { name: 'Office', exact: true }).click();
    await page.keyboard.press('Escape');
    await page.getByRole('dialog').getByRole('button', { name: 'Create' }).click();
    const key = await page.locator('[data-testid=join-key-value]').inputValue();
    assert.ok(key.length >= 16, 'join key is shown once');
    await page.keyboard.press('Escape');
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    const row = page.locator('tbody tr', { hasText: 'contractors' });
    await row.waitFor();
    assert.match(await row.innerText(), /2 d/, 'the key shows how long its devices live');

    await page.locator('[data-nav=p-members]').click();
    await page.locator('[data-testid=new-invite]').click();
    await page.getByRole('dialog').getByRole('button', { name: 'Create' }).click();
    const code = await page.locator('[data-testid=invite-code]').inputValue();
    assert.ok(code.length >= 8);
    await page.keyboard.press('Escape');
    await page.getByRole('dialog').waitFor({ state: 'hidden' });

    await page.locator('[data-testid=new-invite]').click();
    await page.locator('[data-testid=invite-kind]').click();
    await page.locator('.p-select-option', { hasText: 'Phone' }).click();
    await page.getByRole('dialog').locator('.ft-field', { hasText: 'Email or phone' }).locator('input').fill('+8613700137000');
    await page.getByRole('dialog').getByRole('button', { name: 'Create' }).click();
    assert.ok((await page.locator('[data-testid=invite-code]').inputValue()).length >= 8);
    await page.keyboard.press('Escape');
    await page.getByRole('dialog').waitFor({ state: 'hidden' });

    await page.locator('[data-testid=add-member]').click();
    const add = page.getByRole('dialog');
    await add.locator('[data-testid=member-email]').fill('directory-ui@example.com');
    await add.locator('[data-testid=member-name]').fill('Directory UI');
    await add.locator('[data-testid=member-save]').click();
    await add.waitFor({ state: 'hidden' });
    const added = page.locator('tbody tr', { hasText: 'Directory UI' });
    await added.waitFor();
    assert.match(await added.innerText(), /directory-ui@example\.com/);
    const search = page.getByRole('textbox', { name: 'Search by name, email or username' });
    await search.fill('unmatched member');
    await added.waitFor({ state: 'hidden' });
    await search.fill('directory-ui@example.com');
    await added.waitFor();
    const roles = page.getByRole('combobox', { name: 'All roles', exact: true });
    await roles.click();
    await page.getByRole('option', { name: 'Owner', exact: true }).click();
    await added.waitFor({ state: 'hidden' });
    await roles.click();
    await page.getByRole('option', { name: 'Member', exact: true }).click();
    await added.waitFor();
});

test('the platform admin sees the SMS outbox', async () => {
    await page.goto(`${base}/#/p/admin`);
    await page.locator('[data-testid=sms-outbox] tr', { hasText: '+8613700137000' }).waitFor({ timeout: 8000 });
    await page.locator('[data-testid=sms-provider]').waitFor();
    await page.locator('[data-testid=sms-outbox]').evaluate(element => element.scrollIntoView({ block: 'center' }));
    await page.waitForTimeout(3000);
    await shot('admin-sms');
    await page.locator('[data-testid=sms-provider]').evaluate(element => element.scrollIntoView({ block: 'center' }));
    await shot('admin-sms-settings');
});

test('creates an organisation-wide traffic limit', async () => {
    await page.locator('[data-nav=p-org]').click();
    await page.locator('a[href="#/p/organization/usage"]').click();
    await page.locator('[data-testid=new-limit]').click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('.ft-field', { hasText: 'Traffic quota' }).locator('input').fill('5');
    await dialog.getByRole('button', { name: 'Save' }).click();
    const row = page.locator('[data-policy=org]');
    await row.getByText('Whole organisation').waitFor();
    await row.getByText(/0 B \/ 5\.00 GB/).waitFor();
    await shot('usage');
});

test('the usage page charts the traffic window', async () => {
    const card = page.locator('[data-testid=traffic]');
    await card.waitFor();
    await card.getByText('No usage reported in this period yet.').waitFor();
    await page.waitForTimeout(400);
    await shot('usage-traffic');
    await page.locator('[data-testid=traffic-hours]').click();
    await page.getByRole('option', { name: 'Last 6 h', exact: true }).click();
    await page.waitForFunction(() => document.querySelector('[data-testid=traffic-hours]')?.textContent?.includes('Last 6 h'), undefined, { timeout: 5000 });
});

test('the overview board combines traffic and device health', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.status === 204 ? null : response.json();
    };
    const org = (await call('GET', '/me')).orgs[0].id;
    const network = (await call('GET', `/orgs/${org}/networks`)).networks[0];
    const key = await call('POST', `/orgs/${org}/join-keys`, { label: 'board', network_ids: [network.id], max_uses: 1 });
    const node = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'board-node' });
    await fetch(`${base}/api/platform/v1/control/v2/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${node.device_token}` },
        body: JSON.stringify({ usage: { up: 12_000_000, down: 34_000_000, networks: { [network.id]: { up: 9_000_000, down: 30_000_000 } } } }),
    });

    await page.goto(`${base}/#/p`);
    await page.reload();
    const traffic = page.locator('[data-testid=overview-traffic]');
    await traffic.waitFor();
    await traffic.getByText('24-hour traffic').waitFor();
    await traffic.locator('[data-stat=traffic-total]').getByText('46.0 MB').waitFor();
    await traffic.getByText(network.name, { exact: true }).first().waitFor();
    assert.equal(await traffic.locator('div[title]').count(), 24, 'the board charts the whole day');
    const health = page.locator('[data-testid=overview-health]');
    await health.waitFor();
    await health.getByRole('heading', { name: 'Device health', exact: true }).waitFor();
    await shot('overview-board');
    try {
        await setMobileViewport();
        const [trafficBox, healthBox] = await Promise.all([traffic.boundingBox(), health.boundingBox()]);
        assert.ok(trafficBox && healthBox && trafficBox.y < healthBox.y, 'the mobile panels stack vertically');
        assert.ok(trafficBox.x + trafficBox.width <= 390 && healthBox.x + healthBox.width <= 390);
        await shot('overview-mobile');
    } finally {
        await page.setViewportSize({ width: 1440, height: 900 });
    }
    await call('DELETE', `/orgs/${org}/nodes/${node.device_id}`);
});

test('the super admin sells a plan and an organisation buys it with a redeem code', async () => {
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=new-product]').click();
    let dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=product-code]').fill('team');
    await dialog.locator('[data-testid=product-name]').fill('Team plan');
    await dialog.locator('[data-testid=product-price]').locator('input').fill('5');
    await dialog.locator('[data-testid=quota-networks]').locator('input').fill('3');
    await dialog.locator('[data-testid=product-save]').click();
    await page.locator('[data-product=team]').getByText('Team plan').waitFor();

    await page.locator('[data-testid=new-code]').click();
    dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=code-value]').locator('input').fill('20');
    await dialog.locator('[data-testid=code-save]').click();
    const code = (await page.locator('[data-testid=created-code]').innerText()).trim();
    assert.match(code, /^FTR-/);
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    if (screenshotDir) await page.waitForTimeout(3000);
    await shot('admin');

    await page.locator('[data-nav=p-org]').click();
    await page.locator('a[href="#/p/organization/billing"]').click();
    await page.locator('[data-testid=enforce-off]').waitFor();
    await page.locator('[data-testid=redeem-input]').fill(code);
    await page.locator('[data-testid=redeem-submit]').click();
    await page.locator('[data-testid=balance]').getByText('20.00').waitFor();

    await page.locator('[data-product=team]').locator('[data-testid=buy]').click();
    await page.getByRole('dialog').locator('[data-testid=buy-total]').getByText('5.00').waitFor();
    await page.getByRole('dialog').locator('[data-testid=buy-confirm]').click();
    await page.locator('[data-testid=balance]').getByText('15.00').waitFor();
    await page.locator('[data-quota=networks]').getByText('1 / 3').waitFor();
    await page.locator('[data-testid=ledger]').getByText('-5.00').waitFor();
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    if (screenshotDir) await page.waitForTimeout(3000);
    await shot('billing');
});

test('an online payment is started from the billing page and credited by the gateway notification', async () => {
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=gw-public]').fill('https://fasttier.example.com');
    await page.locator('[data-testid=gw-url]').fill('https://pay.example.com');
    await page.locator('[data-testid=gw-pid]').fill('1001');
    await page.locator('[data-testid=gw-key]').fill('gateway-secret');
    await page.locator('[data-testid=gw-save]').click();
    await page.waitForFunction(() => document.querySelector('[data-testid=gw-key]')?.value === '********', undefined, { timeout: 5000 });

    await page.context().route('https://pay.example.com/**', route => route.fulfill({ body: 'gateway' }));
    await page.locator('[data-nav=p-org]').click();
    await page.locator('a[href="#/p/organization/billing"]').click();
    await page.locator('[data-testid=topup]').click();
    await page.locator('[data-testid=topup-amount]').locator('input').fill('8');
    const [popup] = await Promise.all([page.context().waitForEvent('page'), page.locator('[data-testid=topup-go]').click()]);
    await popup.waitForLoadState().catch(() => undefined);
    const sent = Object.fromEntries(new URL(popup.url()).searchParams);
    await popup.close();
    assert.equal(sent.money, '8.00');
    await page.locator('[data-testid=payments]').getByText('Waiting for payment').waitFor();

    const fields = { pid: '1001', trade_no: 'GW1', out_trade_no: sent.out_trade_no, type: 'alipay', name: 'FastTier top-up', money: '8.00', trade_status: 'TRADE_SUCCESS' };
    const signature = createHash('md5').update(Object.keys(fields).sort().map(k => `${k}=${fields[k]}`).join('&') + 'gateway-secret').digest('hex');
    const reply = await fetch(`${base}/api/platform/v1/payments/epay/notify?${new URLSearchParams({ ...fields, sign: signature, sign_type: 'MD5' })}`);
    assert.equal(await reply.text(), 'success');

    await page.locator('[data-testid=redeem-input]').waitFor();
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-nav=p-org]').click();
    await page.locator('a[href="#/p/organization/billing"]').click();
    await page.locator('[data-testid=balance]').getByText('23.00').waitFor();
    await page.locator('[data-testid=payments]').getByText('Paid').waitFor();
    await page.locator('[data-testid=ledger]').getByText('Online payment').waitFor();
});

test('configures stripe in the console and starts a card checkout', async () => {
    const calls = [];
    const gateway = createServer((request, response) => {
        let body = '';
        request.on('data', chunk => (body += chunk));
        request.on('end', () => {
            calls.push(Object.fromEntries(new URLSearchParams(body)));
            response.writeHead(200, { 'content-type': 'application/json' })
                .end(JSON.stringify({ id: 'cs_ui', object: 'checkout.session', url: 'https://checkout.stripe.test/cs_ui' }));
        });
    });
    await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${gateway.address().port}`;
    await page.context().route('https://checkout.stripe.test/**', route => route.fulfill({ body: 'stripe' }));
    try {
        await page.locator('[data-nav=p-admin]').click();
        await page.locator('[data-testid=gw-stripe-secret]').fill('sk_test_ui');
        await page.locator('[data-testid=gw-stripe-webhook]').fill('whsec_ui');
        await page.locator('[data-testid=gw-stripe-base]').fill(origin);
        await page.locator('[data-testid=gw-save]').click();
        await page.waitForFunction(() => document.querySelector('[data-testid=gw-stripe-secret]')?.value === '********', undefined, { timeout: 5000 });
        await shot('admin-gateway');

        await page.locator('[data-nav=p-org]').click();
        await page.locator('a[href="#/p/organization/billing"]').click();
        await page.locator('[data-testid=topup]').click();
        await page.locator('[data-testid=topup-amount]').locator('input').fill('12.50');
        await page.locator('[data-testid=topup-channel]').click();
        await page.getByRole('option', { name: 'Bank card', exact: true }).click();
        await shot('billing-topup');
        const [popup] = await Promise.all([page.context().waitForEvent('page'), page.locator('[data-testid=topup-go]').click()]);
        await popup.waitForLoadState().catch(() => undefined);
        assert.equal(popup.url(), 'https://checkout.stripe.test/cs_ui');
        await popup.close();

        assert.equal(calls.length, 1, 'one checkout session is opened');
        assert.equal(calls[0].mode, 'payment');
        assert.equal(calls[0]['line_items[0][price_data][unit_amount]'], '1250');
        assert.equal(calls[0]['line_items[0][price_data][currency]'], 'cny');
        assert.ok(calls[0].client_reference_id, 'the session references the pending payment');

        await page.locator('[data-testid=payments]').getByText('Waiting for payment').waitFor();
        await page.locator('[data-testid=payments]').getByText('Bank card').waitFor();
    } finally {
        await page.context().unroute('https://checkout.stripe.test/**').catch(() => undefined);
        gateway.close();
    }
});

test('an admin turns on offline alerts and scans the devices', async () => {
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=alerts-window]').locator('input').fill('5');
    await page.locator('[data-testid=alerts-save]').click();
    await page.waitForFunction(() => document.querySelector('[data-testid=alerts-window] input')?.value === '5', undefined, { timeout: 5000 });
    await page.locator('[data-testid=alerts-scan]').click();
    const summary = page.locator('[data-testid=alerts-summary]');
    await summary.waitFor();
    assert.match(await summary.innerText(), /newly offline/);
    await shot('admin-alerts');
});

test('an admin rebrands the console with a custom name', async () => {
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=brand-name]').fill('Acme Console');
    await page.locator('[data-testid=brand-save]').click();
    await page.locator('.ft-brand strong').getByText('Acme Console').waitFor();
    assert.equal(await page.title(), 'Acme Console');
    await shot('admin-branding');
});

test('an admin issues a SCIM token and the provider provisions a user', async () => {
    const token = `scim-ui-token-${suffix}`;
    const email = `scim.${suffix}@example.com`;
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=scim-token]').fill(token);
    await page.locator('[data-testid=scim-save]').click();
    await page.waitForFunction(() => document.querySelector('[data-testid=scim-token]')?.value === '********', undefined, { timeout: 5000 });
    await shot('admin-scim');

    const scim = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1/scim/v2${path}`, {
            method,
            headers: { 'content-type': 'application/scim+json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        return { status: response.status, data: response.status === 204 ? null : await response.json() };
    };
    assert.equal((await fetch(`${base}/api/platform/v1/scim/v2/Users`)).status, 401);
    const created = await scim('POST', '/Users', { userName: email, name: { formatted: 'SCIM Visitor' } });
    assert.equal(created.status, 201);
    assert.equal(created.data.active, true);
    const listed = await scim('GET', `/Users?filter=${encodeURIComponent(`userName eq "${email.toUpperCase()}"`)}`);
    assert.equal(listed.data.totalResults, 1);
    assert.equal(listed.data.Resources[0].id, created.data.id);
    assert.equal((await scim('DELETE', `/Users/${created.data.id}`)).status, 204);
    const gone = await scim('GET', `/Users/${created.data.id}`);
    assert.deepEqual([gone.status, gone.data.active], [200, false]);
});

test('an admin saves node settings as a template and applies it to every node', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.status === 204 ? null : response.json();
    };
    const org = (await call('GET', '/me')).orgs[0].id;
    const key = await call('POST', `/orgs/${org}/join-keys`, { label: 'browser-template', max_uses: 1 });
    await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'floor-node' });

    await page.goto(`${base}/#/p/nodes`);
    await page.reload();
    await page.locator('[data-testid=node-templates]').waitFor();
    await page.locator('[data-testid=new-template]').click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=template-name]').fill('Office floor');
    await dialog.locator('[data-testid=template-max-terminals]').locator('input').fill('2');
    await dialog.locator('[data-testid=template-tags]').fill('office, floor');
    await dialog.locator('[data-testid=template-save]').click();
    const row = page.locator('[data-template="Office floor"]');
    await row.waitFor();
    const fleet = (await call('GET', `/orgs/${org}/nodes`)).nodes;
    assert.ok(fleet.some(node => node.name === 'floor-node'));
    await row.locator('[data-testid=apply-template]').click();
    await page.getByText(`Applied to ${fleet.length} nodes`, { exact: true }).waitFor();
    await shot('nodes-templates');

    const updated = (await call('GET', `/orgs/${org}/nodes`)).nodes;
    for (const { id } of fleet) {
        const node = updated.find(item => item.id === id);
        assert.deepEqual([node?.max_terminals, node?.tags], [2, ['office', 'floor']]);
    }
});

test('an admin remaps an overlapping subnet onto a translated range', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (path) => (await fetch(`${base}/api/platform/v1${path}`, { headers: { authorization: `Bearer ${token}` } })).json();
    const org = (await call('/me')).orgs[0].id;
    const network = (await call(`/orgs/${org}/networks`)).networks[0];
    const post = async (path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify(body),
        });
        assert.ok(response.ok, `${path} -> ${response.status}`);
        return response.json();
    };
    const name = `subnet-gateway-${suffix}`;
    const key = await post(`/orgs/${org}/join-keys`, { label: name, max_uses: 1 });
    await post('/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name });

    await page.goto(`${base}/#/p/networks/${network.id}`);
    await page.reload();
    await page.getByTestId('network-join-node').click();
    await page.getByRole('option', { name, exact: true }).click();
    const fixedIp = network.cidr.split('.').slice(0, 3).concat('42').join('.');
    await page.getByTestId('network-join-ip').fill(fixedIp);
    await page.getByRole('button', { name: 'Add to network' }).click();
    await page.getByRole('cell', { name: fixedIp, exact: true }).waitFor();
    await page.getByRole('link', { name, exact: true }).click();
    await page.getByRole('heading', { name, exact: true }).waitFor();
    await page.getByRole('link', { name: 'Add subnet proxy' }).click();
    await page.getByPlaceholder('Destination').fill('192.168.70.0/24');
    await page.locator('[data-testid=route-mapped]').fill('10.210.70.0/24');
    await page.locator('[data-testid=route-via]').click();
    await page.getByRole('option', { name, exact: true }).click();
    await page.getByRole('button', { name: 'Add route' }).click();
    await page.getByText('192.168.70.0/24 → 10.210.70.0/24').waitFor();
    await page.waitForTimeout(500);
    await shot('network-mapped-route');

    const route = (await call(`/orgs/${org}/networks/${network.id}/routes`)).routes.find((row) => row.cidr === '192.168.70.0/24');
    assert.equal(route.mapped_cidr, '10.210.70.0/24');
    const routeRow = page.getByRole('row').filter({ hasText: '10.210.70.0/24' });
    await routeRow.getByRole('button', { name: 'Disable', exact: true }).click();
    await routeRow.getByRole('button', { name: 'Enable', exact: true }).click();
    await routeRow.getByRole('button', { name: 'Disable', exact: true }).waitFor();

    await page.getByRole('tab', { name: 'Members', exact: true }).click();
    const member = page.getByRole('row').filter({ has: page.getByRole('link', { name, exact: true }) });
    await member.getByRole('button', { name: 'Remove from network' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove from network' }).click();
    await member.waitFor({ state: 'hidden' });
    await page.getByRole('tab', { name: 'Routes' }).click();
    await page.getByText('The entry node is not a member of this network.').waitFor();
});

test('an admin approves a managed device into a selected network', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body, auth = token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method, headers: { 'content-type': 'application/json', authorization: `Bearer ${auth}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const org = (await call('GET', '/me')).orgs.find(entry => entry.name === `Acme ${suffix}`);
    await call('PATCH', `/orgs/${org.id}`, { allow_pending: true });
    const name = `approval-${suffix}`;
    const pending = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'pending', org_id: org.id, name });
    await page.goto(`${base}/#/p/nodes`);
    await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: 'Approve', exact: true }).click();
    const dialog = page.getByRole('dialog');
    const ownerEmail = `admin-${suffix}@example.com`;
    const owner = (await call('GET', `/orgs/${org.id}/members`)).members.find(member => member.email === ownerEmail);
    assert.ok(owner);
    await dialog.getByTestId('approval-owner').click();
    await page.getByRole('option', { name: ownerEmail, exact: true }).click();
    await dialog.getByTestId('approval-networks').click();
    await page.getByRole('option', { name: 'Office', exact: true }).click();
    await page.keyboard.press('Escape');
    await dialog.getByRole('button', { name: 'Approve', exact: true }).click();
    await dialog.waitFor({ state: 'hidden' });
    const map = await call('GET', '/control/v2/map', undefined, pending.device_token);
    assert.deepEqual(map.networks.map(network => network.name), ['Office']);
    const { nodes } = await call('GET', `/orgs/${org.id}/nodes`);
    assert.equal(nodes.find(node => node.id === pending.device_id)?.owner_user_id, owner.id);
});

test('file delivery from node details locks the recipient and hides other drops', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method, headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const org = (await call('GET', '/me')).orgs.find(entry => entry.name === `Acme ${suffix}`);
    const key = await call('POST', `/orgs/${org.id}/join-keys`, { max_uses: 1 });
    const device = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'File host' });
    const secondKey = await call('POST', `/orgs/${org.id}/join-keys`, { max_uses: 1 });
    const other = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: secondKey.key, name: 'Other file host' });
    const headers = { authorization: `Bearer ${token}`, 'content-type': 'text/plain' };
    const orgFiles = `${base}/api/platform/v1/orgs/${org.id}/files`;
    for (const [name, to] of [['organisation.txt', 'org'], ['other.txt', `node:${other.device_id}`]]) {
        const response = await fetch(`${orgFiles}?${new URLSearchParams({ name, to })}`, { method: 'POST', headers, body: name });
        assert.ok(response.ok, `${name} -> ${response.status}`);
    }

    await page.locator('[data-nav=p-nodes]').click();
    await page.reload();
    await page.getByRole('link', { name: 'File host', exact: true }).click();
    const nodePath = `/p/nodes/${device.device_id}`;
    await page.waitForURL(url => url.hash === `#${nodePath}`);
    await page.getByRole('heading', { name: 'File host', exact: true }).waitFor();
    await checkDeviceLayout('node-detail');
    await page.getByRole('link', { name: 'Drop a file', exact: true }).click();
    await page.waitForURL(url => url.hash.split('?')[0] === `#${nodePath}/files`);
    await page.getByTestId('file-device-recipient').getByText(/File host/).waitFor();
    assert.equal(await page.getByTestId('file-target').count(), 0);
    const file = { name: 'device.txt', mimeType: 'text/plain', buffer: Buffer.from('device delivery') };
    await page.getByTestId('file-input').setInputFiles(file);
    await page.getByTestId('file-upload').click();
    const row = page.locator('[data-file="device.txt"]');
    await row.waitFor();
    assert.equal(await page.locator('[data-file]').count(), 1);
    await shot('files');
    const [download] = await Promise.all([page.waitForEvent('download'), row.getByTestId('file-download').click()]);
    assert.equal(download.suggestedFilename(), file.name);
    const saved = (await call('GET', `/orgs/${org.id}/files`)).files.find(entry => entry.name === file.name);
    assert.deepEqual([saved?.target_kind, saved?.target_id, saved?.size], ['node', device.device_id, file.buffer.length]);
    const content = await fetch(`${orgFiles}/${saved.id}`, { headers });
    assert.equal(await content.text(), file.buffer.toString());

    await page.goto(`${base}/#/p/nodes/${other.device_id}/files`);
    await page.getByTestId('file-device-recipient').getByText(/Other file host/).waitFor();
    assert.deepEqual(await page.locator('[data-file]').evaluateAll(rows => rows.map(row => row.getAttribute('data-file'))), ['other.txt']);
    await page.goto(`${base}/#${nodePath}/files?org=unavailable`);
    await page.getByText('This device is unavailable in the current organisation.', { exact: true }).waitFor();
    assert.equal(await page.getByTestId('file-input').count(), 0);
    assert.equal(await page.getByTestId('files').count(), 0);
});

test('the legacy config-server card is offered only by the rust backend', async () => {
    const health = await (await fetch(`${base}/api/platform/v1/health`)).json();
    await page.locator('[data-nav=p-admin]').click();
    await page.locator('[data-testid=scim-save]').waitFor();
    if (health.backend === 'worker') assert.equal(await page.locator('[data-testid=admin-legacy]').count(), 0);
    else await page.locator('[data-testid=legacy-save]').waitFor();
});

test('navigation omits LAN inventory and keeps the existing LAN asset API', async t => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const api = async (path, body, method = body === undefined ? 'GET' : 'POST') => {
        const r = await fetch(`${base}/api/platform/v1${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
        assert.ok(r.ok, `${method} ${path} -> ${r.status}`);
        return r.status === 204 ? null : r.json();
    };
    const org = (await api('/me')).orgs.find(o => o.name === `Acme ${suffix}`);
    const network = (await api(`/orgs/${org.id}/networks`)).networks.find(n => n.name === 'Office');
    const key = await api(`/orgs/${org.id}/join-keys`, { network_ids: [network.id], label: 'LAN inventory' });
    const node = await api('/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'lan-gateway' });
    const assets = `/orgs/${org.id}/lan-assets`;
    const asset = await api(assets, { name: 'Office printer', address: '192.168.10.20', network_id: network.id, gateway_id: node.device_id });
    assert.ok((await api(assets)).assets.some(entry => entry.id === asset.id));
    t.after(async () => {
        await api(`${assets}/${asset.id}`, undefined, 'DELETE');
        assert.ok(!(await api(assets)).assets.some(entry => entry.id === asset.id));
    });

    const requests = [];
    const onRequest = request => {
        if (/\/lan-assets(?:\/|$)/.test(new URL(request.url()).pathname)) requests.push(request.url());
    };
    page.on('request', onRequest);
    t.after(() => page.off('request', onRequest));
    for (const nav of ['p-overview', 'p-networks', 'p-nodes', 'p-terminals', 'p-org']) {
        const link = page.locator(`[data-nav=${nav}]`);
        const href = await link.getAttribute('href');
        await link.click();
        await page.waitForURL(url => url.hash === href);
    }
    assert.equal(await page.locator('[data-nav=p-devices], [data-nav=p-ssh], [data-nav=p-files], [data-nav=p-usage], [data-nav=p-billing]').count(), 0);
    for (const [legacy, current] of [['devices', 'nodes'], ['ssh', 'nodes'], ['files', 'nodes'], [`devices/lan/${asset.id}`, 'networks'], ['usage', 'organization/usage'], ['billing', 'organization/billing']]) {
        await page.goto(`${base}/#/p/${legacy}`);
        await page.waitForURL(url => url.hash === `#/p/${current}`);
    }
    await page.goto(`${base}/#/p/networks/${network.id}`);
    await page.getByRole('heading', { name: /Office/ }).waitFor();
    assert.equal(await page.getByRole('tab', { name: /LAN assets/i }).count(), 0);
    assert.equal(await page.getByText('Office printer', { exact: true }).count(), 0);
    assert.deepEqual(requests, []);
});

test('a user adds a WireGuard terminal and receives a scannable config', async () => {
    const api = async (method, path, body, token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const login = await api('POST', '/auth/login', { identifier: `admin-${suffix}@example.com`, password: 'correct-horse-battery' });
    const { orgs } = await api('GET', '/me', undefined, login.token);
    const org = orgs.find(o => o.name === `Acme ${suffix}`);
    const { networks } = await api('GET', `/orgs/${org.id}/networks`, undefined, login.token);
    const key = await api('POST', `/orgs/${org.id}/join-keys`, { network_ids: networks.map(n => n.id), label: 'wg' }, login.token);
    const node = await api('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'wg-edge', public_key: 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=' });
    await api('POST', '/control/v2/report', { public_addrs: ['udp://198.51.100.7:11010'], wg_port: 51821 }, node.device_token);

    await page.locator('[data-nav=p-terminals]').click();
    await page.locator('[data-testid=terminal-add]').click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=terminal-name]').fill('my-phone');
    await dialog.locator('input[type=password]').fill('correct-horse-battery');
    await dialog.locator('[data-testid=terminal-create]').click();

    const text = page.locator('[data-testid=terminal-config-text]');
    await text.waitFor({ timeout: 8000 });
    const config = await text.innerText();
    assert.match(config, /^\[Interface\]\nPrivateKey = [A-Za-z0-9+/]{43}=\nAddress = 10\.\d+\.\d+\.\d+\/32/);
    assert.match(config, /PublicKey = hSDwCYkwp1R0i33ctD73Wg2\/Og0mOBr066SpjqqbTmo=/);
    assert.match(config, /Endpoint = 198\.51\.100\.7:51821/);
    const qr = page.locator('[data-testid=terminal-qr]');
    await qr.waitFor();
    assert.ok(await qr.evaluate(img => img.complete && img.naturalWidth > 100), 'the QR code is rendered');
    const [download] = await Promise.all([page.waitForEvent('download'), page.locator('[data-testid=terminal-download]').click()]);
    assert.equal(download.suggestedFilename(), 'my-phone.conf');
    await shot('terminal-config');

    await page.getByRole('dialog', { name: 'WireGuard configuration' }).getByRole('button', { name: /close/i }).click();
    await page.locator('tbody').getByText('wg-edge').waitFor();
    await page.getByRole('link', { name: 'my-phone', exact: true }).click();
    const terminalPath = new URL(page.url()).hash.split('?')[0];
    assert.match(terminalPath, /^#\/p\/terminals\/[^/]+$/);
    await page.getByRole('heading', { name: 'my-phone', exact: true }).waitFor();
    await checkDeviceLayout('terminal-detail');
    await page.getByRole('link', { name: 'Drop a file', exact: true }).click();
    await page.waitForURL(url => url.hash.split('?')[0] === `${terminalPath}/files`);
    await page.getByTestId('file-device-recipient').getByText(/my-phone/).waitFor();
    const terminalFile = { name: 'terminal.txt', mimeType: 'text/plain', buffer: Buffer.from('terminal delivery') };
    await page.getByTestId('file-input').setInputFiles(terminalFile);
    await page.getByTestId('file-upload').click();
    await page.locator('[data-file="terminal.txt"]').waitFor();
    const terminalFiles = (await api('GET', `/orgs/${org.id}/files`, undefined, login.token)).files;
    const saved = terminalFiles.find(entry => entry.name === terminalFile.name);
    assert.deepEqual([saved?.target_kind, saved?.target_id], ['terminal', terminalPath.split('/').at(-1)]);
    assert.equal(await page.locator('[data-file]').count(), 1);

    await page.locator('[data-nav=p-nodes]').click();
    await page.locator('tr', { hasText: 'wg-edge' }).locator('[data-testid=edit-node]').click();
    const edit = page.getByRole('dialog');
    await edit.locator('#wg-port input, input#wg-port').first().fill('51900');
    await edit.locator('[data-testid=save-node]').click();
    await edit.waitFor({ state: 'hidden' });
    const updated = await api('GET', `/orgs/${org.id}/nodes`, undefined, login.token);
    assert.equal(updated.nodes.find(n => n.name === 'wg-edge').wg_port, 51900);
});

test('member local SSH requires a separate group grant and a target-free confirmation', async t => {
    const client = await browser.newPage();
    t.after(() => client.close());
    let role = 'admin';
    let grant = false;
    let ready = false;
    const writes = [];
    const node = { id: 'node-1', name: 'Build host', status: 'active', online: true };
    const own = { id: 's1', org_id: 'org', device_id: node.id, user_id: 'me', mode: 'member_local', target: 'localhost', status: 'closed', exit_code: 0 };
    await client.addInitScript(() => {
        localStorage.setItem('ft-locale', 'en');
        localStorage.setItem('ft-platform-token', 'browser-fixture');
    });
    await client.route('**/api/platform/v1/**', async route => {
        const path = new URL(route.request().url()).pathname.split('/v1/')[1];
        const method = route.request().method();
        const json = value => route.fulfill({ json: value });
        if (path === 'me') return json({ user: { id: 'me', display_name: 'Test user' }, orgs: [{ id: 'org', name: 'Org', role }] });
        if (path.endsWith('/nodes')) return json({ nodes: [{ ...node, local_ssh_allowed: grant, local_ssh_ready: ready }] });
        if (path.endsWith('/member-groups')) return json({ groups: [{ id: 'g', name: 'Operators' }], members: [], devices: [{ group_id: 'g', device_id: node.id, local_ssh: Number(grant) }] });
        if (path.endsWith('/member-groups/g/local-ssh/node-1')) {
            writes.push(method);
            grant = method === 'PUT';
            return json({ ok: true });
        }
        if (path.endsWith('/ssh-sessions')) {
            if (method === 'POST') { writes.push(route.request().postDataJSON()); return json(own); }
            return json({ sessions: [own, { ...own, id: 's2', user_id: 'other' }, { ...own, id: 's3', mode: 'manager' }] });
        }
        if (path.endsWith('/ssh-sessions/s1')) return json({ session: own, output: [], input: [] });
        return json({ members: [], invitations: [], networks: [], terminals: [], assets: [] });
    });
    const visit = async path => { await client.goto(`${base}/#/p/${path}`); await client.reload(); };
    await visit('members');
    const toggle = client.getByRole('checkbox', { name: /Allow local SSH/ });
    await toggle.waitFor();
    assert.equal(await toggle.isChecked(), false);
    await toggle.click();
    await client.getByRole('checkbox', { name: /Allow local SSH/, checked: true }).waitFor();
    await toggle.click();
    await client.getByRole('checkbox', { name: /Allow local SSH/, checked: false }).waitFor();
    assert.deepEqual(writes, ['PUT', 'DELETE']);
    role = 'member';
    await visit('nodes/node-1');
    await client.getByRole('heading', { name: node.name }).waitFor();
    const connect = client.getByRole('link', { name: 'Connect to device via SSH' });
    assert.equal(await connect.count(), 0);
    grant = true;
    await client.reload();
    await client.getByRole('heading', { name: node.name }).waitFor();
    assert.equal(await connect.count(), 0);
    ready = true;
    await client.reload();
    await connect.click();
    await client.waitForURL(url => url.hash.split('?')[0] === '#/p/nodes/node-1/ssh');
    const dialog = client.getByRole('dialog');
    await dialog.getByText(/recorded SSH session on Build host/).waitFor();
    assert.equal(await dialog.locator('input, select, textarea').count(), 0);
    assert.equal(await client.getByTestId('ssh-add').count(), 0);
    assert.equal(await client.getByTestId('ssh-row').count(), 1);
    assert.equal(await client.getByTestId('ssh-delete').count(), 0);
    await dialog.getByTestId('ssh-local-create').click();
    await client.getByTestId('ssh-terminal').waitFor();
    assert.deepEqual(writes[2], { mode: 'member_local', device_id: node.id });
});

test('an admin runs a browser SSH session and reads its recording', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.status === 204 ? null : response.json();
    };
    const org = (await call('GET', '/me')).orgs[0].id;
    const network = (await call('GET', `/orgs/${org}/networks`)).networks[0];
    const key = await call('POST', `/orgs/${org}/join-keys`, { label: 'ssh', network_ids: [network.id], max_uses: 1 });
    const node = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'ssh-edge' });
    await fetch(`${base}/api/platform/v1/control/v2/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${node.device_token}` },
        body: '{}',
    });

    await page.goto(`${base}/#/p/nodes/${node.device_id}`);
    await page.getByRole('link', { name: 'New session', exact: true }).click();
    await page.waitForURL(url => url.hash.split('?')[0] === `#/p/nodes/${node.device_id}/ssh`);
    const dialog = page.getByRole('dialog');
    assert.equal(await dialog.getByTestId('ssh-target').inputValue(), 'localhost');
    await dialog.locator('[data-testid=ssh-target]').fill('root@10.126.0.9:2222');
    await dialog.locator('[data-testid=ssh-label]').fill('Patch build host');
    await dialog.locator('[data-testid=ssh-create]').click();

    const terminal = page.locator('[data-testid=ssh-terminal]');
    await terminal.waitFor({ timeout: 8000 });
    const viewer = page.getByRole('dialog').filter({ has: page.locator('[data-testid=ssh-terminal]') });
    const created = (await call('GET', `/orgs/${org}/ssh-sessions`)).sessions.find(session => session.title === 'Patch build host');
    assert.equal(created.target, 'root@10.126.0.9:2222');
    assert.equal(created.status, 'pending');

    // Stand in for the node: append output, then read back what the console typed.
    const nodeCall = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${node.device_token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    await nodeCall('POST', `/control/v2/ssh-sessions/${created.id}/output`, { data: Buffer.from('Welcome to build-01\r\n').toString('base64') });
    await terminal.getByText('Welcome to build-01').waitFor({ timeout: 8000 });

    await page.locator('[data-testid=ssh-input]').fill('uptime');
    await page.locator('[data-testid=ssh-send]').click();
    const polled = await nodeCall('GET', `/control/v2/ssh-sessions/${created.id}/input?after=0`);
    assert.equal(Buffer.from(polled.input[0].data, 'base64').toString(), 'uptime\r');
    assert.equal(polled.status, 'open');
    await shot('ssh-session');

    await nodeCall('POST', `/control/v2/ssh-sessions/${created.id}/output`, { data: Buffer.from('bye\r\n').toString('base64'), final: true, exit_code: 0 });
    await viewer.getByText('Closed').waitFor({ timeout: 8000 });
    assert.match(await terminal.innerText(), /Welcome to build-01[\s\S]*bye/);

    const recorded = await call('GET', `/orgs/${org}/ssh-sessions/${created.id}`);
    assert.equal(recorded.session.status, 'closed');
    assert.equal(recorded.session.exit_code, 0);
    await viewer.getByRole('button', { name: 'Close', exact: true }).click();
    const row = page.locator('tr', { hasText: 'root@10.126.0.9:2222' });
    await row.waitFor();
    await row.locator('[data-testid=ssh-delete]').click();
    await page.locator('.p-confirmdialog').getByRole('button', { name: 'Delete' }).click();
    await row.waitFor({ state: 'detached' });
    await call('DELETE', `/orgs/${org}/nodes/${node.device_id}`);
});

test('an admin queues a node upgrade and the node reports it staged', async () => {
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = async (method, path, body) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.status === 204 ? null : response.json();
    };
    const org = (await call('GET', '/me')).orgs[0].id;
    const network = (await call('GET', `/orgs/${org}/networks`)).networks[0];
    const key = await call('POST', `/orgs/${org}/join-keys`, { label: 'upgrade', network_ids: [network.id], max_uses: 1 });
    const node = await call('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'upgrade-edge' });

    await page.goto(`${base}/#/p/nodes`);
    await page.reload();
    const row = page.locator('tr', { hasText: 'upgrade-edge' });
    await row.waitFor();
    await row.locator('[data-testid=upgrade-node]').click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=upgrade-version]').fill('4.0.0');
    await dialog.locator('[data-testid=upgrade-url]').fill('https://downloads.example.com/easytier-4.0.0.exe');
    await dialog.locator('[data-testid=upgrade-sha256]').fill('ab'.repeat(32));
    await dialog.locator('[data-testid=upgrade-save]').click();
    await dialog.waitFor({ state: 'hidden' });
    const status = row.locator('[data-testid=node-upgrade-status]');
    await status.waitFor();
    assert.match(await status.innerText(), /4\.0\.0 .*Queued/);
    await shot('node-upgrade');

    const map = await (await fetch(`${base}/api/platform/v1/control/v2/map`, { headers: { authorization: `Bearer ${node.device_token}` } })).json();
    assert.deepEqual(map.upgrade, { version: '4.0.0', url: 'https://downloads.example.com/easytier-4.0.0.exe', sha256: 'ab'.repeat(32) });
    const report = await fetch(`${base}/api/platform/v1/control/v2/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${node.device_token}` },
        body: JSON.stringify({ upgrade: { version: '4.0.0', status: 'downloaded', detail: 'staged in the browser test' } }),
    });
    assert.ok(report.ok, `report -> ${report.status}`);

    await page.reload();
    await row.locator('[data-testid=node-upgrade-status]').getByText(/Staged/).waitFor();
    await row.locator('[data-testid=upgrade-cancel]').click();
    await page.locator('.p-confirmdialog').getByRole('button', { name: 'Delete' }).click();
    await row.locator('[data-testid=node-upgrade-status]').waitFor({ state: 'detached' });
    const after = await call('GET', `/orgs/${org}/nodes`);
    assert.equal(after.nodes.find(item => item.id === node.device_id).upgrade, null);
    await call('DELETE', `/orgs/${org}/nodes/${node.device_id}`);
});

test('an admin publishes a service through a node with a port forward', async () => {
    const api = async (method, path, body, token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const login = await api('POST', '/auth/login', { identifier: `admin-${suffix}@example.com`, password: 'correct-horse-battery' });
    const { orgs } = await api('GET', '/me', undefined, login.token);
    const org = orgs.find(o => o.name === `Acme ${suffix}`);
    const { networks } = await api('GET', `/orgs/${org.id}/networks`, undefined, login.token);
    const detail = await api('GET', `/orgs/${org.id}/networks/${networks[0].id}`, undefined, login.token);
    const key = await api('POST', `/orgs/${org.id}/join-keys`, { network_ids: [networks[0].id], label: 'fw' }, login.token);
    const node = await api('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'fw-edge' });
    const target = detail.members.find(member => member.name === 'wg-edge').ip;
    const forwardsSeenByNode = async () => (await api('GET', '/control/v2/map', undefined, node.device_token)).networks.flatMap(entry => entry.forwards ?? []);

    await page.goto(`${base}/#/p/networks`);
    await page.locator('tbody').getByText(networks[0].name).first().click();
    await page.getByRole('tab', { name: 'Port forwards' }).click();
    await page.locator('[data-testid=forward-node]').click();
    await page.getByRole('option', { name: 'fw-edge' }).click();
    await page.getByPlaceholder('Public port').fill('8443');
    await page.getByPlaceholder('Public port').press('Tab');
    await page.getByPlaceholder('Target address').fill(target);
    await page.getByPlaceholder('Target port').fill('443');
    await page.getByPlaceholder('Target port').press('Tab');
    await page.locator('[data-testid=forward-add]').click();
    const row = page.locator('[data-testid=forward-table] tr', { hasText: '8443' });
    await row.waitFor({ timeout: 8000 });
    await row.getByText(`${target}:443`).waitFor();
    await shot('port-forwards');
    assert.deepEqual(await forwardsSeenByNode(), [{ proto: 'tcp', public_port: 8443, target_ip: target, target_port: 443 }]);

    await row.locator('button').click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await page.locator('[data-testid=forward-table]').waitFor({ state: 'detached', timeout: 8000 });
    assert.deepEqual(await forwardsSeenByNode(), []);
});

test('an admin publishes an application and the console grants access to it', async () => {
    const api = async (method, path, body, token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const login = await api('POST', '/auth/login', { identifier: `admin-${suffix}@example.com`, password: 'correct-horse-battery' });
    const { orgs } = await api('GET', '/me', undefined, login.token);
    const org = orgs.find(o => o.name === `Acme ${suffix}`);
    const { networks } = await api('GET', `/orgs/${org.id}/networks`, undefined, login.token);
    const detail = await api('GET', `/orgs/${org.id}/networks/${networks[0].id}`, undefined, login.token);
    const key = await api('POST', `/orgs/${org.id}/join-keys`, { network_ids: [networks[0].id], label: 'gw' }, login.token);
    const node = await api('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'gw-edge' });
    const target = detail.members.find(member => member.name === 'wg-edge').ip;
    // The console only hands a grant to an origin whose host is the app's host,
    // so the published host is the address the console is served from.
    const origin = new URL(base).origin;
    const host = new URL(base).hostname;
    const appsSeenByNode = async () => (await api('GET', '/control/v2/map', undefined, node.device_token)).networks.flatMap(entry => entry.apps ?? []);

    await page.goto(`${base}/#/p/networks`);
    await page.locator('tbody').getByText(networks[0].name).first().click();
    await page.getByRole('tab', { name: 'Published apps' }).click();
    await page.locator('[data-testid=app-node]').click();
    await page.getByRole('option', { name: 'gw-edge' }).click();
    await page.locator('[data-testid=app-host]').fill(host);
    await page.locator('[data-testid=app-target]').fill(target);
    await page.getByPlaceholder('Service port').fill('8080');
    await page.getByPlaceholder('Service port').press('Tab');
    // PrimeVue names an option by its raw value when the template renders the
    // label, so pick it by the visible text.
    await page.locator('[data-testid=app-require]').click();
    await page.locator('.p-select-option', { hasText: 'Organisation members' }).click();
    await page.locator('[data-testid=app-add]').click();
    const row = page.locator('[data-testid=app-table] tr', { hasText: host });
    await row.waitFor({ timeout: 8000 });
    await row.getByText(`http://${target}:8080`).waitFor();
    await shot('published-apps');
    const published = await appsSeenByNode();
    assert.equal(published.length, 1);
    assert.equal(published[0].host, host);
    assert.equal(published[0].policy.require, 'org');

    // Temporary access for one email, granted and revoked from the console.
    await row.getByRole('button', { name: 'Temporary access' }).click();
    await page.locator('[data-testid=grant-email]').fill(`outsider-${suffix}@example.com`);
    await page.locator('[data-testid=grant-hours]').fill('2');
    await page.locator('[data-testid=grant-add]').click();
    const grantRow = page.locator('[data-testid=grant-table] tr', { hasText: `outsider-${suffix}@example.com` });
    await grantRow.waitFor({ timeout: 8000 });
    await shot('app-grants');
    const granted = await appsSeenByNode();
    assert.deepEqual(granted[0].policy.grants.map(grant => grant.email), [`outsider-${suffix}@example.com`]);
    await grantRow.locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await page.locator('[data-testid=grant-table]').waitFor({ state: 'detached', timeout: 8000 });
    await page.locator('[data-testid=grants-dialog]').getByRole('button', { name: 'Close' }).click();
    await page.locator('[data-testid=grants-dialog]').waitFor({ state: 'hidden', timeout: 8000 });

    // A signed-in outsider may not receive a grant; the owner may.
    const outsider = await api('POST', '/auth/register', { email: `outsider-${suffix}@example.com`, password: 'correct-horse-battery' });
    const denied = await fetch(`${base}/api/platform/v1/gateway/grant`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${outsider.token}` },
        body: JSON.stringify({ host }),
    });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error.code, 'access_denied');

    // The console turns a sign-in into a grant bound to the application's host.
    const callback = /__fasttier\/callback/;
    await page.route(callback, route => route.fulfill({ status: 200, contentType: 'text/html', body: '<p id="granted">signed in</p>' }));
    await page.goto(`${base}/#/p/gateway?host=${host}&origin=${encodeURIComponent(origin)}&next=%2Fwiki`);
    await page.locator('#granted').waitFor({ timeout: 8000 });
    const redirected = new URL(page.url());
    assert.equal(redirected.origin, origin);
    assert.equal(redirected.pathname, '/__fasttier/callback');
    assert.equal(redirected.searchParams.get('next'), '/wiki');
    const claims = JSON.parse(Buffer.from(redirected.searchParams.get('token').split('.')[1], 'base64url'));
    assert.equal(claims.aud, host);
    assert.equal(claims.sub, login.user.id);

    // An origin that does not belong to the host is refused.
    await page.unroute(callback);
    await page.goto(`${base}/#/p/gateway?host=${host}&origin=${encodeURIComponent('http://evil.test')}&next=%2Fwiki`);
    await page.getByText('This sign-in link is incomplete').waitFor();

    await page.goto(`${base}/#/p/networks`);
    await page.locator('tbody').getByText(networks[0].name).first().click();
    await page.getByRole('tab', { name: 'Published apps' }).click();
    await page.locator('[data-testid=app-table] tr', { hasText: host }).locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await page.locator('[data-testid=app-table]').waitFor({ state: 'detached', timeout: 8000 });
    assert.deepEqual(await appsSeenByNode(), []);
});

test('an admin wakes a machine through the plugins tab', async () => {
    const api = async (method, path, body, token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const login = await api('POST', '/auth/login', { identifier: `admin-${suffix}@example.com`, password: 'correct-horse-battery' });
    const { orgs } = await api('GET', '/me', undefined, login.token);
    const org = orgs.find(o => o.name === `Acme ${suffix}`);
    const { networks } = await api('GET', `/orgs/${org.id}/networks`, undefined, login.token);
    const key = await api('POST', `/orgs/${org.id}/join-keys`, { network_ids: [networks[0].id], label: 'wol' }, login.token);
    const node = await api('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'wol-edge' });
    const pendingJobs = async () => (await api('GET', '/control/v2/map', undefined, node.device_token)).networks.flatMap(entry => entry.jobs ?? []);

    await page.goto(`${base}/#/p/nodes/${node.device_id}`);
    await page.getByRole('link', { name: 'Plugins', exact: true }).click();
    await page.getByTestId('plugin-node').getByText('wol-edge', { exact: true }).waitFor();
    await page.locator('[data-testid=plugin-name]').fill('desk-pc');
    await page.locator('[data-testid=plugin-mac]').fill('AA-BB-CC-DD-EE-01');
    await page.locator('[data-testid=plugin-add]').click();
    const row = page.locator('[data-testid=plugin-table] tr', { hasText: 'desk-pc' });
    await row.waitFor({ timeout: 8000 });
    await row.getByText('aabbccddee01').waitFor();
    await shot('plugins');

    await row.locator('[data-testid=plugin-wake]').click();
    await page.getByText('Magic packet queued for desk-pc.').first().waitFor();
    let jobs = [];
    for (let i = 0; i < 40 && jobs.length === 0; i++) {
        jobs = await pendingJobs();
        if (jobs.length === 0) await page.waitForTimeout(100);
    }
    assert.deepEqual(jobs.map(job => [job.kind, job.action, job.config.mac]), [['wol', 'wake', 'aabbccddee01']]);

    await page.locator('[data-testid=plugin-kind]').click();
    await page.getByRole('option', { name: 'Printer sharing' }).click();
    await page.locator('[data-testid=plugin-name]').fill('office-printer');
    await page.locator('[data-testid=plugin-host]').fill('printer.lan');
    await page.locator('[data-testid=plugin-protocol]').click();
    await page.getByRole('option', { name: 'IPP 631' }).click();
    await page.locator('[data-testid=plugin-add]').click();
    const printerRow = page.locator('[data-testid=plugin-table] tr', { hasText: 'office-printer' });
    await printerRow.waitFor({ timeout: 8000 });
    await printerRow.getByText('printer.lan:631').waitFor();
    await printerRow.getByText('office-printer._ipp._tcp.local.').waitFor();

    await printerRow.locator('[data-testid=plugin-check]').click();
    await page.getByText('Check queued for office-printer.').first().waitFor();
    let printerJobs = [];
    for (let i = 0; i < 40 && printerJobs.length === 0; i++) {
        printerJobs = (await pendingJobs()).filter(job => job.kind === 'printer');
        if (printerJobs.length === 0) await page.waitForTimeout(100);
    }
    assert.deepEqual(printerJobs.map(job => [job.action, job.config.host, job.config.port]), [['check', 'printer.lan', 631]]);

    await page.locator('[data-testid=plugin-kind]').click();
    await page.getByRole('option', { name: 'Remote desktop' }).click();
    await page.locator('[data-testid=plugin-name]').fill('workshop-pc');
    await page.locator('[data-testid=plugin-host]').fill('192.168.1.30');
    await page.locator('[data-testid=plugin-add]').click();
    const desktopRow = page.locator('[data-testid=plugin-table] tr', { hasText: 'workshop-pc' });
    await desktopRow.waitFor({ timeout: 8000 });
    await desktopRow.getByText('192.168.1.30:3389').waitFor();
    assert.equal(await desktopRow.locator('[data-testid=plugin-open]').getAttribute('href'), 'rdp://192.168.1.30:3389');

    await desktopRow.locator('[data-testid=plugin-check]').click();
    await page.getByText('Check queued for workshop-pc.').first().waitFor();
    let desktopJobs = [];
    for (let i = 0; i < 40 && desktopJobs.length === 0; i++) {
        desktopJobs = (await pendingJobs()).filter(job => job.kind === 'desktop');
        if (desktopJobs.length === 0) await page.waitForTimeout(100);
    }
    assert.deepEqual(desktopJobs.map(job => [job.action, job.config.protocol, job.config.port]), [['check', 'rdp', 3389]]);

    await page.locator('[data-testid=plugin-kind]').click();
    await page.getByRole('option', { name: 'USB device' }).click();
    await page.locator('[data-testid=plugin-name]').fill('usb-stick');
    await page.locator('[data-testid=plugin-busid]').fill('1-1.2');
    await page.locator('[data-testid=plugin-add]').click();
    const usbRow = page.locator('[data-testid=plugin-table] tr', { hasText: 'usb-stick' });
    await usbRow.waitFor({ timeout: 8000 });
    await usbRow.getByText('1-1.2').waitFor();
    await shot('plugins');

    await usbRow.locator('[data-testid=plugin-share]').click();
    await page.getByText('Sharing usb-stick is queued.').first().waitFor();
    let usbJobs = [];
    for (let i = 0; i < 40 && usbJobs.length === 0; i++) {
        usbJobs = (await pendingJobs()).filter(job => job.kind === 'usb');
        if (usbJobs.length === 0) await page.waitForTimeout(100);
    }
    assert.deepEqual(usbJobs.map(job => [job.action, job.config.busid]), [['share', '1-1.2']]);

    await usbRow.locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await usbRow.waitFor({ state: 'detached', timeout: 8000 });

    await desktopRow.locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await desktopRow.waitFor({ state: 'detached', timeout: 8000 });

    await printerRow.locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await printerRow.waitFor({ state: 'detached', timeout: 8000 });

    await row.locator('button').last().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await page.locator('[data-testid=plugin-table]').waitFor({ state: 'detached', timeout: 8000 });
});

test('an admin sets a key lifetime and rotates a node key from the console', async () => {
    const api = async (method, path, body, token) => {
        const response = await fetch(`${base}/api/platform/v1${path}`, {
            method,
            headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        assert.ok(response.ok, `${method} ${path} -> ${response.status}`);
        return response.json();
    };
    const login = await api('POST', '/auth/login', { identifier: `admin-${suffix}@example.com`, password: 'correct-horse-battery' });
    const { orgs } = await api('GET', '/me', undefined, login.token);
    const org = orgs.find(o => o.name === `Acme ${suffix}`);
    await api('PATCH', `/orgs/${org.id}`, { device_key_days: 30 }, login.token);
    const key = await api('POST', `/orgs/${org.id}/join-keys`, { label: 'keys' }, login.token);
    const node = await api('POST', '/control/v2/enroll', { kind: 'node', method: 'join_key', join_key: key.key, name: 'key-edge' });
    assert.ok(node.key_expires_at > Date.now() / 1000 + 29 * 86_400, String(node.key_expires_at));

    await page.locator('[data-nav=p-nodes]').click();
    const row = page.locator('tbody tr', { hasText: 'key-edge' });
    await row.waitFor({ timeout: 8000 });
    await shot('device-keys');
    await row.locator('[data-testid=rotate-node]').click();
    await page.locator('[data-testid=rotate-confirm]').click();
    const token = page.locator('[data-testid=rotated-token]');
    await token.waitFor({ timeout: 8000 });
    const fresh = await token.inputValue();
    assert.match(fresh, /^ftd_/);
    await page.keyboard.press('Escape');

    const oldMap = await fetch(`${base}/api/platform/v1/control/v2/map`, { headers: { authorization: `Bearer ${node.device_token}` } });
    assert.equal(oldMap.status, 401, 'the retired token stops working');
    const newMap = await fetch(`${base}/api/platform/v1/control/v2/map`, { headers: { authorization: `Bearer ${fresh}` } });
    assert.equal(newMap.status, 200);

    const report = health => fetch(`${base}/api/platform/v1/control/v2/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${fresh}` },
        body: JSON.stringify({ health }),
    });
    assert.equal((await report({ disk_encrypted: false, firewall: true })).status, 200);
    await page.getByRole('button', { name: 'Refresh' }).first().click();
    await row.getByText('Disk not encrypted').waitFor({ timeout: 8000 });
    await shot('device-health');
    assert.equal((await report({ disk_encrypted: true, firewall: true })).status, 200);
    await page.getByRole('button', { name: 'Refresh' }).first().click();
    await row.getByText('Disk not encrypted').waitFor({ state: 'detached', timeout: 8000 });

    await api('PATCH', `/orgs/${org.id}`, { device_key_days: 0 }, login.token);
    await api('DELETE', `/orgs/${org.id}/nodes/${node.device_id}`, undefined, login.token);
});

test('an admin registers a webhook and verifies a signed test delivery', async () => {
    const received = [];
    const receiver = createServer((request, response) => {
        let body = '';
        request.on('data', chunk => { body += chunk; });
        request.on('end', () => {
            received.push({
                event: request.headers['x-fasttier-event'],
                timestamp: request.headers['x-fasttier-timestamp'],
                signature: request.headers['x-fasttier-signature'],
                body,
            });
            response.writeHead(204).end();
        });
    });
    await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
    const endpoint = `http://127.0.0.1:${receiver.address().port}/hook`;
    try {
        await page.locator('[data-nav=p-webhooks]').click();
        await page.locator('[data-testid=webhook-add]').click();
        const dialog = page.getByRole('dialog');
        await dialog.locator('[data-testid=webhook-url]').fill(endpoint);
        for (const event of ['member.joined', 'node.enrolled', 'terminal.enrolled', 'app.grant', 'payment.paid']) {
            await dialog.locator(`[data-testid="webhook-event-${event}"]`).uncheck();
        }
        await dialog.locator('[data-testid=webhook-create]').click();

        const secretDialog = page.getByRole('dialog').filter({ has: page.locator('[data-testid=webhook-secret]') });
        const secret = await secretDialog.locator('[data-testid=webhook-secret]').inputValue();
        assert.match(secret, /^whsec_/);
        await secretDialog.getByRole('button', { name: 'Close' }).last().click();
        await secretDialog.waitFor({ state: 'hidden' });

        const row = page.locator('[data-testid=webhook-table] tr', { hasText: endpoint });
        await row.waitFor({ timeout: 8000 });
        assert.match(await row.innerText(), /plugin\.run/);
        await shot('webhooks');

        await row.locator('[data-testid=webhook-test]').click();
        for (let i = 0; i < 40 && received.length === 0; i++) {
            if (received.length === 0) await page.waitForTimeout(100);
        }
        assert.equal(received.length, 1);
        const [hit] = received;
        assert.equal(hit.event, 'test');
        const expected = `sha256=${createHmac('sha256', secret).update(`${hit.timestamp}.${hit.body}`).digest('hex')}`;
        assert.equal(hit.signature, expected);
        assert.equal(JSON.parse(hit.body).event, 'test');

        await row.locator('[data-testid=webhook-deliveries]').click();
        const deliveries = page.getByRole('dialog').filter({ has: page.locator('[data-testid=webhook-delivery-table]') });
        const deliveryRow = deliveries.locator('[data-testid=webhook-delivery-table] tr', { hasText: 'test' });
        await deliveryRow.waitFor({ timeout: 8000 });
        assert.match(await deliveryRow.innerText(), /ok/);
        await deliveries.getByRole('button', { name: 'Close' }).click();
        await deliveries.waitFor({ state: 'hidden' });

        await row.locator('[data-testid=webhook-delete]').click();
        await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
        await page.locator('[data-testid=webhook-table]').waitFor({ state: 'detached', timeout: 8000 });
        await page.getByText('No webhook yet.').waitFor();
    } finally {
        receiver.close();
    }
});

test('an admin turns on two-factor authentication and signs in with a code', async () => {
    const base32 = (text) => {
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let bits = 0;
        let value = 0;
        const out = [];
        for (const character of text.replace(/=+$/, '')) {
            value = (value << 5) | alphabet.indexOf(character.toUpperCase());
            bits += 5;
            if (bits >= 8) { bits -= 8; out.push((value >>> bits) & 0xff); }
        }
        return Buffer.from(out);
    };
    const code = (secret) => {
        const message = Buffer.alloc(8);
        message.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
        const digest = createHmac('sha1', base32(secret)).update(message).digest();
        const offset = digest[19] & 0x0f;
        const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
        return String(binary % 1_000_000).padStart(6, '0');
    };
    const me = async () => {
        const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
        const response = await fetch(`${base}/api/platform/v1/me`, { headers: { authorization: `Bearer ${token}` } });
        return (await response.json()).user;
    };

    await page.goto(`${base}/#/p`);
    await page.locator('.ft-avatar').click();
    await page.getByRole('menuitem', { name: 'Two-factor authentication' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=totp-start]').click();
    const secret = await dialog.locator('[data-testid=totp-secret]').inputValue();
    assert.equal(base32(secret).length, 20);
    await dialog.locator('[data-testid=totp-code]').fill(code(secret));
    await dialog.locator('[data-testid=totp-enable]').click();
    await dialog.waitFor({ state: 'detached', timeout: 8000 });
    assert.equal((await me()).totp_enabled, true);
    await shot('two-factor');

    // The next sign-in asks for a code.
    await page.locator('.ft-avatar').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.waitForURL(/#\/p\/login/);
    await page.locator('input[autocomplete=username]').fill(`admin-${suffix}@example.com`);
    await page.locator('input[type=password]').fill('correct-horse-battery');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.locator('[data-testid=login-totp]').waitFor({ timeout: 8000 });
    await page.locator('[data-testid=login-totp]').fill(code(secret));
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.waitForURL(/#\/p$/, { timeout: 10000 });

    // Turning it off asks for the password.
    await page.locator('.ft-avatar').click();
    await page.getByRole('menuitem', { name: 'Two-factor authentication' }).click();
    await dialog.locator('[data-testid=totp-password]').fill('correct-horse-battery');
    await dialog.locator('[data-testid=totp-disable]').click();
    await dialog.waitFor({ state: 'detached', timeout: 8000 });
    assert.equal((await me()).totp_enabled, false);
});

test('an admin issues an API token and revokes it', async () => {
    await page.goto(`${base}/#/p`);
    await page.locator('.ft-avatar').click();
    await page.getByRole('menuitem', { name: 'API tokens' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('[data-testid=token-name]').fill('ci');
    await dialog.locator('[data-testid=token-create]').click();
    const value = await dialog.locator('[data-testid=token-value]').inputValue();
    assert.ok(value.startsWith('fta_'), value);
    const me = await fetch(`${base}/api/platform/v1/me`, { headers: { authorization: `Bearer ${value}` } });
    assert.equal(me.status, 200);

    const row = dialog.locator('[data-testid=token-table] tr', { hasText: 'ci' });
    await row.waitFor({ timeout: 8000 });
    await row.locator('button').click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await dialog.locator('[data-testid=token-table]').waitFor({ state: 'detached', timeout: 8000 });
    const revoked = await fetch(`${base}/api/platform/v1/me`, { headers: { authorization: `Bearer ${value}` } });
    assert.equal(revoked.status, 401);
    await page.keyboard.press('Escape');
});

test('a user recovers a forgotten password from the console', async () => {
    const email = `recover-${suffix}@example.com`;
    const registered = await fetch(`${base}/api/platform/v1/auth/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password: 'forgotten-password-1' }),
    });
    assert.equal(registered.status, 201);

    const guest = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    try {
        await guest.addInitScript(() => { try { localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
        await guest.goto(`${base}/#/p/login`);
        await guest.locator('[data-testid=forgot-link]').click();
        await guest.locator('[data-testid=forgot-email]').fill(email);
        await guest.locator('[data-testid=forgot-send]').click();
        await guest.locator('[data-testid=reset-code]').waitFor({ timeout: 8000 });

        const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
        const mail = await page.evaluate(async (bearer) => {
            const response = await fetch('/api/platform/v1/admin/mail', { headers: { authorization: `Bearer ${bearer}` } });
            return response.json();
        }, token);
        const body = mail.messages.find(message => message.to === email)?.body;
        assert.ok(body, JSON.stringify(mail.messages.map(message => message.to)));
        const code = body.match(/\b\d{6}\b/)?.[0];
        assert.ok(code, body);

        await guest.locator('[data-testid=reset-code]').fill(code);
        await guest.locator('[data-testid=reset-password] input').fill('recovered-password-1');
        await guest.locator('[data-testid=reset-submit]').click();
        await guest.locator('input[autocomplete=username]').fill(email);
        await guest.locator('input[type=password]').fill('recovered-password-1');
        await guest.getByRole('button', { name: 'Sign in' }).click();
        await guest.waitForURL(/#\/p$/, { timeout: 10000 });
        if (screenshotDir) await guest.screenshot({ path: `${screenshotDir}/password-recovery.png` });

        // The super admin sees the mailed code in the outbox.
        await page.goto(`${base}/#/p/admin`);
        await page.locator('[data-testid=mail-outbox] tr', { hasText: email }).waitFor({ timeout: 8000 });
        await page.locator('[data-testid=mail-provider]').waitFor();
        await page.locator('[data-testid=mail-outbox]').scrollIntoViewIfNeeded();
        await page.waitForTimeout(300);
        await shot('admin-mail');

        // The old password and the used code are both spent.
        const replay = await fetch(`${base}/api/platform/v1/auth/password/reset`, {
            method: 'POST', headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ email, code, password: 'another-password-1' }),
        });
        assert.equal(replay.status, 400);
    } finally { await guest.close(); }
});

test('an invited user joins through the emailed deep link', async () => {
    const email = `invitee-${suffix}@example.com`;
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const call = (path, init) => fetch(`${base}/api/platform/v1${path}`, {
        ...init,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, ...(init?.headers ?? {}) },
    });
    const org = (await (await call('/me')).json()).orgs[0];
    const created = await call(`/orgs/${org.id}/invitations`, { method: 'POST', body: JSON.stringify({ kind: 'email', target: email }) });
    assert.equal(created.status, 201);
    const invite = await created.json();
    const registered = await fetch(`${base}/api/platform/v1/auth/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password: 'invited-password-1' }),
    });
    assert.equal(registered.status, 201);

    const guest = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    try {
        await guest.addInitScript(() => { try { localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
        await guest.goto(`${base}/#/p/join/${invite.code}`);
        await guest.waitForURL(/#\/p\/login/);
        await guest.locator('input[autocomplete=username]').fill(email);
        await guest.locator('input[type=password]').fill('invited-password-1');
        await guest.getByRole('button', { name: 'Sign in', exact: true }).click();
        await guest.waitForURL(/#\/p$/, { timeout: 15000 });
        await guest.locator('[data-testid=org-switch]').getByText(org.name).waitFor({ timeout: 8000 });
        if (screenshotDir) await guest.screenshot({ path: `${screenshotDir}/join-deep-link.png` });
    } finally { await guest.close(); }
});

test('a user signs in through OpenID Connect', async () => {
    const email = `sso-${suffix}@example.com`;
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const codes = new Map();
    let idpUrl = '';
    const idp = createServer(async (request, response) => {
        const url = new URL(request.url, 'http://127.0.0.1');
        const send = (status, data, headers = {}) => {
            response.writeHead(status, { 'content-type': 'application/json', ...headers });
            response.end(JSON.stringify(data));
        };
        if (url.pathname === '/.well-known/openid-configuration') {
            return send(200, {
                issuer: idpUrl,
                authorization_endpoint: `${idpUrl}/authorize`,
                token_endpoint: `${idpUrl}/token`,
                jwks_uri: `${idpUrl}/jwks`,
            });
        }
        if (url.pathname === '/jwks') return send(200, { keys: [{ ...jwk, kid: 'test-key', alg: 'RS256', use: 'sig' }] });
        if (url.pathname === '/authorize') {
            const code = randomBytes(8).toString('hex');
            codes.set(code, { nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge') });
            const location = `${url.searchParams.get('redirect_uri')}?code=${code}&state=${url.searchParams.get('state')}`;
            return send(302, {}, { location });
        }
        if (url.pathname === '/token') {
            let body = '';
            for await (const chunk of request) body += chunk;
            const params = new URLSearchParams(body);
            const entry = codes.get(params.get('code'));
            codes.delete(params.get('code'));
            if (!entry) return send(400, { error: 'invalid_grant' });
            const challenge = createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url');
            if (challenge !== entry.challenge) return send(400, { error: 'invalid_grant' });
            const seconds = Math.floor(Date.now() / 1000);
            const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'test-key' })).toString('base64url');
            const payload = Buffer.from(JSON.stringify({
                iss: idpUrl, aud: 'fasttier-test', sub: `sso-${suffix}`, email, email_verified: true,
                nonce: entry.nonce, iat: seconds, exp: seconds + 300,
            })).toString('base64url');
            const signature = sign('sha256', Buffer.from(`${header}.${payload}`), pair.privateKey).toString('base64url');
            return send(200, { access_token: 'test', token_type: 'Bearer', id_token: `${header}.${payload}.${signature}` });
        }
        send(404, { error: 'not_found' });
    });
    await new Promise(resolve => idp.listen(0, '127.0.0.1', resolve));
    idpUrl = `http://127.0.0.1:${idp.address().port}`;

    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const save = (key, value) => fetch(`${base}/api/platform/v1/admin/settings`, {
        method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ key, value }),
    });

    const guest = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    try {
        for (const [key, value] of [
            ['public_url', base], ['oidc_issuer', idpUrl], ['oidc_client_id', 'fasttier-test'], ['oidc_client_secret', 'test-secret'],
        ]) {
            assert.equal((await save(key, value)).status, 200, key);
        }
        await guest.addInitScript(() => { try { localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
        await guest.goto(`${base}/#/p/login`);
        await guest.locator('[data-testid=oidc-login]').waitFor({ timeout: 8000 });
        await guest.locator('[data-testid=oidc-login]').click();
        await guest.waitForURL(/#\/p$/, { timeout: 20000 });
        const me = await guest.evaluate(async () => {
            const response = await fetch('/api/platform/v1/me', {
                headers: { authorization: `Bearer ${localStorage.getItem('ft-platform-token')}` },
            });
            return response.json();
        });
        assert.equal(me.user.email, email);
        await guest.locator('[data-testid=org-switch]').waitFor();
        if (screenshotDir) await guest.screenshot({ path: `${screenshotDir}/single-sign-on.png` });
    } finally {
        await guest.close();
        idp.close();
    }
});

test('a configured captcha guards the sign-in form', async () => {
    const email = `captcha-${suffix}@example.com`;
    const registered = await fetch(`${base}/api/platform/v1/auth/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password: 'captcha-password-1' }),
    });
    assert.equal(registered.status, 201);

    const mock = createServer((request, response) => {
        if (request.url.startsWith('/script.js')) {
            response.writeHead(200, { 'content-type': 'application/javascript' });
            response.end(`window.turnstile = { render: function (element, options) {
                element.innerHTML = '<button type="button" data-testid="captcha-mock">Verify</button>';
                element.querySelector('button').onclick = function () { options.callback('good-token'); };
                return 1;
            }, reset: function () {} };`);
            return;
        }
        if (request.url.startsWith('/siteverify')) {
            let body = '';
            request.on('data', chunk => { body += chunk; });
            request.on('end', () => {
                response.writeHead(200, { 'content-type': 'application/json' });
                response.end(JSON.stringify({ success: new URLSearchParams(body).get('response') === 'good-token' }));
            });
            return;
        }
        response.writeHead(404).end();
    });
    await new Promise(resolve => mock.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${mock.address().port}`;

    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const save = (key, value) => fetch(`${base}/api/platform/v1/admin/settings`, {
        method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ key, value }),
    });

    const guest = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    try {
        for (const [key, value] of [
            ['captcha_provider', 'turnstile'],
            ['turnstile_site_key', 'test-site'],
            ['turnstile_secret', 'test-secret'],
            ['turnstile_verify_url', `${origin}/siteverify`],
            ['turnstile_script_url', `${origin}/script.js`],
        ]) {
            assert.equal((await save(key, value)).status, 200, key);
        }
        await guest.addInitScript(() => { try { localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
        await guest.goto(`${base}/#/p/login`);
        await guest.locator('[data-testid=captcha-mock]').waitFor({ timeout: 8000 });
        assert.equal(await guest.getByRole('button', { name: 'Sign in' }).isDisabled(), true);
        await guest.locator('[data-testid=captcha-mock]').click();
        await guest.locator('input[autocomplete=username]').fill(email);
        await guest.locator('input[type=password]').fill('captcha-password-1');
        await guest.getByRole('button', { name: 'Sign in' }).click();
        await guest.waitForURL(/#\/p$/, { timeout: 10000 });
        if (screenshotDir) await guest.screenshot({ path: `${screenshotDir}/captcha.png` });
    } finally {
        await save('captcha_provider', 'off');
        await guest.close();
        mock.close();
    }
});

test('a user registers a passkey and signs in with it', async () => {
    // WebAuthn refuses an IP address as the relying party ID, so this page runs
    // on the `localhost` alias of the same Vite server.
    const url = new URL(base);
    const passkeyBase = `${url.protocol}//localhost${url.port ? `:${url.port}` : ''}`;
    const token = await page.evaluate(() => localStorage.getItem('ft-platform-token'));
    const save = async (key, value) => {
        const response = await fetch(`${base}/api/platform/v1/admin/settings`, {
            method: 'PUT', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: JSON.stringify({ key, value }),
        });
        assert.equal(response.status, 200, `${key} -> ${response.status}`);
    };
    await save('passkey_rp_id', 'localhost');
    await save('passkey_origin', passkeyBase);

    const guest = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    try {
        const cdp = await guest.context().newCDPSession(guest);
        await cdp.send('WebAuthn.enable');
        await cdp.send('WebAuthn.addVirtualAuthenticator', {
            options: {
                protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
                hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
            },
        });
        await guest.addInitScript(() => { try { localStorage.setItem('ft-locale', 'en'); } catch { /* opaque origin */ } });
        await guest.goto(`${passkeyBase}/#/p/login`);
        await guest.locator('input[autocomplete=username]').fill(`admin-${suffix}@example.com`);
        await guest.locator('input[type=password]').fill('correct-horse-battery');
        await guest.getByRole('button', { name: 'Sign in', exact: true }).click();
        await guest.waitForURL(/#\/p$/, { timeout: 15000 });

        await guest.locator('.ft-avatar').click();
        await guest.getByRole('menuitem', { name: 'Passkeys' }).click();
        const dialog = guest.getByRole('dialog');
        await dialog.locator('[data-testid=passkey-name]').fill('Test key');
        await dialog.locator('[data-testid=passkey-add]').click();
        await dialog.locator('[data-testid=passkey-table]').getByText('Test key').waitFor({ timeout: 20000 });
        if (screenshotDir) await guest.screenshot({ path: `${screenshotDir}/passkeys.png` });

        await guest.keyboard.press('Escape');
        await guest.locator('.ft-avatar').click();
        await guest.getByRole('menuitem', { name: 'Sign out' }).click();
        await guest.waitForURL(/#\/p\/login/);
        await guest.locator('[data-testid=passkey-login]').waitFor({ timeout: 10000 });
        await guest.locator('[data-testid=passkey-login]').click();
        await guest.waitForURL(/#\/p$/, { timeout: 20000 });
        await cdp.detach();
    } finally {
        await guest.close();
    }
});

test('the platform admin suspends a user from the directory', async () => {
    const email = `suspend-${suffix}@example.com`;
    const created = await fetch(`${base}/api/platform/v1/auth/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password: 'suspend-password-1' }),
    });
    assert.equal(created.status, 201);

    await page.goto(`${base}/#/p`);
    await page.goto(`${base}/#/p/admin`);
    const orgs = page.locator('[data-testid=admin-orgs]');
    await orgs.getByText(`Acme ${suffix}`).waitFor({ timeout: 10000 });
    await page.locator('[data-testid=admin-orders] tbody tr').first().waitFor({ timeout: 10000 });
    const users = page.locator('[data-testid=admin-users]');
    const row = users.locator('tr', { hasText: email });
    await row.waitFor({ timeout: 10000 });
    await row.locator('[data-testid=toggle-user]').click();
    await row.getByText('Disabled').waitFor({ timeout: 10000 });
    if (screenshotDir) await page.screenshot({ path: `${screenshotDir}/admin-directory.png` });

    const blocked = await fetch(`${base}/api/platform/v1/auth/login`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ identifier: email, password: 'suspend-password-1' }),
    });
    assert.equal(blocked.status, 401);

    await row.locator('[data-testid=toggle-user]').click();
    await row.getByText('Active').waitFor({ timeout: 10000 });
    const allowed = await fetch(`${base}/api/platform/v1/auth/login`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ identifier: email, password: 'suspend-password-1' }),
    });
    assert.equal(allowed.status, 200);
});

test('collapsing the sidebar keeps two-character labels', async () => {
    await page.goto(`${base}/#/p`);
    await page.locator('[data-nav=collapse]').click();
    const sidebarWidth = () => page.locator('.ft-sidebar').evaluate(el => el.getBoundingClientRect().width);
    await page.waitForFunction(() => document.querySelector('.ft-sidebar').getBoundingClientRect().width < 100);
    await page.locator('.ft-nav-short').first().waitFor({ state: 'visible' });
    await shot('sidebar-collapsed');
    try {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.getByRole('button', { name: 'Menu', exact: true }).click();
        await page.locator('[data-nav=p-nodes] .ft-nav-label').waitFor({ state: 'visible' });
        await page.locator('[data-nav=p-nodes] .ft-nav-short').waitFor({ state: 'hidden' });
        await shot('sidebar-mobile');
        await page.getByRole('complementary', { name: 'Primary' }).getByRole('button', { name: 'Close', exact: true }).click();
    } finally {
        await page.setViewportSize({ width: 1440, height: 900 });
    }
    await page.locator('[data-nav=collapse]').click();
    await page.waitForFunction(() => document.querySelector('.ft-sidebar').getBoundingClientRect().width > 200);
    assert.ok(await sidebarWidth() > 200);
});

test('appearance opens from the login page on a narrow viewport', async () => {
    const guest = await browser.newPage({ viewport: { width: 390, height: 844 } });
    try {
        await guest.goto(`${base}/#/p/login`);
        const trigger = guest.getByTestId('appearance-open');
        await trigger.click();
        const panel = guest.locator('.ft-appearance-panel:not(.ft-language-panel)');
        const box = await panel.boundingBox();
        assert.ok(box && box.x >= 0 && box.x + box.width <= 390);
        await panel.locator('[data-preset=glass]').click();
        await guest.waitForFunction(() => document.documentElement.dataset.ftTheme === 'glass');
        await panel.getByTestId('appearance-font').selectOption('mono');
        await guest.waitForFunction(() => document.documentElement.dataset.ftFont === 'mono');
        await guest.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
        assert.equal(await trigger.evaluate(el => document.activeElement === el), true);
        const languageTrigger = guest.getByTestId('language-open');
        await languageTrigger.click();
        const languagePanel = guest.locator('.ft-language-panel');
        await languagePanel.getByRole('button', { name: '简体中文' }).click();
        await languagePanel.waitFor({ state: 'hidden' });
        await guest.waitForFunction(() => localStorage.getItem('ft-locale') === 'zh');
    } finally {
        await guest.close();
    }
});

for (const dark of [false, true]) {
    for (const preset of presets) {
        test(`renders the ${preset} theme in ${dark ? 'dark' : 'light'} mode`, async () => {
            await page.goto(`${base}/#/p`);
            await page.evaluate(([name, mode]) => localStorage.setItem('ft-appearance', JSON.stringify({ preset: name, mode, rounded: true, transparent: false })), [preset, dark ? 'dark' : 'light']);
            await page.reload();
            await page.locator('.ft-app').waitFor();
            const state = await page.evaluate(() => ({
                theme: document.documentElement.dataset.ftTheme,
                dark: document.documentElement.classList.contains('app-dark'),
                primary: getComputedStyle(document.documentElement).getPropertyValue('--ft-primary').trim(),
            }));
            assert.equal(state.theme, preset);
            assert.equal(state.dark, dark);
            assert.match(state.primary, /^#[0-9a-f]{6}$/i);
            await shot(`${preset}-${dark ? 'dark' : 'light'}`);
        });
    }
}

test('Chinese UI and old login links stay in the unified console', async () => {
    await page.evaluate(() => localStorage.setItem('ft-locale', 'zh'));
    await page.goto(`${base}/#/p/networks`);
    await page.reload();
    await page.getByText('新建网络').waitFor();
    await page.goto(`${base}/#/auth`);
    await page.waitForURL('**/#/p');
    assert.ok(await page.evaluate(() => document.documentElement.dataset.ftTheme));
});

test('no browser errors were raised', () => {
    assert.deepEqual(errors.filter(text => !/favicon|Failed to load resource.*(401|404)|Response Error: 404/.test(text)), []);
});
