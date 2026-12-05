# FastTier platform

Multi-tenant management platform: organizations, networks, nodes, terminals and
control protocol v2. Two interchangeable backends implement one HTTP contract.

| Path | Purpose |
|---|---|
| `domain/` | Pure logic (IPAM, limits, ACL, scheduler, pricing). Built natively and to wasm; both are tested against `spec/vectors`. |
| `migrations/` | SQLite-dialect schema shared by the Rust backend and Cloudflare D1. |
| `server/` | Rust backend (axum + sqlx). |
| `worker/` | Hono backend for Cloudflare Workers (D1). |
| `client/` | Node-side library: enrolment, control protocol v2, and compiling the network map to core TOML. |
| `gateway/` | Access gateway: an HTTP reverse proxy (with WebSocket upgrades and TLS/ACME) that publishes a network's services under public host names. |
| `conformance/` | HTTP test suite run against either backend. |

## Run

```sh
cargo run -p fasttier-platform-server -- --listen 127.0.0.1:8788 --database platform.db

cd platform/worker && pnpm install --ignore-workspace && pnpm dev   # wrangler dev
```

### Windows manual testing

From the repository root, run the platform API and web console in separate VS Code
terminals (install workspace dependencies first with `pnpm install`).

```powershell
.\script\dev.ps1 -Target platform-api
```

```powershell
.\script\dev.ps1 -Target web -Api http://127.0.0.1:8788 -Port 5173
```

Open `http://127.0.0.1:5173/#/p/register`. For the Node-hosted Worker backend on
port 18787, set `PORT=18787` in its terminal before running `pnpm serve:node`
(after `pnpm build:domain`), then pass `-Api http://127.0.0.1:18787 -Port 15173`
to the console task and use `http://127.0.0.1:15173/#/p/register`.

## Test

```sh
cargo test -p fasttier-platform-domain -p fasttier-platform-server
node platform/conformance/run.mjs worker     # needs `pnpm build:domain` in platform/worker
node platform/conformance/run.mjs rust
```

The first registered user becomes the super administrator.

## Accounts

`POST /auth/login` accepts `{identifier, password, totp?}`. A user who turned on
two-factor authentication must send a six-digit code; without it the answer is
`401 totp_required`. `POST /auth/totp/setup`, `/auth/totp/enable` and
`/auth/totp/disable` manage it; the codes come from one RFC 6238 implementation
in `domain/`, so both backends agree.

`POST /auth/tokens` issues a personal API token (`fta_…`) for scripts. It
authenticates like a session token on every endpoint but cannot be logged out;
`DELETE /auth/tokens/{id}` revokes it.

`POST /orgs/{org}/invitations` creates a `code`, `link`, `email` or `phone`
invitation; the latter two require `target`, and an email target must look like
an address (400 `invalid_email`) while a phone target must be digits (400
`invalid_phone`). Every invitation returns `code` and a `/#/p/join/{code}` link
that the console can show. An email or phone invitation is also delivered at
once through the configured provider, with
`{public_url}/#/p/join/{code}` in the body; a delivery failure is recorded in
the outbox and does not fail the request. Opening the link as a signed-in user
accepts the invitation and lands on the overview, and an anonymous visitor is
sent to sign in first and then returned to the same link.

`POST /orgs/{org}/members` adds an account by email straight away, for directory
sync and bulk onboarding: `{email, display_name?, role?}` (role defaults to
`member`, `owner` is refused; 409 `already_member` when the account is already
in the organisation). An unknown address creates a password-less account — the
person finishes onboarding with password recovery — and an existing account is
reused without touching its credentials. Managers and owners only; audited as
`member.add` and announced as `member.joined`. The console offers the same form
under Members → Add account.

## Passkeys

An account may sign in with a WebAuthn passkey instead of a password. The super
administrator sets the relying party under "Platform admin → Passkeys":
`passkey_rp_id` is the console host name (for example `fasttier.example.com`)
and `passkey_origin` optionally pins the exact console origin; leaving it empty
accepts any origin on that host. Registration is offered from the avatar menu
("Passkeys") and sign-in from "Sign in with a passkey" on the login page.

Only `none` attestation and ES256 (P-256) credentials are accepted. Each
ceremony gets a five-minute single-use challenge; the server checks
`clientDataJSON`, the rpId hash, the user-presence and user-verification flags,
the signature over `authenticatorData || SHA-256(clientDataJSON)` and the
signature counter. `GET /auth/passkeys/meta`,
`POST /auth/passkeys/options/register`, `POST /auth/passkeys/register`,
`POST /auth/passkeys/options/authenticate`, `POST /auth/passkeys/authenticate`,
`GET /auth/passkeys` and `DELETE /auth/passkeys/{id}` behave identically on both
backends.

## Platform directory

The super administrator sees every tenant, account and order at
`GET /admin/orgs`, `GET /admin/users` and `GET /admin/orders`; each accepts `q`,
`limit` and `offset` and reports a `total`. Organisations carry their member,
network, node and terminal counts plus the wallet balance. `PATCH
/admin/users/{id}` with `{status: "disabled"}` suspends an account and revokes
its sessions and tokens, while `{status: "active"}` restores it; the caller and
the last active super administrator cannot be disabled. The console shows the
three tables, each with a search box, on the platform admin page.

## Subnet routes

`GET|POST /orgs/{org}/networks/{id}/routes` manages advertised routes, and
`POST …/{rid}/approve` plus `DELETE …/{rid}` decide and remove them. A route is
`subnet`, `exit` or `static`, names the node that provides it and an optional
backup. Subnets appear on the virtual network only after approval; the control
map publishes approved routes and the client compiles subnet routes into the
core's `proxy_network` and exit routes into `exit_nodes`/`enable_exit_node`.

A subnet route may also carry `mapped_cidr` so an overlapping remote range is
reached through a translated one (`192.168.1.0/24 → 10.201.1.0/24`). The two
ranges must have the same prefix length; the mapped range is canonicalised, and
it must not overlap the virtual network, the route's own range, or any other
route's real or mapped range. The core receives `cidr->mapped_cidr` and performs
the translation, and port forwards or published applications may target
addresses inside the mapped range.

## Node templates

A template stores the policy fields an administrator would otherwise set node by
node: `allow_relay`, `allow_terminal`, `max_terminals` and `tags`.
`GET|POST /orgs/{org}/node-templates` lists and creates them,
`PATCH|DELETE /orgs/{org}/node-templates/{id}` edits or removes one, and
`POST /orgs/{org}/node-templates/{id}/apply` with `{node_ids: [...]}` copies the
policy onto the named nodes. Names are unique per organisation; the config
object refuses unknown fields, caps `max_terminals` at 10000, allows at most 20
tags of 32 characters and defaults missing flags to `true`.

Applying is all-or-nothing: every id must already belong to the organisation or
the request fails with `node_not_found` before anything is written. A successful
apply bumps the organisation revision, records `node_template.apply` in the
audit log with the number of updated nodes, and the console refreshes the node
list. The Nodes page lists the templates with their policy and applies them to
every node in the organisation in one click.

## File drop

Members hand files to each other through a small mailbox, Taildrop style.
`POST /orgs/{org}/files?name=…&to=…` takes the raw bytes as the request body
(`content-type` is kept), and `to` is `org`, `user:<id>`, `node:<id>` or
`terminal:<id>`; the target must belong to the organisation. An optional
`sha256` query parameter is checked against the computed digest, which the
response and later downloads report as `x-file-sha256`. Files are limited to
8 MB each and 256 MB per organisation.

`GET /orgs/{org}/files` lists the files the caller may see: their own uploads,
files addressed to the whole organisation, and files addressed to them or to a
node/terminal they own. Admins (`owner`, `admin`, `network_admin`) see
everything. `GET /orgs/{org}/files/{id}` streams the content with an attachment
filename and counts the download; `DELETE` removes it, which the uploader and
admins may do. Content lives in 64 KiB `file_chunks` rows so both backends share
the same tables, and files expire after seven days (purged lazily on the next
list or upload). The console gains a Files page with an upload form, recipient
picker and download/delete actions.

## Limits, usage and traffic

`GET|PUT /orgs/{org}/limits` manages traffic quotas, bandwidth caps, reset cycles
and the block/throttle action; a device learns the effective rule from the map
and by reporting usage. `GET /orgs/{org}/usage` lists the cumulative
`usage_totals` per scope (organisation, network, node, terminal and user), fed by
the `usage` object of `POST /control/v2/report`.

Every report is also folded into `traffic_hourly`, one row per scope and clock
hour. `GET /orgs/{org}/traffic?hours=24` (1–168) returns a zero-filled hourly
series for the organisation plus the ten busiest networks, nodes and terminals in
that window, so the console can chart it without scanning raw reports. The
patrol removes rows older than 30 days. The Overview page turns the same series
into a board: 24-hour sent/received/total traffic, a bar per hour, the busiest
networks, and online/attention counts for nodes and terminals.

## Billing and payments

A tenant wallet is topped up either by a manual adjustment or a redeem code from
the console, or online through a payment gateway. `GET /billing/providers`
reports the gateways the super administrator configured together with their
channels and `POST /orgs/{org}/billing/topup` with `{provider, channel, cents}`
opens a payment, returning `payment_id` and `pay_url`. Amounts are always minor
units. The console follows the provider list, so the pay-with selector shows
Alipay, WeChat Pay and QQ Wallet for 易支付 and a bank card option for Stripe.

EPay is configured with `public_url`, `epay_url`, `epay_pid` and `epay_key`.
The redirect is signed with MD5 and the gateway reports back to
`/payments/epay/notify` (GET or form POST); the endpoint answers `success` once
the amount matches and the payment was still pending.

Stripe is configured with `stripe_secret`, `stripe_webhook_secret` and
optionally `stripe_base_url` (defaults to `https://api.stripe.com`) and
`stripe_currency` (a three-letter code, default `cny`). A top-up creates a
Checkout Session whose `client_reference_id` is the payment id;
`/payments/stripe/webhook` verifies the `stripe-signature` header (`t` within
five minutes and any `v1` HMAC-SHA256 of `{t}.{raw body}`), accepts only
`checkout.session.completed` with `payment_status: "paid"`, and requires
`amount_total` and `currency` to match the stored payment. A gateway that cannot
be reached leaves the payment `failed` and answers `502 stripe_unavailable`.
Both gateways credit the wallet through the same `pending → paid` conditional
update, so a retried notification is acknowledged without crediting twice.

## White-label branding

`brand_name` (up to 40 characters) and `brand_logo_url` (an http(s) URL) rename
the console. `GET /branding` is public and answers `{name, logo_url}`, falling
back to `FastTier` and an empty logo, so the sign-in page can render before any
session exists. The sidebar and the sign-in card use that identity, and the
browser title follows it; leaving the logo empty keeps the built-in icon. Both
settings are managed on the platform admin page and are never masked.

## SCIM provisioning

Set `scim_token` (at least 16 characters) on the platform admin page to let an
identity provider manage accounts. Clients send `Authorization: Bearer <token>`
and the endpoints under `/scim/v2` answer SCIM 2.0 payloads (errors use the
`...messages:2.0:Error` schema):

```
GET    /scim/v2/ServiceProviderConfig
GET    /scim/v2/Users?filter=userName eq "a@example.com"&startIndex=1&count=100
POST   /scim/v2/Users            {userName, name: {formatted}, active}
GET    /scim/v2/Users/{id}
PATCH  /scim/v2/Users/{id}       {Operations: [{op: "replace", path: "active", value: false}]}
DELETE /scim/v2/Users/{id}
```

`userName` must be an email address and is matched case-insensitively; only
`userName eq` filtering is accepted. Provisioned accounts carry no password, so
they sign in through SSO or after a password reset. `PATCH` supports `active`,
`name.formatted` and a valueless path with an object body; disabling and
`DELETE` revoke the account's sessions and API tokens, and `DELETE` keeps the
record with `active: false` so the provider can re-enable it.

## Directory sync (LDAP)

`platform/directory-sync` is a small bridge that mirrors an LDAP directory into
one organisation; it reads the directory and writes only through
`POST /orgs/{org}/members`, so it works against either backend and never stores
directory credentials in the platform.

```bash
export FASTTIER_PLATFORM_URL=https://platform.example.com
export FASTTIER_TOKEN=fta_…            # manager session or personal API token
export FASTTIER_ORG=<org id>
export FASTTIER_LDAP_URL=ldaps://ldap.example.com:636
export FASTTIER_LDAP_BIND_DN='cn=sync,ou=services,dc=example,dc=com'
export FASTTIER_LDAP_PASSWORD=…
export FASTTIER_LDAP_BASE_DN='ou=people,dc=example,dc=com'

cargo run -p fasttier-directory-sync -- --dry-run   # preview
cargo run -p fasttier-directory-sync --             # write
```

`--filter` (default `(objectClass=person)`), `--email-attribute` (default
`mail`) and `--name-attribute` (default `cn`) select the people and fields;
`--role` defaults to `member` and may be any role except `owner`. Entries
without a usable address are counted and skipped, addresses are deduplicated
case-insensitively, and an address that is already a member is left untouched,
so the command is safe to schedule. It is additive: someone removed from the
directory keeps their account and membership until an administrator removes
them in the console. New accounts have no password and finish onboarding with
password recovery. Use a read-only bind account and `ldaps://`
(or a trusted internal network); the directory's own size limit applies to the
search, so narrow the base or filter for very large trees.

The mapping and HTTP client are covered by `cargo test -p
fasttier-directory-sync`; an ignored test reads a real directory when
`FASTTIER_LDAP_TEST_URL`, `FASTTIER_LDAP_TEST_BIND_DN`,
`FASTTIER_LDAP_TEST_PASSWORD` and `FASTTIER_LDAP_TEST_BASE_DN` are set (`cargo
test -p fasttier-directory-sync -- --ignored`).

## API specification

`GET /api/platform/v1/openapi.json` serves the control protocol v2 as an
OpenAPI 3.1 document — enrolment, map, events, reports, job results, a node's
own join/leave and terminal WireGuard configs, with the request and response
schemas. It needs no credential, so a device implementation or an SDK
generator can start from it. The file lives at `platform/spec/control-v2.json`
and both backends serve the same copy.

## Legacy config server

The Rust backend keeps an existing `easytier-web` config server in service. Set
`legacy_webhook_secret` and `legacy_internal_token` (16+ characters each) on the
platform admin page, then start the config server with:

```
easytier-web \
  --webhook-url https://platform.example.com/api/platform/v1/legacy \
  --webhook-secret "$LEGACY_WEBHOOK_SECRET" \
  --internal-auth-token "$LEGACY_INTERNAL_TOKEN" \
  --web-instance-api-base-url https://web.example.com
```

The config server POSTs `validate-token` on every heartbeat and calls
`webhook/node-connected` and `webhook/node-disconnected` when a session comes
and goes. Every call carries `X-Internal-Auth`, compared against
`legacy_webhook_secret` in constant time:

```
POST /legacy/validate-token              {token, machine_id, hostname, …}
POST /legacy/webhook/node-connected      {machine_id, user_id, token, …}
POST /legacy/webhook/node-disconnected   {machine_id, token, …}
```

The first `validate-token` treats `token` as a join key (or as a platform device
token), creates the node with the legacy `machine_id` as its id, joins the
networks named by the key and answers `{valid: true, pre_approved: true,
binding_version: 1, config_revision: ""}`. The empty revision lets the legacy
session authorise without managed configs; the subsequent `node-connected`
teaches the bridge the config server's user id, and from then on the bridge
pushes the node's networks to
`PUT {web_instance_api_base_url}/api/internal/users/{user}/machines/{machine}/networks`
with `legacy_internal_token` and answers `config_revision: "legacy-<n>"`. A
heartbeat whose `persisted_config_revision` does not match is re-pushed, so a
config server that lost its database heals itself. Disabling the node in the
console makes validation fail.

The managed payload is the core's own `NetworkConfig` shape (instance id,
`ipv4`, `network_identity`, `peer`, `proxy_network`, `port_forward`,
`exit_nodes`, `flags`) built from the same network, route, forward and peer rows
as the control-v2 map. The Worker backend does not implement this protocol.

### Importing an existing database

```
fasttier-platform-server --database fasttier-platform.db --import-legacy easytier-web.db
```

copies an easytier-web SQLite database and exits. Usernames and argon2
passwords are kept — the old console hashed the md5 of the password client-side,
and login accepts both spellings. Every legacy user receives a personal
organisation (slug derived from the username), each central network keeps its
display name, network name, secret and CIDR (a free `10.144.x.0/24` when the
legacy network had none), and each network member becomes a node whose id is the
legacy machine id, joined at its old address. The import also primes
`legacy_devices`, so those machines can immediately reconnect through the
legacy bridge. Running it twice adds nothing.

## Command line

`easytier-cli platform login --control-url … --org-id … --identifier … --password …`
writes `fasttier-platform.json` into `--state-dir`; `platform status`,
`platform orgs`, `platform devices` and `platform network list|join|leave` read
it. A node may add itself to any network of its own organisation — and leave it
again — through `POST /control/v2/networks/{id}/join` and
`DELETE /control/v2/networks/{id}/leave`, both authenticated with the device
token. Joining returns the address IPAM assigned.

## Desktop profiles

The desktop app keeps named profiles in `localStorage` (`gui_profiles`) so one
machine can keep several setups, and several of them connected at the same time:

| Mode | What it does |
|---|---|
| Local | Runs the networks configured in the app; it starts no platform link. |
| Platform node | Enrols the machine with a join key and runs the networks the platform maps to it, through the same instance manager the app already lists. |

A platform profile asks for the control URL, an optional join key and a node
name. The key is only needed for the first enrolment; the token is stored in
`fasttier-platform.json` under `profiles/<profile id>/` in the app data
directory, so two platform profiles never overwrite each other. Activation
enrols before it returns, which is what surfaces a rejected join key in the
dialog. Each profile has its own link: connecting one leaves the others
running, and disconnecting one removes only that link's instances. The dialog
shows each profile's state and, for the active one, which device, organisation
and remembered network ports its stored state belongs to.

Terminals are not a desktop profile: a terminal device gets a WireGuard
configuration from the console (`GET /control/v2/wg-config`) and connects with a
WireGuard client, so it never drives this machine's instance manager.

The app exposes three commands for this: `platform_link_status`,
`start_platform_link` (control URL, join key, node name, profile id) and
`stop_platform_link`. Stopping is graceful: the link removes only the instances
it started, so locally configured networks are untouched.

## Plugins

A plugin belongs to one network and one node. The console queues an action, the
node picks the job up from its network map, runs it and reports the outcome to
`POST /control/v2/jobs/{id}`. `domain/plugins.rs` validates every config and
builds the records, so both backends accept the same requests and show the same
strings.

| Kind | Config | Action | What the node does |
|---|---|---|---|
| `wol` | `{mac, broadcast?, port?}` | `wake` | Sends the magic packet to `<broadcast>:<port>` (default `255.255.255.255:9`). |
| `printer` | `{host, protocol?: raw \| ipp, port?, display_name?}` | `check` | Opens `host:port` (default `9100` raw, `631` IPP) and reports how long it took. |
| `desktop` | `{host, protocol?: rdp \| vnc, port?, display_name?}` | `check` | Opens `host:port` (default `3389` RDP, `5900` VNC); the console shows an `rdp://` or `vnc://` link. |
| `usb` | `{busid, host?}` | `share` | Runs `usbip bind -b <busid>` to export a local device, or `usbip attach -r <host> -b <busid>` when `host` is set. Needs `usbip` (Linux) or `usbip.exe` (usbip-win2). |

A printer also carries the DNS-SD records that publish it — `_pdl-datastream._tcp`
for raw, `_ipp._tcp` for IPP, with the pointer, service, target and TXT strings in
`dns_sd`. The console shows the fully qualified instance name next to the
address, so it can be copied into a LAN discovery service.

The `usb` job reports the tool's own message, including "not installed", so a
node without USB/IP says so instead of failing silently.

## Device keys

Organisations may give device keys a lifetime: `PATCH /orgs/{org}` accepts
`device_key_days` (0–3650, 0 means forever). Enrolment and
`POST /orgs/{org}/nodes/{id}/rotate` or `…/terminals/{id}/rotate` stamp
`key_expires_at` on the device and return it with the new token. `expires_in`
(seconds, 1–31536000) overrides the organisation default for one rotation.
Once a key has expired every control request answers 401 `device_key_expired`
until the device is rotated; rotation retires the old token immediately and
the new one is shown only in that response. Managers rotate any device of the
organisation, an owner rotates the devices they own.

## Device health

`POST /control/v2/report` accepts an optional `health` snapshot alongside the
heartbeat: `{disk_encrypted?, firewall?, os_version?, agent_version?, uptime?}`
(booleans, strings ≤64 characters, non-negative uptime seconds). Unknown fields
are dropped and a wrong type answers 400 `invalid_health`. The snapshot and its
`health_at` are stored on the node or terminal and returned by the device
lists; `warnings` derives `disk_not_encrypted` and `firewall_off` only from
signals the device explicitly reported as bad, so silence is not a warning.
The console shows those warnings under the device status.

## Remote upgrades

`PUT /orgs/{org}/nodes/{id}/upgrade` queues one binary for a node:
`{version, url, sha256}` (`version` ≤64 characters without whitespace, `url`
http/https ≤2048, `sha256` 64 hex characters, normalised to lowercase). The
node view gains an `upgrade` object with the queued version, URL, checksum,
`status` (`pending`, `downloaded` or `failed`), `detail`, `requested_at` and
`reported_at`. A pending build is repeated in `GET /control/v2/map` (and
`upgrade: null` otherwise) until the node reports it, so a node that restarts
mid-download resumes staging instead of forgetting the request.

`POST /control/v2/report` accepts `upgrade: {version, status, detail?}` where
`status` is `downloaded` or `failed`; a report for any other version is ignored,
and either outcome clears the build from the map. Applying the binary is left
to the node's own restart: the platform never sees or executes the download, so
a failed or unverified download cannot replace a working executable.

`DELETE /orgs/{org}/nodes/{id}/upgrade` clears the queue and answers 404
`upgrade_not_found` when there is nothing to cancel. Both writes need the
`network` role and are audited as `node.upgrade` / `node.upgrade.cancel`. The
console queues and cancels a build from the node row and shows the reported
status.

The Rust client (`platform/client`) downloads into `upgrades/<sha256>` beside
its state file, streams the bytes through SHA-256, removes the `.part` file on
any mismatch and reports the outcome; the staged file is only ever written
whole. Nothing in the client replaces its own executable.

## VLESS terminals

A node can enter VLESS clients into its overlay. It reports `vless_port` in
`POST /control/v2/report` (or a manager sets it with
`PATCH /orgs/{org}/nodes/{id}`, `null` turns the portal off). Every network the
node belongs to then gets its own portal: `GET /control/v2/map` carries
`vless: {port, uuids}` on the network entry, where the port is the reported one
plus the network's position sorted by name and `uuids` are the active terminals
assigned to that node in that network.

The node's compiled config gains
`vless_portal = "vless://0.0.0.0:<port>?uuid=<uuid>[,<uuid>...]"`. The core
(`easytier-core`'s VLESS gateway adapter) listens there, authenticates the
request's UUID, dials the requested TCP destination through the data plane and
relays both directions. Portals follow the runtime gateway config, so the two
backends and the core read the same field.

A terminal asks for its links with `POST /control/v2/vless-config` (terminal
token, empty body) and receives `{uuid, links}`. Each link is one network the
serving node also carries:

```json
{
  "uuid": "475ee381-dfe4-5669-aa6d-46d8e2c3f825",
  "links": [{
    "network_id": "net-1", "network": "Office", "node_id": "node-1",
    "host": "203.0.113.5", "port": 12100,
    "uri": "vless://475ee381-dfe4-5669-aa6d-46d8e2c3f825@203.0.113.5:12100?encryption=none&type=tcp#Office"
  }]
}
```

The UUID is a UUID v5 of `fasttier:vless:<terminal_id>` in the OID namespace, so
it is stable across restarts and needs no column; both backends derive the same
value and the conformance suite checks it against an independent implementation.
`vless-config` answers 409 `no_node_available` while no online node with a
portal can serve the terminal. The portal is TCP-only; the terminal's traffic
reaches overlay destinations the serving node can route, so schedule or disable
nodes accordingly.

## OpenVPN bridge

OpenVPN is not spoken by the core: a node runs an external `openvpn` server and
the host routes the addresses pushed to clients into the EasyTier TUN.
`fasttier-openvpn-bridge` renders that server configuration and supervises the
process, so a node does not need hand-written config:

```sh
cargo run -p fasttier-openvpn-bridge -- \
  --pki-dir /etc/fasttier/openvpn/pki \
  --listen 0.0.0.0:1194 --proto udp --subnet 10.8.0.0/24 \
  --route 10.126.0.0/24 --route 192.168.50.0/24 --dns 10.126.0.1
```

The PKI directory must hold `ca.crt`, `server.crt`, `server.key` and `dh.pem`.
Every start rewrites the generated config (in the temp directory, or
`--config-out`) and runs `openvpn --config <file>`; `--route` emits
`push "route <network> <netmask>"`, so each client sends overlay traffic to the
node. The process is restarted with a backoff from 1 to 60 seconds, and Ctrl-C
stops it. A process that stayed up for a minute resets the backoff.

The node still needs OS-side forwarding: `net.ipv4.ip_forward = 1`, a firewall
that accepts the tunnel and forwards between the OpenVPN TUN and the EasyTier
TUN, and a public address/port clients can reach (NAT the return path when the
overlay is behind one). OpenVPN clients authenticate with certificates from the
same CA; the bridge does not issue them.

## Browser SSH

A manager opens a session on a node from **SSH** in the console, and the node
runs its system `ssh` client against the target:

```sh
# queued by the console, run by the node agent
ssh -tt -p 2222 -o StrictHostKeyChecking=accept-new root@10.126.0.5
```

The session is a recording, not a proxy: the node appends base64 output in
chunks of at most 16 KiB (`POST /control/v2/ssh-sessions/{id}/output`), polls
for keystrokes (`GET /control/v2/ssh-sessions/{id}/input?after=<seq>`) and closes
with the process exit code. The console polls
`GET /orgs/{org}/ssh-sessions/{id}?after_output=<seq>&after_input=<seq>` so the
terminal replays even while the node is unreachable; a dropped node connection
does not lose bytes already stored. Sessions are capped at 4 MiB per direction,
and a closed session refuses further chunks.

The queue lives on the node map: `GET /control/v2/map` repeats
`ssh: [{id, target, title}]` until the node produces its first output, so a
restart of the agent picks the session up again. `Options::ssh_binary` (default
`ssh`) points the agent at another client, which is how the end-to-end test
drives a stand-in process. Targets are validated on both sides —
`[user@]host[:port]`, host as a DNS name or IPv4 address, no leading `-` — so a
queued session can never smuggle command-line flags into `ssh`. Auditing records
`ssh.session.start`, `ssh.session.close` and `ssh.session.delete`.

### Member access to the node itself

Member SSH requires both a group grant for the device and an opt-in by the node administrator. In Members, bind the member and managed host to the same group and enable local SSH on that device binding. Read-only visibility alone leaves SSH disabled.

On the node, create a directory beside the node state file by appending `.member-ssh` to its full filename. For example, `fasttier-platform.json.member-ssh/` contains:

- `config.json` with `{"enabled":true,"user":"ftmember"}`
- `identity`, a dedicated SSH identity for that local operating-system account
- `known_hosts`, containing the independently verified host key for `127.0.0.1`

The administrator provisions the account, its authorized public key and its OS permissions. Use a dedicated account without administrative privileges and restrict write access to these profile files. Member sessions connect to `127.0.0.1:22`. The member opens the host in Devices and confirms the connection. Removing the last effective operation grant closes its queued and active member sessions. Test fixtures and local keys must not be reused for deployment.

## Device idempotency

Device writes — `POST /control/v2/report`, `POST /control/v2/jobs/{id}` and a
node's own `join`/`leave` — accept an optional `Idempotency-Key` header (or
`X-Idempotency-Key`), 8–128 printable ASCII characters. The first successful
response is stored per device and key for 24 hours; a replay returns the same
status and body without running the handler again, so a retry after a lost
response does not credit usage twice or turn a finished job into a conflict.
A failed attempt releases its key, a retry that arrives while the first one is
still running answers 409 `idempotency_in_progress`, and a malformed key
answers 400 `invalid_idempotency_key`. Requests without a key behave as before.
The Rust client tags those four calls with a fresh key.

## Temporary devices

A join key may carry `device_ttl` (seconds, 1–2592000) so every node enrolled
with it lives for that long; managers can also set `expires_in` on any node or
terminal through its `PATCH` endpoint (`0` or `null` clears it again). An
expired device answers 401 `device_expired` on its next control request and is
deleted, releasing its addresses and slots; device lists and the network map
stop showing it immediately, and `POST /admin/alerts/patrol` sweeps expired
rows and reports `expired: {node, terminal}` counts. The console shows the
lifetime on the join key and tags temporary devices in the node and terminal
lists.

## Device alerts

`alert_offline_seconds` (0–86400, default 0) turns on the offline patrol. Every
sweep marks each active node or terminal whose `last_seen` — or creation time
when it never reported — is older than the window, and sends one
`node.offline` / `terminal.offline` webhook with `{device_id, name, last_seen}`.
A device that reports again is cleared on the next sweep with `node.online` /
`terminal.online`, so one outage produces one alert per device. The device lists
also expose `alerted` for the console tag.

`POST /admin/alerts/patrol` runs the sweep on demand (super administrator only)
and answers `{threshold_seconds, offline: {node, terminal}, recovered: {node,
terminal}}` counts; a cron trigger or the console's "Scan now" button can call
it. The platform admin page has the window field and the scan button.

## Webhooks

An organisation can point FastTier at HTTPS endpoints:

```
GET    /orgs/{org}/webhooks
POST   /orgs/{org}/webhooks                      {url, events}
PATCH  /orgs/{org}/webhooks/{id}                 {url?, events?, enabled?}
DELETE /orgs/{org}/webhooks/{id}
GET    /orgs/{org}/webhooks/{id}/deliveries
POST   /orgs/{org}/webhooks/{id}/deliveries/{delivery}/retry
POST   /orgs/{org}/webhooks/{id}/test
```

Events are `member.joined`, `node.enrolled`, `terminal.enrolled`,
`plugin.run`, `app.grant`, `payment.paid`, `node.offline`, `node.online`,
`terminal.offline` and `terminal.online`; an empty list subscribes to all of
them, and an event nobody subscribes to is never sent. The secret is returned
only by `POST`; every other response omits it.

A delivery is a JSON body `{event, org_id, at, data}` with
`X-Fasttier-Event`, `X-Fasttier-Timestamp` and `X-Fasttier-Signature` headers.
The signature is `sha256=` plus the hex HMAC-SHA256 of
`<timestamp>.<raw body>` under the webhook secret, so a receiver can reject
replays by checking the timestamp. Backends give an endpoint five seconds and
record the outcome (`ok`/`failed`, response code, error) for the deliveries
view; `POST …/test` sends a `test` event synchronously and reports the answer.
The original body is kept with each delivery, so
`POST …/deliveries/{delivery}/retry` posts it again with a new timestamp and
signature and records a new attempt — useful after an endpoint outage. A retry
of a disabled hook answers 409 `webhook_disabled`. The console has a Webhooks
page for the same operations and a retry button on failed deliveries.

## Password recovery and mail

```
POST /auth/password/forgot          {email}
POST /auth/password/reset           {email, code, password}
GET  /admin/mail?limit=50           super admin only
```

`forgot` always answers `{ok: true}` for a well-formed address, whether or not
an account exists, and a malformed address answers 400 `invalid_email`. A
registered account receives a six-digit code, valid for fifteen minutes with at
most five attempts; asking again within sixty seconds is a no-op. A successful
reset spends the code, replaces the password hash and deletes every session of
that user, so other devices must sign in again. The console's sign-in page has
a "Forgot password?" flow for the same calls.

Mail goes through the platform setting `mail_provider` (`capture` by default, or
`resend`). `capture` sends nothing and leaves the message in the outbox;
`resend` posts to the Resend API using `mail_from` and the secret `resend_key`.
Every message — including a failed delivery and its error — is stored in
`mail_outbox` and listed on the platform admin page, so a misconfigured provider
is visible instead of silently dropping codes. The console lists the same
outbox under the mail settings, with the provider and delivery error of each
message.

## Single sign-on

Set `oidc_issuer` (the issuer URL), `oidc_client_id` and optionally
`oidc_client_secret` and `oidc_label` on the platform admin page; the login
screen then offers a single sign-on button whenever the issuer and client ID
are both present.

```
GET  /auth/oidc/meta
POST /auth/oidc/start      {redirect?}
GET  /auth/oidc/callback   ?code&state
POST /auth/oidc/exchange   {ticket}
```

`start` discovers the provider through
`{issuer}/.well-known/openid-configuration`, creates a state with a PKCE
`S256` challenge and answers `{url}` for the browser. The callback spends the
state, exchanges the code at the token endpoint and verifies the `id_token`
signature (RS256, the `kid` from the provider's JWKS) plus `iss`, `aud`, `exp`
and `nonce`. A matching `oidc_issuer`/`oidc_subject` signs in an existing
account; otherwise the address links to a local account, or a new account is
created without a password. An identity already bound to another subject
answers 400 `oidc_conflict`, an unverified address 400 `email_unverified`.

The browser then receives a one-time ticket, valid for two minutes, and trades
it for a session at `exchange`; the frontend returns to the requested page
afterwards. The callback URL is `{public_url}/api/platform/v1/auth/oidc/callback`,
so `public_url` must be the address users reach the platform at when it is set
behind a proxy.

## SMS delivery

A `phone` invitation mails nothing: it sends the same join link as an SMS once
the target passes the shape check (optional `+`, then 6–20 digits, otherwise
400 `invalid_phone`). `sms_provider` is `capture` by default — the message is
only recorded — or `webhook`, which posts `{to, text}` as JSON to
`sms_webhook_url` with `sms_webhook_token` as a Bearer token when set.

Every message lands in `sms_outbox` with its provider and error, and
`GET /admin/sms` (super admin) lists the newest first; the platform admin page
shows the same list next to the mail outbox. A failing gateway records the
error but does not fail the invitation, so the code and link are still usable.

## Captcha

Set `captcha_provider` to `turnstile` with a `turnstile_site_key` and
`turnstile_secret` to guard registration and sign-in. `GET /auth/captcha`
tells the sign-in page whether the widget is needed and which site key to use;
`turnstile_verify_url` (default Cloudflare's siteverify) and
`turnstile_script_url` can point at a compatible or self-hosted service.

Both `/auth/register` and `/auth/login` then require `captcha_token` and ask
the provider server-side; a missing or rejected token answers 400
`invalid_captcha`, an unreachable provider 400 `captcha_unavailable`. The
browser never decides on its own, and the widget resets after a failed
attempt. Password recovery, invitations and single sign-on keep their own
protections and are not gated by the captcha.

## Access policy

Every network has one policy document:

```
GET /orgs/{org}/networks/{id}/acl
PUT /orgs/{org}/networks/{id}/acl   {default_action, rules}
POST /orgs/{org}/networks/{id}/acl/test   {subject, target, now}
```

A rule names an action (`allow`/`deny`), an integer priority (larger first), a
source and destination selector (`any`, `cidr`, `user`, `group`, `tag`,
`member`), optional port ranges and protocols, and an optional weekly schedule
with a timezone offset. `POST …/acl/test` evaluates one subject/target pair with
the same domain code the console uses, so an administrator can try a decision
before relying on it; the endpoint answers the matching rule id and action.

The control map publishes the same document as each network's `acl`, so a node
or a future data-plane compiler sees exactly what the platform stores. The node
agent does not translate it into the core's packet ACL yet: core rules match IPs,
ports and protocols, while a platform rule may name users, groups, tags or a
schedule, and the map carries no member→address or tag resolution to turn those
into packet matches. Until that resolution exists, treat the network ACL as a
tested policy definition rather than an enforcement point. Per-application
access — the zero-trust path — is enforced by the gateway, which checks the
application policy and live grants on every request.

## Access gateway

An application published on a network is served by the node named as its
gateway. That node runs `easytier-core` with the platform link plus a listener:

```sh
easytier-core --control-url https://ft.example.com --join-key ftk_... \
  --gateway-listen 0.0.0.0:443 \
  --gateway-acme-email ops@example.com
```

`--gateway-acme-email` obtains certificates for every published host name from
Let's Encrypt over HTTP-01, so the host must resolve to the node and the CA must
reach `--gateway-acme-http` (default `0.0.0.0:80`). Certificates are cached in
`--gateway-acme-cache` (default `<state-dir>/acme`) and renewed in place. Without
it, pass `--gateway-tls-cert` and `--gateway-tls-key`, or serve plain HTTP.

The gateway checks every request against the application's policy. A protected
application without a valid grant redirects the visitor to
`<control-url>/p/gateway`, which signs them in and returns an EdDSA grant bound
to the host; the gateway verifies it against `/gateway/jwks` and keeps it in an
`ft_gw` cookie. Forwarded requests carry `X-Forwarded-For/Proto/Host` and
`X-Fasttier-User/Email/Role`.

Applications can also admit guests for a fixed number of hours:
`POST /orgs/{org}/networks/{id}/apps/{aid}/grants` with `{email, hours}`
(1–720). Only an unexpired, unrevoked grant for the signed-in email bypasses the
policy; live grants travel in the map's `policy.grants`, so the gateway decides
without calling back, and a revoked or lapsed grant closes the door on the next
request. `GET` and `DELETE …/grants/{gid}` list and revoke them; the console
offers the same under "Temporary access".
