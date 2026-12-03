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
