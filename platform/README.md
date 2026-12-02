# FastTier platform

Multi-tenant management platform: organizations, networks, nodes, terminals and
control protocol v2. Two interchangeable backends implement one HTTP contract.

| Path | Purpose |
|---|---|
| `domain/` | Pure logic (IPAM, limits, ACL, scheduler, pricing). Built natively and to wasm; both are tested against `spec/vectors`. |
| `migrations/` | SQLite-dialect schema shared by the Rust backend and Cloudflare D1. |
| `server/` | Rust backend (axum + sqlx). |
| `worker/` | Hono backend for Cloudflare Workers (D1). |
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
