-- FastTier platform core schema (SQLite dialect, shared by the Rust backend
-- and Cloudflare D1). Timestamps are unix seconds; ids are UUID strings.

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  email         TEXT UNIQUE,
  username      TEXT UNIQUE,
  phone         TEXT UNIQUE,
  password_hash TEXT,
  display_name  TEXT NOT NULL DEFAULT '',
  is_super_admin INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'active',
  locale        TEXT NOT NULL DEFAULT 'zh-CN',
  created_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE organizations (
  id               TEXT PRIMARY KEY,
  slug             TEXT NOT NULL UNIQUE,
  name             TEXT NOT NULL,
  hidden           INTEGER NOT NULL DEFAULT 0,
  self_enroll      INTEGER NOT NULL DEFAULT 0,
  allow_pending    INTEGER NOT NULL DEFAULT 0,
  max_terminals_per_user INTEGER NOT NULL DEFAULT 5,
  revision         INTEGER NOT NULL DEFAULT 1,
  created_at       INTEGER NOT NULL
);

CREATE TABLE org_members (
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user ON org_members(user_id);

CREATE TABLE invitations (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  code       TEXT NOT NULL UNIQUE,
  kind       TEXT NOT NULL,          -- code | link | email | phone
  target     TEXT,                   -- e-mail address / phone number for targeted invites
  role       TEXT NOT NULL DEFAULT 'member',
  max_uses   INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL
);
CREATE INDEX invitations_org ON invitations(org_id);

CREATE TABLE networks (
  id             TEXT PRIMARY KEY,
  org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  cidr           TEXT NOT NULL,
  topology       TEXT NOT NULL DEFAULT 'mesh',   -- mesh | hub_spoke | custom
  discovery      INTEGER NOT NULL DEFAULT 1,
  network_name   TEXT NOT NULL,
  network_secret TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  UNIQUE (org_id, name)
);

CREATE TABLE nodes (
  id            TEXT PRIMARY KEY,
  org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  name          TEXT NOT NULL,
  token_hash    TEXT NOT NULL,
  public_key    TEXT NOT NULL DEFAULT '',
  hardware_id   TEXT NOT NULL DEFAULT '',
  status        TEXT NOT NULL DEFAULT 'active',  -- pending | active | disabled
  last_seen     INTEGER,
  os            TEXT NOT NULL DEFAULT '',
  version       TEXT NOT NULL DEFAULT '',
  public_addrs  TEXT NOT NULL DEFAULT '[]',
  lat           REAL,
  lon           REAL,
  load          REAL NOT NULL DEFAULT 0,
  allow_relay   INTEGER NOT NULL DEFAULT 1,
  allow_terminal INTEGER NOT NULL DEFAULT 1,
  max_terminals INTEGER,
  tags          TEXT NOT NULL DEFAULT '[]',
  created_at    INTEGER NOT NULL
);
CREATE INDEX nodes_org ON nodes(org_id);
CREATE UNIQUE INDEX nodes_token ON nodes(token_hash);

CREATE TABLE node_networks (
  node_id   TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  ip        TEXT NOT NULL,
  PRIMARY KEY (node_id, network_id),
  UNIQUE (network_id, ip)
);

CREATE TABLE terminals (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  token_hash  TEXT NOT NULL,
  public_key  TEXT NOT NULL DEFAULT '',
  protocol    TEXT NOT NULL DEFAULT 'wireguard',
  node_id     TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  status      TEXT NOT NULL DEFAULT 'active',  -- pending | active | disabled
  last_seen   INTEGER,
  created_at  INTEGER NOT NULL
);
CREATE INDEX terminals_org ON terminals(org_id);
CREATE INDEX terminals_user ON terminals(user_id);
CREATE UNIQUE INDEX terminals_token ON terminals(token_hash);

CREATE TABLE terminal_networks (
  terminal_id TEXT NOT NULL REFERENCES terminals(id) ON DELETE CASCADE,
  network_id  TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  ip          TEXT NOT NULL,
  PRIMARY KEY (terminal_id, network_id),
  UNIQUE (network_id, ip)
);

CREATE TABLE join_keys (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  key_hash   TEXT NOT NULL UNIQUE,
  label      TEXT NOT NULL DEFAULT '',
  network_ids TEXT NOT NULL DEFAULT '[]',
  tags       TEXT NOT NULL DEFAULT '[]',
  max_uses   INTEGER,                 -- NULL = reusable without limit
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL
);
CREATE INDEX join_keys_org ON join_keys(org_id);

CREATE TABLE routes (
  id          TEXT PRIMARY KEY,
  network_id  TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  cidr        TEXT NOT NULL,
  kind        TEXT NOT NULL,          -- subnet | exit | static
  via_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  backup_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  approved    INTEGER NOT NULL DEFAULT 0,
  enabled     INTEGER NOT NULL DEFAULT 1,
  created_at  INTEGER NOT NULL
);
CREATE INDEX routes_network ON routes(network_id);

CREATE TABLE dns_records (
  id         TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  type       TEXT NOT NULL,
  value      TEXT NOT NULL,
  ttl        INTEGER NOT NULL DEFAULT 60,
  UNIQUE (network_id, name, type, value)
);

CREATE TABLE acl_policies (
  network_id     TEXT PRIMARY KEY REFERENCES networks(id) ON DELETE CASCADE,
  default_action TEXT NOT NULL DEFAULT 'allow',
  rules          TEXT NOT NULL DEFAULT '[]',
  updated_at     INTEGER NOT NULL
);

CREATE TABLE audit_logs (
  id            TEXT PRIMARY KEY,
  org_id        TEXT,
  actor_user_id TEXT,
  action        TEXT NOT NULL,
  target_kind   TEXT NOT NULL DEFAULT '',
  target_id     TEXT NOT NULL DEFAULT '',
  detail        TEXT NOT NULL DEFAULT '{}',
  created_at    INTEGER NOT NULL
);
CREATE INDEX audit_org ON audit_logs(org_id, created_at);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
