-- Access gateway: a public hostname served by an edge node that proxies to a
-- target inside the virtual network, optionally behind platform sign-in.

CREATE TABLE gateway_apps (
  id            TEXT PRIMARY KEY,
  org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  network_id    TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  host          TEXT NOT NULL,
  scheme        TEXT NOT NULL DEFAULT 'http',   -- http | https (towards the target)
  target_ip     TEXT NOT NULL,
  target_port   INTEGER NOT NULL,
  label         TEXT NOT NULL DEFAULT '',
  require       TEXT NOT NULL DEFAULT 'public', -- public | login | org | rules
  roles         TEXT NOT NULL DEFAULT '[]',
  emails        TEXT NOT NULL DEFAULT '[]',
  email_domains TEXT NOT NULL DEFAULT '[]',
  enabled       INTEGER NOT NULL DEFAULT 1,
  created_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX gateway_apps_host ON gateway_apps(host);
CREATE INDEX gateway_apps_network ON gateway_apps(network_id);
