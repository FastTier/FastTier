CREATE TABLE plugins (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  config TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX plugins_network_name ON plugins(network_id, name);

CREATE TABLE plugin_jobs (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);

CREATE INDEX plugin_jobs_plugin_status ON plugin_jobs(plugin_id, status);
