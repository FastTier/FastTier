-- Bridges devices that still speak the legacy easytier-web config server to the
-- organisation model. The legacy machine id doubles as the platform node id.

CREATE TABLE legacy_devices (
  machine_id      TEXT PRIMARY KEY,
  node_id         TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  legacy_user_id  TEXT NOT NULL DEFAULT '',
  instance_url    TEXT NOT NULL DEFAULT '',
  config_revision TEXT NOT NULL DEFAULT '',
  updated_at      INTEGER NOT NULL
);

CREATE INDEX legacy_devices_node ON legacy_devices (node_id);
CREATE INDEX legacy_devices_org ON legacy_devices (org_id);
