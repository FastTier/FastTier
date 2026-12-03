-- Hourly traffic per scope, fed by device usage reports and charted by the console.

CREATE TABLE traffic_hourly (
  org_id    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scope_kind TEXT NOT NULL,
  scope_id  TEXT NOT NULL,
  hour      INTEGER NOT NULL,
  up_bytes  INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope_kind, scope_id, hour)
);

CREATE INDEX traffic_hourly_org ON traffic_hourly (org_id, hour);
