-- Traffic and bandwidth limits plus usage accounting.
--
-- A policy applies to one scope (the organization, a network, a node, a
-- terminal or a user). Devices report traffic deltas; the platform adds them to
-- the policy's bucket for the current reset period and answers every report
-- with the strictest verdict across all scopes that apply to the device.

CREATE TABLE limit_policies (
  id                 TEXT PRIMARY KEY,
  org_id             TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scope_kind         TEXT NOT NULL,
  scope_id           TEXT NOT NULL,
  traffic_bytes      INTEGER,
  bandwidth_up_bps   INTEGER,
  bandwidth_down_bps INTEGER,
  cycle              TEXT NOT NULL DEFAULT '{"kind":"never"}',
  on_exceed          TEXT NOT NULL DEFAULT '{"kind":"block"}',
  created_at         INTEGER NOT NULL,
  updated_at         INTEGER NOT NULL,
  UNIQUE (org_id, scope_kind, scope_id)
);

-- One row per policy and reset period; `period_start` is 0 for cycles that never reset.
CREATE TABLE usage_buckets (
  policy_id    TEXT NOT NULL REFERENCES limit_policies(id) ON DELETE CASCADE,
  period_start INTEGER NOT NULL,
  up_bytes     INTEGER NOT NULL DEFAULT 0,
  down_bytes   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (policy_id, period_start)
);

-- Lifetime counters per scope, independent of any policy (for dashboards).
CREATE TABLE usage_totals (
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scope_kind TEXT NOT NULL,
  scope_id   TEXT NOT NULL,
  up_bytes   INTEGER NOT NULL DEFAULT 0,
  down_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (scope_kind, scope_id)
);
CREATE INDEX usage_totals_org ON usage_totals(org_id);
