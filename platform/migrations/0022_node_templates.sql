-- Reusable node policies that can be applied to many nodes at once.

CREATE TABLE node_templates (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  config     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, name)
);

CREATE INDEX node_templates_org ON node_templates (org_id, created_at);
