-- One bounded, short-lived request slot per opted-in node. Paths are relative.
CREATE TABLE directory_exports (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  available_until INTEGER NOT NULL,
  request_id TEXT,
  requester TEXT,
  relative_path TEXT,
  expires_at INTEGER,
  result TEXT CHECK (result IS NULL OR length(CAST(result AS BLOB)) <= 32768)
);
CREATE VIEW authorized_directory_exports AS
SELECT e.*, n.org_id FROM directory_exports e JOIN nodes n ON n.id=e.node_id
JOIN org_members m ON m.org_id=n.org_id AND m.user_id=e.requester
JOIN users u ON u.id=m.user_id
WHERE m.role IN ('owner','admin') AND m.status='active' AND u.status='active' AND n.status='active';
