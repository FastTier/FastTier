-- Dropped files: metadata plus chunked content. Chunks keep every row well
-- below D1's row-size limit, so the Worker and the Rust server share the store.
CREATE TABLE files (
  id               TEXT PRIMARY KEY,
  org_id           TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  uploader_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name             TEXT NOT NULL,
  size             INTEGER NOT NULL,
  sha256           TEXT NOT NULL,
  content_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
  target_kind      TEXT NOT NULL,          -- org | user | node | terminal
  target_id        TEXT,
  downloads        INTEGER NOT NULL DEFAULT 0,
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL
);
CREATE INDEX files_org ON files(org_id, created_at);
CREATE TABLE file_chunks (
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  idx     INTEGER NOT NULL,
  data    BLOB NOT NULL,
  PRIMARY KEY (file_id, idx)
);
