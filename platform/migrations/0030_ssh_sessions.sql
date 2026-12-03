-- Browser SSH: one row per session, one row per recorded chunk.
CREATE TABLE ssh_sessions (
  id           TEXT PRIMARY KEY,
  org_id       TEXT NOT NULL,
  device_id    TEXT NOT NULL,
  user_id      TEXT,
  target       TEXT NOT NULL,
  title        TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'pending',
  exit_code    INTEGER,
  output_bytes INTEGER NOT NULL DEFAULT 0,
  input_bytes  INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL,
  opened_at    INTEGER,
  closed_at    INTEGER
);

CREATE INDEX ssh_sessions_org ON ssh_sessions(org_id, created_at DESC);
CREATE INDEX ssh_sessions_device ON ssh_sessions(device_id, status);

CREATE TABLE ssh_chunks (
  session_id TEXT NOT NULL,
  direction  TEXT NOT NULL,
  seq        INTEGER NOT NULL,
  data       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (session_id, direction, seq)
);
