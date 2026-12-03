CREATE TABLE access_grants (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  email TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_by TEXT,
  created_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX access_grants_app_email ON access_grants(app_id, email);
CREATE INDEX access_grants_expiry ON access_grants(app_id, expires_at);
