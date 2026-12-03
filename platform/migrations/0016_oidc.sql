-- OpenID Connect sign-in: pending authorisation states and one-time tickets the
-- browser exchanges for a session.

ALTER TABLE users ADD COLUMN oidc_issuer TEXT;
ALTER TABLE users ADD COLUMN oidc_subject TEXT;

CREATE TABLE oidc_states (
  state       TEXT PRIMARY KEY,
  verifier    TEXT NOT NULL,
  redirect_uri TEXT NOT NULL DEFAULT '',
  redirect_to TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);

CREATE TABLE oidc_tickets (
  ticket_hash TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_to TEXT NOT NULL DEFAULT '',
  expires_at  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX oidc_tickets_user ON oidc_tickets(user_id);
