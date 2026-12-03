-- SMS delivery: every message is recorded, whether a gateway accepted it or not.

CREATE TABLE sms_outbox (
  id         TEXT PRIMARY KEY,
  to_phone   TEXT NOT NULL,
  body       TEXT NOT NULL,
  provider   TEXT NOT NULL,
  error      TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX sms_outbox_created ON sms_outbox(created_at);
