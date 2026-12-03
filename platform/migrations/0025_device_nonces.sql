-- Replay protection for device writes: a device may tag a control request with
-- an Idempotency-Key, and the first response is remembered so a retry after a
-- lost connection returns the same answer instead of repeating the effect
-- (crediting usage twice, finishing a job twice, ...).
CREATE TABLE device_nonces (
  device_kind TEXT NOT NULL,             -- node | terminal
  device_id   TEXT NOT NULL,
  nonce       TEXT NOT NULL,             -- the client-supplied Idempotency-Key
  status      INTEGER NOT NULL DEFAULT 0,-- 0 while the first attempt runs
  response    TEXT,                      -- serialised body of the first response
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  PRIMARY KEY (device_kind, device_id, nonce)
);
CREATE INDEX device_nonces_expiry ON device_nonces(expires_at);
