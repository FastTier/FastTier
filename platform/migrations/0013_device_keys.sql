ALTER TABLE organizations ADD COLUMN device_key_days INTEGER NOT NULL DEFAULT 0;

ALTER TABLE nodes ADD COLUMN key_expires_at INTEGER;

ALTER TABLE terminals ADD COLUMN key_expires_at INTEGER;
