-- Temporary devices: a join key may hand out nodes that live for a fixed time,
-- and a manager may put a lifetime on any node or terminal. Expired rows are
-- refused and swept, so their addresses and slots are released.
ALTER TABLE nodes ADD COLUMN expires_at INTEGER;
ALTER TABLE terminals ADD COLUMN expires_at INTEGER;
ALTER TABLE join_keys ADD COLUMN device_ttl INTEGER;
