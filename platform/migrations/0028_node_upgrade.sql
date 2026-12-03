-- Remote upgrade: a manager queues one binary per node, the node downloads and
-- verifies it, and reports whether staging succeeded. Applying the staged binary
-- is left to the node's own restart, so a failed download never touches a
-- working executable.
ALTER TABLE nodes ADD COLUMN upgrade_version TEXT;
ALTER TABLE nodes ADD COLUMN upgrade_url TEXT;
ALTER TABLE nodes ADD COLUMN upgrade_sha256 TEXT;
ALTER TABLE nodes ADD COLUMN upgrade_status TEXT;
ALTER TABLE nodes ADD COLUMN upgrade_detail TEXT;
ALTER TABLE nodes ADD COLUMN upgrade_requested_at INTEGER;
ALTER TABLE nodes ADD COLUMN upgrade_reported_at INTEGER;
