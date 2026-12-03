-- When the offline alert last fired for a device; NULL while it is not alerting.

ALTER TABLE nodes ADD COLUMN alert_at INTEGER;

ALTER TABLE terminals ADD COLUMN alert_at INTEGER;
