-- A subnet route may publish its range under a different, equally sized range
-- so that overlapping remote networks can be reached at the same time.
ALTER TABLE routes ADD COLUMN mapped_cidr TEXT;
