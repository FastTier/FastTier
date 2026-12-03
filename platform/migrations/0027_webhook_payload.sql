-- A failed delivery can be replayed: keep the exact signed body the endpoint
-- saw, so a retry does not have to reconstruct it from the event.
ALTER TABLE webhook_deliveries ADD COLUMN payload TEXT;
