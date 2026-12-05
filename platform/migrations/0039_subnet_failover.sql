ALTER TABLE routes ADD COLUMN active_node_id TEXT;

-- Only redundant subnet routes use the heartbeat lease. A missing membership,
-- suspended/expired node or 90 seconds without contact ends eligibility.
CREATE VIEW subnet_gateway_choices AS
SELECT r.id, r.network_id, CASE WHEN r.approved AND r.enabled THEN COALESCE(
    (SELECT n.id FROM nodes n JOIN node_networks m ON m.node_id = n.id
     WHERE m.network_id = r.network_id AND n.id = r.via_node_id AND n.status = 'active'
       AND n.last_seen > unixepoch() - 90 AND (n.expires_at IS NULL OR n.expires_at > unixepoch())
       AND (n.key_expires_at IS NULL OR n.key_expires_at > unixepoch())),
    (SELECT n.id FROM nodes n JOIN node_networks m ON m.node_id = n.id
     WHERE m.network_id = r.network_id AND n.id = r.backup_node_id AND n.status = 'active'
       AND n.last_seen > unixepoch() - 90 AND (n.expires_at IS NULL OR n.expires_at > unixepoch())
       AND (n.key_expires_at IS NULL OR n.key_expires_at > unixepoch()))
) END AS chosen FROM routes r WHERE r.kind = 'subnet' AND r.backup_node_id IS NOT NULL;

CREATE TRIGGER reconcile_subnet_gateway INSTEAD OF UPDATE ON subnet_gateway_choices
BEGIN
    UPDATE routes SET active_node_id = NEW.chosen WHERE id = OLD.id AND active_node_id IS NOT NEW.chosen;
END;

CREATE TRIGGER subnet_gateway_changed AFTER UPDATE OF active_node_id ON routes
WHEN OLD.active_node_id IS NOT NEW.active_node_id
BEGIN
    UPDATE routes SET generation = generation + 1 WHERE id = NEW.id;
    UPDATE organizations SET revision = revision + 1 WHERE id = (SELECT org_id FROM networks WHERE id = NEW.network_id);
END;

-- Shared by both map implementations. Existing single-gateway and static
-- routes retain their membership-based semantics.
CREATE VIEW advertised_routes AS
SELECT r.id, r.network_id, r.created_at, r.generation, r.cidr, r.mapped_cidr, r.kind,
       CASE WHEN r.kind = 'subnet' AND r.backup_node_id IS NOT NULL THEN r.active_node_id ELSE r.via_node_id END AS via_node_id,
       r.backup_node_id
FROM routes r WHERE r.enabled AND r.approved AND (
    r.kind = 'exit' OR EXISTS (SELECT 1 FROM node_networks m WHERE m.network_id = r.network_id AND m.node_id =
      CASE WHEN r.kind = 'subnet' AND r.backup_node_id IS NOT NULL THEN r.active_node_id ELSE r.via_node_id END));
