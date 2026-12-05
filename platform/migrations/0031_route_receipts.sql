ALTER TABLE routes ADD COLUMN generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE routes ADD COLUMN receipt_generation INTEGER;
ALTER TABLE routes ADD COLUMN receipt_status TEXT CHECK (receipt_status IN ('applied', 'failed'));
ALTER TABLE routes ADD COLUMN receipt_at INTEGER;

CREATE TRIGGER route_configuration_changed AFTER UPDATE OF approved, enabled, cidr, mapped_cidr, via_node_id ON routes
WHEN OLD.approved IS NOT NEW.approved OR OLD.enabled IS NOT NEW.enabled OR OLD.cidr IS NOT NEW.cidr OR OLD.mapped_cidr IS NOT NEW.mapped_cidr OR OLD.via_node_id IS NOT NEW.via_node_id
BEGIN
    UPDATE routes SET generation = generation + 1 WHERE id = NEW.id;
END;

CREATE TRIGGER route_gateway_left AFTER DELETE ON node_networks
BEGIN
    UPDATE routes SET generation = generation + 1 WHERE network_id = OLD.network_id AND via_node_id = OLD.node_id;
END;
