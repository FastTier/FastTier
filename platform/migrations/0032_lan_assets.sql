CREATE TABLE lan_assets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  network_id TEXT NOT NULL,
  gateway_id TEXT NOT NULL,
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  mac TEXT,
  FOREIGN KEY (gateway_id, network_id) REFERENCES node_networks(node_id, network_id) ON DELETE CASCADE,
  UNIQUE (network_id, address)
);
CREATE INDEX lan_assets_org_name ON lan_assets(org_id, name);
