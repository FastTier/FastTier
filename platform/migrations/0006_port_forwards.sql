-- Service tunnelling: an edge node listens on a public port and forwards the
-- traffic through the virtual network to a target address.

CREATE TABLE port_forwards (
  id          TEXT PRIMARY KEY,
  network_id  TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  proto       TEXT NOT NULL,          -- tcp | udp
  public_port INTEGER NOT NULL,
  target_ip   TEXT NOT NULL,
  target_port INTEGER NOT NULL,
  label       TEXT NOT NULL DEFAULT '',
  enabled     INTEGER NOT NULL DEFAULT 1,
  created_at  INTEGER NOT NULL
);
CREATE INDEX port_forwards_network ON port_forwards(network_id);
CREATE UNIQUE INDEX port_forwards_listen ON port_forwards(node_id, proto, public_port);
