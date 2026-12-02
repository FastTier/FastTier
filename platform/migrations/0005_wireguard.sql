-- WireGuard terminals: the UDP port on which a node's WireGuard portal listens.
-- The node's WireGuard public key is the existing `nodes.public_key` column.

ALTER TABLE nodes ADD COLUMN wg_port INTEGER NOT NULL DEFAULT 51820;
