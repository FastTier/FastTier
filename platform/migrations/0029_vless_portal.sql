-- VLESS terminal entry: the TCP port a node's VLESS portal listens on. NULL
-- means the node serves no portal, which is the default.
ALTER TABLE nodes ADD COLUMN vless_port INTEGER;
