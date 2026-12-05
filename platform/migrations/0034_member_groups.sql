CREATE TABLE member_groups (
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY(org_id,id), UNIQUE(org_id,name)
);
CREATE TABLE group_members (
  org_id TEXT NOT NULL, group_id TEXT NOT NULL, user_id TEXT NOT NULL,
  PRIMARY KEY(org_id,group_id,user_id),
  FOREIGN KEY(org_id,group_id) REFERENCES member_groups(org_id,id) ON DELETE CASCADE,
  FOREIGN KEY(org_id,user_id) REFERENCES org_members(org_id,user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX nodes_org_device ON nodes(org_id,id);
CREATE TABLE group_devices (
  org_id TEXT NOT NULL, group_id TEXT NOT NULL, device_id TEXT NOT NULL,
  PRIMARY KEY(org_id,group_id,device_id),
  FOREIGN KEY(org_id,group_id) REFERENCES member_groups(org_id,id) ON DELETE CASCADE,
  FOREIGN KEY(org_id,device_id) REFERENCES nodes(org_id,id) ON DELETE CASCADE
);
CREATE INDEX group_members_user ON group_members(org_id,user_id);
CREATE VIEW member_device_reads AS
  SELECT DISTINCT m.org_id,m.user_id,d.device_id FROM group_members m
  JOIN group_devices d ON d.org_id=m.org_id AND d.group_id=m.group_id;
