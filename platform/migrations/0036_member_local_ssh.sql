-- Device visibility alone never grants shell access. Removing the device
-- binding deletes its operation grant; a fresh binding starts disabled.
ALTER TABLE group_devices ADD COLUMN local_ssh INTEGER NOT NULL DEFAULT 0 CHECK(local_ssh IN (0,1));
CREATE VIEW member_local_ssh_grants AS
SELECT d.org_id,d.group_id,m.user_id,d.device_id
FROM group_devices d
JOIN group_members m ON m.org_id=d.org_id AND m.group_id=d.group_id
JOIN org_members om ON om.org_id=m.org_id AND om.user_id=m.user_id
JOIN users u ON u.id=m.user_id
JOIN nodes n ON n.org_id=d.org_id AND n.id=d.device_id
WHERE d.local_ssh=1 AND om.status='active' AND u.status='active' AND n.status='active';
