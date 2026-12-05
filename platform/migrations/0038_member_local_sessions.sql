ALTER TABLE nodes ADD COLUMN local_ssh_ready INTEGER NOT NULL DEFAULT 0 CHECK(local_ssh_ready IN (0,1));
ALTER TABLE ssh_sessions ADD COLUMN mode TEXT NOT NULL DEFAULT 'manager' CHECK(mode IN ('manager','member_local'));
ALTER TABLE ssh_sessions ADD COLUMN claimed INTEGER NOT NULL DEFAULT 0 CHECK(claimed IN (0,1));

CREATE VIEW ready_local_ssh_grants AS
SELECT DISTINCT g.org_id,g.user_id,g.device_id FROM member_local_ssh_grants g
JOIN nodes n ON n.org_id=g.org_id AND n.id=g.device_id WHERE n.local_ssh_ready=1;

CREATE VIEW authorized_local_ssh_sessions AS
SELECT x.id FROM ssh_sessions x JOIN ready_local_ssh_grants g
ON g.org_id=x.org_id AND g.device_id=x.device_id AND g.user_id=x.user_id WHERE x.mode='member_local';

CREATE TRIGGER close_ssh_on_device_grant_update AFTER UPDATE OF local_ssh ON group_devices
WHEN OLD.local_ssh=1 AND NEW.local_ssh=0 BEGIN
  UPDATE ssh_sessions SET status='closed',closed_at=CAST(strftime('%s','now') AS INTEGER) WHERE org_id=OLD.org_id AND device_id=OLD.device_id AND mode='member_local' AND status IN ('open','pending') AND id NOT IN (SELECT id FROM authorized_local_ssh_sessions);
END;
CREATE TRIGGER close_ssh_on_device_grant_delete AFTER DELETE ON group_devices BEGIN
  UPDATE ssh_sessions SET status='closed',closed_at=CAST(strftime('%s','now') AS INTEGER) WHERE org_id=OLD.org_id AND device_id=OLD.device_id AND mode='member_local' AND status IN ('open','pending') AND id NOT IN (SELECT id FROM authorized_local_ssh_sessions);
END;
CREATE TRIGGER close_ssh_on_group_leave AFTER DELETE ON group_members BEGIN
  UPDATE ssh_sessions SET status='closed',closed_at=CAST(strftime('%s','now') AS INTEGER) WHERE org_id=OLD.org_id AND user_id=OLD.user_id AND mode='member_local' AND status IN ('open','pending') AND id NOT IN (SELECT id FROM authorized_local_ssh_sessions);
END;
CREATE TRIGGER close_ssh_on_node_disable AFTER UPDATE OF status,local_ssh_ready ON nodes
WHEN NEW.status<>'active' OR (OLD.local_ssh_ready=1 AND NEW.local_ssh_ready=0) BEGIN
  UPDATE ssh_sessions SET status='closed',closed_at=CAST(strftime('%s','now') AS INTEGER) WHERE device_id=OLD.id AND mode='member_local' AND status IN ('open','pending');
END;
CREATE TRIGGER close_ssh_on_user_disable AFTER UPDATE OF status ON users WHEN NEW.status<>'active' BEGIN
  UPDATE ssh_sessions SET status='closed',closed_at=CAST(strftime('%s','now') AS INTEGER) WHERE user_id=OLD.id AND mode='member_local' AND status IN ('open','pending');
END;
