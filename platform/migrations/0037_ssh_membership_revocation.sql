-- A late device response cannot reopen a session after revocation.
CREATE TRIGGER ssh_closed_is_final BEFORE UPDATE OF status ON ssh_sessions
WHEN OLD.status = 'closed' AND NEW.status <> 'closed'
BEGIN SELECT RAISE(IGNORE); END;

-- End this user's sessions only in the organization whose access changed.
CREATE TRIGGER close_ssh_on_membership_update AFTER UPDATE OF status, role ON org_members
WHEN (NEW.status = 'suspended' AND OLD.status <> NEW.status)
  OR (OLD.role IN ('owner','admin','network_admin') AND NEW.role NOT IN ('owner','admin','network_admin'))
BEGIN
  UPDATE ssh_sessions SET status = 'closed', closed_at = CAST(strftime('%s','now') AS INTEGER)
  WHERE org_id = OLD.org_id AND user_id = OLD.user_id AND status IN ('pending','open');
END;

CREATE TRIGGER close_ssh_on_membership_delete AFTER DELETE ON org_members
BEGIN
  UPDATE ssh_sessions SET status = 'closed', closed_at = CAST(strftime('%s','now') AS INTEGER)
  WHERE org_id = OLD.org_id AND user_id = OLD.user_id AND status IN ('pending','open');
END;
