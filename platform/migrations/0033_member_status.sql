ALTER TABLE org_members ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended'));

CREATE VIEW effective_terminals AS
SELECT t.* FROM terminals t WHERE NOT EXISTS (
  SELECT 1 FROM org_members m WHERE m.org_id = t.org_id AND m.user_id = t.user_id AND m.status = 'suspended'
);

CREATE TRIGGER org_members_keep_owner_update BEFORE UPDATE OF role, status ON org_members
WHEN OLD.role = 'owner' AND OLD.status = 'active' AND (NEW.role <> 'owner' OR NEW.status <> 'active')
AND NOT EXISTS (SELECT 1 FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = OLD.org_id AND m.user_id <> OLD.user_id AND m.role = 'owner' AND m.status = 'active' AND u.status = 'active')
BEGIN SELECT RAISE(ABORT, 'last_owner'); END;

CREATE TRIGGER org_members_keep_owner_delete BEFORE DELETE ON org_members
WHEN OLD.role = 'owner' AND OLD.status = 'active' AND EXISTS (SELECT 1 FROM organizations WHERE id = OLD.org_id)
AND NOT EXISTS (SELECT 1 FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = OLD.org_id AND m.user_id <> OLD.user_id AND m.role = 'owner' AND m.status = 'active' AND u.status = 'active')
BEGIN SELECT RAISE(ABORT, 'last_owner'); END;
