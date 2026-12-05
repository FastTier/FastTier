"""Exercise the shared grant migration against a private SQLite database."""
import sqlite3
import unittest
from pathlib import Path


class GrantTest(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        self.db = db
        db.execute('PRAGMA foreign_keys=ON')
        migrations = sorted((Path(__file__).resolve().parents[1] / 'migrations').glob('*.sql'))
        for migration in migrations:
            if migration.name.startswith('0036_'):
                break
            db.executescript(migration.read_text(encoding='utf-8'))
        db.execute("INSERT INTO users(id,created_at) VALUES('u',0)")
        for org in ('a','b'):
            db.execute('INSERT INTO organizations(id,slug,name,created_at) VALUES(?,?,?,0)', (org,org,org))
            db.execute("INSERT INTO org_members(org_id,user_id,role,created_at) VALUES(?,'u','member',0)",(org,))
            db.execute("INSERT INTO nodes(id,org_id,name,token_hash,created_at) VALUES(?,?,'fixture',?,0)",(org,org,org))
            for group in ('one','two'):
                db.execute('INSERT INTO member_groups(org_id,id,name) VALUES(?,?,?)',(org,group,group))
            db.execute("INSERT INTO group_devices(org_id,group_id,device_id) VALUES(?,'one',?)",(org,org))
        db.execute("INSERT INTO group_members VALUES('a','one','u'),('b','two','u')")
        for migration in migrations:
            if migration.name >= '0036_':
                db.executescript(migration.read_text(encoding='utf-8'))

    def grants(self):
        return self.db.execute('SELECT * FROM member_local_ssh_grants').fetchall()

    def test_upgrade_and_scope(self):
        self.assertEqual(self.grants(), [])
        self.db.execute('UPDATE group_devices SET local_ssh=1')
        self.assertEqual(self.grants(), [('a','one','u','a')])
        self.db.execute("UPDATE org_members SET status='suspended' WHERE org_id='a'")
        self.assertEqual(self.grants(), [])

    def test_membership_revocation_closes_only_affected_sessions(self):
        for change in ("UPDATE org_members SET status='suspended'", "UPDATE org_members SET role='member'", "DELETE FROM org_members"):
            with self.subTest(change=change):
                self.db.execute('SAVEPOINT scenario')
                try:
                    self.db.execute("UPDATE org_members SET role='network_admin' WHERE org_id='a'")
                    for org, status in [('a','open'), ('a','pending'), ('b','open')]:
                        self.db.execute("INSERT INTO ssh_sessions(id,org_id,device_id,user_id,target,status,created_at) VALUES(?,?,?,'u','localhost',?,0)", (org+status, org, org, status))
                    self.db.execute(change + " WHERE org_id='a' AND user_id='u'")
                    self.db.execute("UPDATE org_members SET status='active', role='network_admin' WHERE org_id='a'")
                    self.db.execute("UPDATE ssh_sessions SET status='open' WHERE org_id='a'")
                    self.assertEqual(self.db.execute('SELECT id,status FROM ssh_sessions ORDER BY id').fetchall(), [('aopen','closed'), ('apending','closed'), ('bopen','open')])
                finally:
                    self.db.execute('ROLLBACK TO scenario')
                    self.db.execute('RELEASE scenario')

    def test_last_grant_closes_live_sessions(self):
        db = self.db
        db.execute("UPDATE nodes SET local_ssh_ready=1 WHERE id='a'")
        db.execute("UPDATE group_devices SET local_ssh=1 WHERE org_id='a'")
        db.execute("INSERT INTO group_members VALUES('a','two','u')")
        db.execute("INSERT INTO group_devices VALUES('a','two','a',1)")
        for status in ('open', 'pending'):
            db.execute("INSERT INTO ssh_sessions(id,org_id,device_id,user_id,target,status,created_at,mode) VALUES(?,'a','a','u','127.0.0.1',?,0,'member_local')", (status,status))
        db.execute("DELETE FROM group_members WHERE org_id='a' AND group_id='one'")
        self.assertEqual(db.execute('SELECT count(*) FROM authorized_local_ssh_sessions').fetchone()[0], 2)
        for change in ("DELETE FROM member_groups WHERE org_id='a' AND id='two'", "UPDATE group_devices SET local_ssh=0", "DELETE FROM group_devices", "UPDATE nodes SET status='disabled'", "UPDATE nodes SET local_ssh_ready=0", "UPDATE users SET status='disabled'"):
            with self.subTest(change=change):
                db.execute('SAVEPOINT revoke')
                try:
                    db.execute(change)
                    self.assertEqual(db.execute("SELECT count(*) FROM ssh_sessions WHERE status='closed'").fetchone()[0], 2)
                finally:
                    db.execute('ROLLBACK TO revoke')
                    db.execute('RELEASE revoke')

    def test_revocation_and_rebinding(self):
        self.db.execute("UPDATE group_devices SET local_ssh=1 WHERE org_id='a'")
        self.assertTrue(self.grants())
        self.db.execute("UPDATE group_devices SET local_ssh=0 WHERE org_id='a'")
        self.assertEqual(self.grants(), [])
        self.db.execute("UPDATE group_devices SET local_ssh=1 WHERE org_id='a'")
        self.db.execute("DELETE FROM group_devices WHERE org_id='a'")
        self.db.execute("INSERT INTO group_devices(org_id,group_id,device_id) VALUES('a','one','a')")
        self.assertEqual(self.grants(), [])


if __name__ == '__main__':
    unittest.main()
