-- Billing: product catalogue, per-organization wallet, orders, subscriptions and redeem codes.
--
-- Money is stored as integer cents. A subscription row grants entitlements until
-- `expires_at` (NULL = never expires). Entitlements are only enforced when the
-- `billing_enforce` setting is '1'.

CREATE TABLE products (
  id          TEXT PRIMARY KEY,
  code        TEXT NOT NULL UNIQUE,
  kind        TEXT NOT NULL,             -- 'plan' | 'addon'
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price_cents INTEGER NOT NULL,
  months      INTEGER NOT NULL DEFAULT 1, -- length of one period in 30-day months; 0 = one-off, never expires
  payload     TEXT NOT NULL,             -- plan: Entitlements JSON; addon: {"kind","amount"} or {"kind":"feature","name"}
  active      INTEGER NOT NULL DEFAULT 1,
  sort        INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL
);

CREATE TABLE wallets (
  org_id        TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  balance_cents INTEGER NOT NULL DEFAULT 0 CHECK (balance_cents >= 0),
  updated_at    INTEGER NOT NULL
);

CREATE TABLE wallet_ledger (
  id            TEXT PRIMARY KEY,
  org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  delta_cents   INTEGER NOT NULL,
  balance_after INTEGER NOT NULL,
  kind          TEXT NOT NULL,           -- 'redeem' | 'adjust' | 'purchase' | 'refund'
  ref           TEXT NOT NULL DEFAULT '',
  note          TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL
);
CREATE INDEX wallet_ledger_org ON wallet_ledger(org_id, created_at);

CREATE TABLE orders (
  id             TEXT PRIMARY KEY,
  org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
  product_id     TEXT NOT NULL REFERENCES products(id),
  product_name   TEXT NOT NULL,
  qty            INTEGER NOT NULL,
  periods        INTEGER NOT NULL,
  subtotal_cents INTEGER NOT NULL,
  discount_cents INTEGER NOT NULL DEFAULT 0,
  total_cents    INTEGER NOT NULL,
  status         TEXT NOT NULL DEFAULT 'paid',
  created_at     INTEGER NOT NULL
);
CREATE INDEX orders_org ON orders(org_id, created_at);

CREATE TABLE subscriptions (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  product_id TEXT NOT NULL REFERENCES products(id),
  order_id   TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  qty        INTEGER NOT NULL DEFAULT 1,
  starts_at  INTEGER NOT NULL,
  expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX subscriptions_org ON subscriptions(org_id);

CREATE TABLE redeem_codes (
  id         TEXT PRIMARY KEY,
  code_hash  TEXT NOT NULL UNIQUE,
  cents      INTEGER NOT NULL CHECK (cents > 0),
  max_uses   INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  note       TEXT NOT NULL DEFAULT '',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE redemptions (
  code_id     TEXT NOT NULL REFERENCES redeem_codes(id) ON DELETE CASCADE,
  org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id     TEXT REFERENCES users(id) ON DELETE SET NULL,
  redeemed_at INTEGER NOT NULL,
  PRIMARY KEY (code_id, org_id)
);
