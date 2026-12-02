-- Payment gateway top-ups. A payment is created pending when an organization asks to pay,
-- and is credited to the wallet exactly once when the gateway's signed notification arrives.

CREATE TABLE payments (
  id           TEXT PRIMARY KEY,           -- also the merchant order number sent to the gateway
  org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id      TEXT NOT NULL REFERENCES users(id),
  provider     TEXT NOT NULL,              -- 'epay'
  channel      TEXT NOT NULL,              -- 'alipay' | 'wxpay' | ...
  amount_cents INTEGER NOT NULL,
  status       TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'paid'
  provider_ref TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  paid_at      INTEGER
);
CREATE INDEX payments_org ON payments(org_id, created_at);
