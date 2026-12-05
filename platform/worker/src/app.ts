import { Hono, type Context } from "hono";
import { directoryBrowse } from './directory-browse';
import { streamSSE } from "hono/streaming";
import { hashPassword, randomToken, sha256Hex, verifyPassword } from "./crypto";
import { exec, many, one, type D1Like } from "./db";
import type { Domain } from "./domain";
import controlSpec from "../../spec/control-v2.json";

export interface Deps {
  db: D1Like;
  domain: Domain;
  backend: string;
  now?: () => number;
}

type Role = "owner" | "admin" | "network_admin" | "billing_admin" | "auditor" | "member";
const ROLES: Role[] = ["owner", "admin", "network_admin", "billing_admin", "auditor", "member"];
const MANAGE: Role[] = ["owner", "admin"];
const NETWORK: Role[] = [...MANAGE, "network_admin"];
const AUDIT: Role[] = [...MANAGE, "auditor"];
const BILLING: Role[] = [...MANAGE, "billing_admin"];
const ONLINE_WINDOW = 90;
const SESSION_TTL = 30 * 86400;
/** Longest a long-poll or event stream stays open; clients simply reconnect. */
const MAX_WAIT = 25;
const WATCH_INTERVAL_MS = 400;

class HttpError extends Error {
  constructor(public status: number, public code: string, message?: string) {
    super(message ?? code);
  }
}
const bad = (code: string, message?: string) => new HttpError(400, code, message);
const forbidden = (code = "forbidden") => new HttpError(403, code);
const notFound = (what = "not_found") => new HttpError(404, what);

export type Vars = { user: UserRow | null; session: string | null };
interface UserRow {
  id: string;
  email: string | null;
  username: string | null;
  phone: string | null;
  password_hash: string | null;
  display_name: string;
  is_super_admin: number;
  status: string;
  locale: string;
  created_at: number;
  totp_secret: string | null;
  totp_pending: string | null;
  totp_enabled: number;
}

const publicUser = (u: UserRow) => ({
  id: u.id,
  email: u.email,
  username: u.username,
  phone: u.phone,
  display_name: u.display_name,
  is_super_admin: !!u.is_super_admin,
  locale: u.locale,
  totp_enabled: !!u.totp_enabled,
});

const uuid = () => crypto.randomUUID();
const json = (text: string, fallback: unknown = []) => {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
};

function str(body: any, key: string, opts: { required?: boolean; max?: number } = {}): string | undefined {
  const value = body?.[key];
  if (value === undefined || value === null || value === "") {
    if (opts.required) throw bad("invalid_request", `${key} is required`);
    return undefined;
  }
  if (typeof value !== "string") throw bad("invalid_request", `${key} must be a string`);
  if (value.length > (opts.max ?? 256)) throw bad("invalid_request", `${key} is too long`);
  return value;
}

/** Same shape rule as the Rust backend: one `@`, a dotted domain, no whitespace. */
function validEmail(value: string): boolean {
  const at = value.indexOf("@");
  if (at <= 0 || at !== value.lastIndexOf("@")) return false;
  const domain = value.slice(at + 1);
  return domain.includes(".") && !domain.startsWith(".") && !domain.endsWith(".")
    && !domain.includes("..") && !/\s/.test(value);
}

/** Optional `+`, then 6–20 digits, matching the Rust backend. */
function validPhone(value: string): boolean {
  return /^\d{6,20}$/.test(value.startsWith("+") ? value.slice(1) : value);
}

const b64url = (data: string | Uint8Array | ArrayBuffer): string => {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data)
    : data instanceof Uint8Array ? data : new Uint8Array(data);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const unb64url = (text: string): Uint8Array => {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
};

function flag(body: any, key: string): number | undefined {
  const value = body?.[key];
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") throw bad("invalid_request", `${key} must be a boolean`);
  return value ? 1 : 0;
}

export function createApp(deps: Deps) {
  const { db, domain } = deps;
  const now = () => deps.now?.() ?? Math.floor(Date.now() / 1000);
  const app = new Hono<{ Variables: Vars }>();
  const api = new Hono<{ Variables: Vars }>();

  const call = <T>(op: string, input: unknown): T => {
    const result = domain.call<T>(op, input);
    if ("error" in result) throw bad("invalid_request", result.error);
    return result.ok;
  };

  /** Longest lifetime a join key may give a temporary device: thirty days. */
  const MAX_DEVICE_TTL = 30 * 86400;

  /** Removes devices whose temporary lifetime ran out; returns counts by kind. */
  async function sweepExpired(): Promise<{ node: number; terminal: number }> {
    const at = now();
    const out = { node: 0, terminal: 0 };
    for (const [table, kind] of [["nodes", "node"], ["terminals", "terminal"]] as const) {
      const rows = await many<any>(db, `SELECT id, org_id FROM ${table} WHERE expires_at IS NOT NULL AND expires_at <= ?`, at);
      for (const row of rows) await audit(row.org_id, null, "device.expire", kind, row.id, { reason: "temporary" });
      const res = await exec(db, `DELETE FROM ${table} WHERE expires_at IS NOT NULL AND expires_at <= ?`, at);
      for (const orgId of [...new Set(rows.map((row) => row.org_id))]) await bump(orgId);
      out[kind] = res.meta.changes;
    }
    return out;
  }

  /** `null` or `0` clears a device lifetime; a positive number of seconds sets it. */
  const expiryValue = (value: unknown): number | null => {
    if (value === undefined || value === null || value === 0) return null;
    const secs = Number(value);
    if (!Number.isInteger(secs) || secs < 1 || secs > MAX_DEVICE_TTL) throw bad("invalid_request", "expires_in");
    return now() + secs;
  };

  /**
   * Runs a device write once per `Idempotency-Key`, replaying the first
   * response for a day. A retried report must not credit usage twice and a
   * retried job result must not race the first answer.
   */
  async function idempotent(c: Context<{ Variables: Vars }>, kind: string, deviceId: string, work: () => Promise<Response>): Promise<Response> {
    const nonce = (c.req.header("idempotency-key") ?? c.req.header("x-idempotency-key") ?? "").trim();
    if (!nonce) return work();
    if (nonce.length < 8 || nonce.length > 128 || !/^[\x21-\x7e]+$/.test(nonce)) throw bad("invalid_idempotency_key");
    const at = now();
    await exec(db, "DELETE FROM device_nonces WHERE expires_at <= ?", at);
    await exec(db, "DELETE FROM device_nonces WHERE status = 0 AND created_at <= ?", at - 300);
    const reserved = await exec(db, "INSERT OR IGNORE INTO device_nonces (device_kind, device_id, nonce, status, created_at, expires_at) VALUES (?,?,?,0,?,?)", kind, deviceId, nonce, at, at + 86400);
    if (!reserved.meta.changes) {
      const row = await one<any>(db, "SELECT status, response FROM device_nonces WHERE device_kind = ? AND device_id = ? AND nonce = ?", kind, deviceId, nonce);
      if (!row?.status || typeof row.response !== "string") throw new HttpError(409, "idempotency_in_progress");
      return new Response(row.response, { status: row.status, headers: { "content-type": "application/json" } });
    }
    let response: Response;
    try {
      response = await work();
    } catch (error) {
      await exec(db, "DELETE FROM device_nonces WHERE device_kind = ? AND device_id = ? AND nonce = ?", kind, deviceId, nonce);
      throw error;
    }
    if (response.ok) {
      await exec(db, "UPDATE device_nonces SET status = ?, response = ? WHERE device_kind = ? AND device_id = ? AND nonce = ?", response.status, await response.clone().text(), kind, deviceId, nonce);
    } else {
      await exec(db, "DELETE FROM device_nonces WHERE device_kind = ? AND device_id = ? AND nonce = ?", kind, deviceId, nonce);
    }
    return response;
  }

  async function audit(orgId: string | null, actor: string | null, action: string, kind = "", id = "", detail: unknown = {}) {
    await exec(
      db,
      "INSERT INTO audit_logs (id, org_id, actor_user_id, action, target_kind, target_id, detail, created_at) VALUES (?,?,?,?,?,?,?,?)",
      uuid(), orgId, actor, action, kind, id, JSON.stringify(detail), now(),
    );
  }

  const bump = (orgId: string) => exec(db, "UPDATE organizations SET revision = revision + 1 WHERE id = ?", orgId);

  async function createSession(userId: string, userAgent: string) {
    const token = randomToken();
    await exec(
      db,
      "INSERT INTO sessions (token_hash, user_id, expires_at, created_at, user_agent) VALUES (?,?,?,?,?)",
      await sha256Hex(token), userId, now() + SESSION_TTL, now(), userAgent.slice(0, 200),
    );
    return token;
  }

  function bearer(c: Context): string | null {
    const header = c.req.header("authorization");
    if (header?.toLowerCase().startsWith("bearer ")) return header.slice(7).trim();
    const cookie = c.req.header("cookie")?.match(/(?:^|;\s*)ft_session=([^;]+)/);
    return cookie?.[1] ?? null;
  }

  app.onError((error, c) => {
    if (error instanceof HttpError) {
      return c.json({ error: { code: error.code, message: error.message } }, error.status as any);
    }
    if (/\blast_owner\b/.test(error.message)) return c.json({ error: { code: "last_owner", message: "last_owner" } }, 400);
    console.error(error);
    return c.json({ error: { code: "internal", message: "internal error" } }, 500);
  });

  api.use("*", async (c, next) => {
    c.set("user", null);
    c.set("session", null);
    const token = bearer(c);
    if (token) {
      const hash = await sha256Hex(token);
      const row = await one<UserRow>(
        db,
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'active'",
        hash, now(),
      );
      if (row) {
        c.set("user", row);
        c.set("session", hash);
      } else {
        // A personal API token authenticates like a session but cannot be logged out.
        const tagged = await one<UserRow>(
          db,
          "SELECT u.* FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?) AND u.status = 'active'",
          hash, now(),
        );
        if (tagged) {
          await exec(db, "UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?", now(), hash);
          c.set("user", tagged);
        }
      }
    }
    await next();
  });

  const requireUser = (c: Context<{ Variables: Vars }>): UserRow => {
    const user = c.get("user");
    if (!user) throw new HttpError(401, "unauthorized");
    return user;
  };

  async function effectiveRole(orgId: string, user: { id: string; is_super_admin: number }): Promise<Role | null> {
    const member = await one<{ role: Role; status: string }>(db, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", orgId, user.id);
    if (member?.status === "suspended") return null;
    return user.is_super_admin ? "owner" : member?.role ?? null;
  }

  async function orgAccess(c: Context<{ Variables: Vars }>, orgId: string, allowed: Role[] | "any" = "any") {
    const user = requireUser(c);
    const org = await one<any>(db, "SELECT * FROM organizations WHERE id = ?", orgId);
    if (!org) throw notFound("org_not_found");
    const role = await effectiveRole(orgId, user);
    if (!role) throw notFound("org_not_found");
    if (allowed !== "any" && !allowed.includes(role)) throw forbidden();
    return { user, org, role };
  }

  const orgView = (o: any) => ({
    id: o.id,
    slug: o.slug,
    name: o.name,
    hidden: !!o.hidden,
    self_enroll: !!o.self_enroll,
    allow_pending: !!o.allow_pending,
    max_terminals_per_user: o.max_terminals_per_user,
    device_key_days: o.device_key_days,
    revision: o.revision,
  });

  // ---------------------------------------------------------------- health
  api.get("/health", (c) => c.json({ status: "ok", backend: deps.backend }));
  api.get("/openapi.json", (c) => c.json(controlSpec));

  // ------------------------------------------------------------------ auth
  api.post("/auth/register", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    await requireCaptcha(body);
    const email = str(body, "email")?.toLowerCase();
    const username = str(body, "username", { max: 64 })?.toLowerCase();
    const password = str(body, "password", { required: true, max: 256 })!;
    if (!email && !username) throw bad("invalid_request", "email or username is required");
    if (email && !validEmail(email)) throw bad("invalid_email");
    if (username && !/^[a-z0-9_.-]{3,64}$/.test(username)) throw bad("invalid_username");
    if (password.length < 8) throw bad("weak_password", "password must be at least 8 characters");

    const total = (await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM users"))!.n;
    const policy = (await one<{ value: string }>(db, "SELECT value FROM settings WHERE key = 'registration'"))?.value ?? "open";
    const inviteCode = str(body, "invite_code");
    let invite: any = null;
    if (inviteCode) invite = await usableInvite(inviteCode);
    if (total > 0 && policy === "closed") throw forbidden("registration_closed");
    if (total > 0 && policy === "invite_only" && !invite) throw forbidden("invite_required");

    if (email && (await one(db, "SELECT 1 FROM users WHERE email = ?", email))) throw new HttpError(409, "email_taken");
    if (username && (await one(db, "SELECT 1 FROM users WHERE username = ?", username))) throw new HttpError(409, "username_taken");

    const id = uuid();
    await exec(
      db,
      "INSERT INTO users (id, email, username, password_hash, display_name, is_super_admin, created_at) VALUES (?,?,?,?,?,?,?)",
      id, email ?? null, username ?? null, await hashPassword(password),
      str(body, "display_name") ?? username ?? email ?? "", total === 0 ? 1 : 0, now(),
    );
    if (invite) await consumeInvite(invite, id);
    const user = (await one<UserRow>(db, "SELECT * FROM users WHERE id = ?", id))!;
    const token = await createSession(id, c.req.header("user-agent") ?? "");
    return c.json({ token, user: publicUser(user) }, 201);
  });

  async function findUser(identifier: string): Promise<UserRow | null> {
    const id = identifier.toLowerCase();
    return one<UserRow>(db, "SELECT * FROM users WHERE (email = ? OR username = ? OR phone = ?) AND status = 'active'", id, id, identifier);
  }

  async function authenticate(identifier: string, password: string): Promise<UserRow> {
    const user = await findUser(identifier);
    if (!user || !(await verifyPassword(password, user.password_hash))) throw new HttpError(401, "invalid_credentials");
    return user;
  }

  api.get("/auth/captcha", async (c) => {
    const siteKey = (await setting("turnstile_site_key")) ?? "";
    const enabled = (await setting("captcha_provider")) === "turnstile" && siteKey !== "";
    return c.json({ enabled, site_key: siteKey, script_url: (await setting("turnstile_script_url")) ?? "" });
  });

  api.post("/auth/login", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    await requireCaptcha(body);
    const user = await authenticate(str(body, "identifier", { required: true })!, str(body, "password", { required: true })!);
    if (user.totp_enabled) {
      const code = str(body, "totp", { max: 16 });
      if (!code) throw new HttpError(401, "totp_required");
      const { ok } = call<{ ok: boolean }>("totp.verify", { secret: user.totp_secret ?? "", code, at: now() });
      if (!ok) throw new HttpError(401, "invalid_totp");
    }
    const token = await createSession(user.id, c.req.header("user-agent") ?? "");
    return c.json({ token, user: publicUser(user) });
  });

  const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  const otpauthUrl = (secret: string, account: string) =>
    `otpauth://totp/${encodeURIComponent(`FastTier:${account}`)}?secret=${secret}&issuer=FastTier&algorithm=SHA1&digits=6&period=30`;

  // ---------------------------------------------------------------- passkeys
  // Registration and sign-in ceremonies: the browser speaks WebAuthn, both
  // backends verify the CBOR attestation and the ES256 assertion themselves.
  type CborValue = number | string | boolean | null | Uint8Array | CborValue[] | Map<CborValue, CborValue>;

  function cborAt(bytes: Uint8Array, offset: number): { value: CborValue; offset: number } {
    const initial = bytes[offset];
    if (initial === undefined) throw bad("invalid_attestation", "truncated CBOR");
    const major = initial >> 5;
    const info = initial & 0x1f;
    const read = (size: number) => {
      if (offset + size >= bytes.length) throw bad("invalid_attestation", "truncated CBOR");
      let value = 0;
      for (let index = 1; index <= size; index++) value = value * 256 + bytes[offset + index];
      return value;
    };
    if (major === 7) {
      if (info === 20) return { value: false, offset: offset + 1 };
      if (info === 21) return { value: true, offset: offset + 1 };
      if (info === 22 || info === 23) return { value: null, offset: offset + 1 };
      throw bad("invalid_attestation", "unsupported CBOR value");
    }
    let length: number;
    let position: number;
    if (info < 24) { length = info; position = offset + 1; }
    else if (info === 24) { length = read(1); position = offset + 2; }
    else if (info === 25) { length = read(2); position = offset + 3; }
    else if (info === 26) { length = read(4); position = offset + 5; }
    else if (info === 27) { length = read(8); position = offset + 9; }
    else throw bad("invalid_attestation", "unsupported CBOR length");
    switch (major) {
      case 0:
        return { value: length, offset: position };
      case 1:
        return { value: -1 - length, offset: position };
      case 2:
        if (position + length > bytes.length) throw bad("invalid_attestation", "truncated CBOR");
        return { value: bytes.slice(position, position + length), offset: position + length };
      case 3:
        if (position + length > bytes.length) throw bad("invalid_attestation", "truncated CBOR");
        return { value: new TextDecoder().decode(bytes.slice(position, position + length)), offset: position + length };
      case 4: {
        const items: CborValue[] = [];
        let cursor = position;
        for (let index = 0; index < length; index++) {
          const item = cborAt(bytes, cursor);
          items.push(item.value);
          cursor = item.offset;
        }
        return { value: items, offset: cursor };
      }
      case 5: {
        const entries = new Map<CborValue, CborValue>();
        let cursor = position;
        for (let index = 0; index < length; index++) {
          const key = cborAt(bytes, cursor);
          const item = cborAt(bytes, key.offset);
          entries.set(key.value, item.value);
          cursor = item.offset;
        }
        return { value: entries, offset: cursor };
      }
      case 6:
        return cborAt(bytes, position);
      default:
        throw bad("invalid_attestation", "unsupported CBOR tag");
    }
  }

  function concatBytes(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
    let offset = 0;
    for (const part of parts) { out.set(part, offset); offset += part.length; }
    return out;
  }

  function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((value, index) => value === b[index]);
  }

  function hostOf(origin: string): string | null {
    const rest = origin.split("://")[1];
    if (!rest) return null;
    const host = rest.split(/[/?#]/)[0] ?? "";
    if (!host || host.startsWith("[")) return null;
    return host.split(":")[0] ?? null;
  }

  async function passkeyConfig() {
    const rpId = await setting("passkey_rp_id");
    if (!rpId) throw bad("passkey_unavailable");
    return {
      rpId,
      rpName: (await setting("passkey_rp_name")) || "FastTier",
      origin: await setting("passkey_origin"),
    };
  }

  async function newChallenge(userId: string | null, kind: string) {
    await exec(db, "DELETE FROM passkey_challenges WHERE expires_at < ?", now());
    const id = uuid();
    const challenge = randomToken();
    await exec(
      db,
      "INSERT INTO passkey_challenges (id, user_id, kind, challenge, expires_at, created_at) VALUES (?,?,?,?,?,?)",
      id, userId, kind, challenge, now() + 300, now(),
    );
    return { challengeId: id, challenge };
  }

  /** Challenges are single use: taken even when they turn out to be expired. */
  async function takeChallenge(id: string, kind: string) {
    const row = await one<any>(db, "SELECT * FROM passkey_challenges WHERE id = ? AND kind = ?", id, kind);
    await exec(db, "DELETE FROM passkey_challenges WHERE id = ?", id);
    if (!row || row.expires_at < now()) throw bad("invalid_challenge");
    return { userId: (row.user_id as string | null) ?? null, challenge: row.challenge as string };
  }

  function checkClientData(raw: Uint8Array, expected: string, challenge: string, rpId: string, origin: string | null) {
    let data: any;
    try { data = JSON.parse(new TextDecoder().decode(raw)); } catch { throw bad("invalid_client_data"); }
    if (data?.type !== expected) throw bad("invalid_client_data");
    if (data?.challenge !== challenge) throw bad("invalid_challenge");
    if (typeof data?.origin !== "string") throw bad("invalid_client_data");
    const seen = data.origin as string;
    const allowed = origin
      ? seen.replace(/\/+$/, "").toLowerCase() === origin.replace(/\/+$/, "").toLowerCase()
      : (hostOf(seen) ?? "").toLowerCase() === rpId.toLowerCase();
    if (!allowed) throw bad("invalid_origin");
  }

  async function parseAuthData(bytes: Uint8Array, rpId: string) {
    if (bytes.length < 37) throw bad("invalid_attestation");
    const expected = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
    if (!sameBytes(bytes.slice(0, 32), expected)) throw bad("invalid_rp_id");
    const flags = bytes[32];
    const count = (bytes[33] << 24) | (bytes[34] << 16) | (bytes[35] << 8) | bytes[36];
    let credential: Uint8Array | null = null;
    let cose: Map<CborValue, CborValue> | null = null;
    if (flags & 0x40) {
      if (bytes.length < 55) throw bad("invalid_attestation");
      const length = (bytes[53] << 8) | bytes[54];
      const start = 55;
      if (!length || bytes.length <= start + length) throw bad("invalid_attestation");
      credential = bytes.slice(start, start + length);
      const parsed = cborAt(bytes, start + length).value;
      if (!(parsed instanceof Map)) throw bad("invalid_attestation");
      cose = parsed;
    }
    return { flags, count, credential, cose };
  }

  function cosePublicKey(entries: Map<CborValue, CborValue>) {
    const kty = entries.get(1);
    const alg = entries.get(3);
    const curve = entries.get(-1);
    if (kty !== 2 || alg !== -7 || curve !== 1) throw bad("unsupported_algorithm", "only ES256 P-256 credentials are accepted");
    const x = entries.get(-2);
    const y = entries.get(-3);
    if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) throw bad("invalid_attestation");
    return { x, y };
  }

  const passkeyView = (row: any) => ({
    id: row.id, name: row.name, aaguid: row.aaguid, transports: json(row.transports, []),
    sign_count: row.sign_count, created_at: row.created_at, last_used_at: row.last_used_at,
  });

  api.get("/auth/passkeys/meta", async (c) => {
    const rpId = (await setting("passkey_rp_id")) ?? "";
    return c.json({ enabled: rpId !== "", rp_id: rpId, rp_name: (await setting("passkey_rp_name")) || "FastTier" });
  });

  api.get("/auth/passkeys", async (c) => {
    const user = requireUser(c);
    const rows = await many<any>(db, "SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at, rowid", user.id);
    return c.json({ passkeys: rows.map(passkeyView) });
  });

  api.post("/auth/passkeys/options/register", async (c) => {
    const user = requireUser(c);
    const { rpId, rpName } = await passkeyConfig();
    const challenge = await newChallenge(user.id, "register");
    const rows = await many<any>(db, "SELECT credential_id, transports FROM passkeys WHERE user_id = ?", user.id);
    return c.json({
      challenge_id: challenge.challengeId,
      challenge: challenge.challenge,
      rp: { id: rpId, name: rpName },
      user: {
        id: b64url(new TextEncoder().encode(user.id)),
        name: user.email ?? user.username ?? "account",
        display_name: user.display_name,
      },
      exclude: rows.map((row) => ({ id: row.credential_id, transports: json(row.transports, []) })),
    });
  });

  api.post("/auth/passkeys/register", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const { rpId, origin } = await passkeyConfig();
    const pending = await takeChallenge(str(body, "challenge_id", { required: true, max: 64 })!, "register");
    if (pending.userId !== user.id) throw bad("invalid_challenge");
    const client = unb64url(str(body, "client_data_json", { required: true, max: 8192 })!);
    const attestation = unb64url(str(body, "attestation_object", { required: true, max: 8192 })!);
    checkClientData(client, "webauthn.create", pending.challenge, rpId, origin);

    const top = cborAt(attestation, 0).value;
    if (!(top instanceof Map)) throw bad("invalid_attestation");
    if (top.get("fmt") !== "none") throw bad("invalid_attestation", "only the none attestation is accepted");
    const statement = top.get("attStmt");
    if (!(statement instanceof Map) || statement.size !== 0) throw bad("invalid_attestation");
    const raw = top.get("authData");
    if (!(raw instanceof Uint8Array)) throw bad("invalid_attestation");
    const parsed = await parseAuthData(raw, rpId);
    if (!(parsed.flags & 0x01) || !(parsed.flags & 0x04)) throw bad("invalid_attestation", "user presence and verification are required");
    if (!parsed.credential || !parsed.cose) throw bad("invalid_attestation");
    const { x, y } = cosePublicKey(parsed.cose);

    const credentialId = b64url(parsed.credential);
    if (await one(db, "SELECT 1 FROM passkeys WHERE credential_id = ?", credentialId)) throw new HttpError(409, "credential_taken");
    const total = await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", user.id);
    if ((total?.n ?? 0) >= 10) throw bad("too_many_passkeys");
    const transports = Array.isArray(body?.transports)
      ? body.transports.filter((value: unknown) => typeof value === "string").slice(0, 8)
      : ["internal"];
    const id = uuid();
    await exec(
      db,
      "INSERT INTO passkeys (id, user_id, credential_id, public_key, sign_count, aaguid, transports, name, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      id, user.id, credentialId, b64url(concatBytes(x, y)), parsed.count, hex(raw.slice(37, 53)),
      JSON.stringify(transports), str(body, "name", { max: 120 }) ?? "Passkey", now(),
    );
    await audit(null, user.id, "user.passkey_add", "passkey", id);
    const row = await one<any>(db, "SELECT * FROM passkeys WHERE id = ?", id);
    return c.json({ passkey: passkeyView(row) }, 201);
  });

  api.post("/auth/passkeys/options/authenticate", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const { rpId } = await passkeyConfig();
    const identifier = str(body, "identifier", { max: 256 })?.toLowerCase();
    const user = identifier
      ? await one<any>(db, "SELECT * FROM users WHERE (email = ? OR username = ?) AND status = 'active'", identifier, identifier)
      : null;
    const challenge = await newChallenge(user?.id ?? null, "authenticate");
    // An unknown account still receives an empty list, so the endpoint cannot
    // be used to probe which addresses are registered.
    const allow = user
      ? (await many<any>(db, "SELECT credential_id, transports FROM passkeys WHERE user_id = ?", user.id))
        .map((row) => ({ id: row.credential_id, transports: json(row.transports, []) }))
      : [];
    return c.json({ challenge_id: challenge.challengeId, challenge: challenge.challenge, rp_id: rpId, allow });
  });

  /** WebAuthn signatures are DER; WebCrypto wants the raw r||s pair. */
  function derToRaw(der: Uint8Array): Uint8Array {
    const invalid = () => new HttpError(401, "invalid_assertion");
    if (der[0] !== 0x30) throw invalid();
    let offset = 2;
    if (der[1] & 0x80) offset += der[1] & 0x7f;
    const readInteger = () => {
      if (der[offset++] !== 0x02) throw invalid();
      const length = der[offset++];
      let value = der.slice(offset, offset + length);
      offset += length;
      while (value.length > 32 && value[0] === 0) value = value.slice(1);
      if (value.length > 32) throw invalid();
      const out = new Uint8Array(32);
      out.set(value, 32 - value.length);
      return out;
    };
    const r = readInteger();
    const s = readInteger();
    return concatBytes(r, s);
  }

  api.post("/auth/passkeys/authenticate", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const { rpId, origin } = await passkeyConfig();
    const pending = await takeChallenge(str(body, "challenge_id", { required: true, max: 64 })!, "authenticate");
    const client = unb64url(str(body, "client_data_json", { required: true, max: 8192 })!);
    const raw = unb64url(str(body, "authenticator_data", { required: true, max: 8192 })!);
    const signature = unb64url(str(body, "signature", { required: true, max: 2048 })!);
    const credentialId = b64url(unb64url(str(body, "id", { required: true, max: 512 })!));
    checkClientData(client, "webauthn.get", pending.challenge, rpId, origin);

    const passkey = await one<any>(db, "SELECT * FROM passkeys WHERE credential_id = ?", credentialId);
    if (!passkey) throw new HttpError(401, "invalid_assertion");
    let parsed: Awaited<ReturnType<typeof parseAuthData>>;
    try { parsed = await parseAuthData(raw, rpId); } catch { throw new HttpError(401, "invalid_assertion"); }
    if (!(parsed.flags & 0x01) || !(parsed.flags & 0x04)) throw new HttpError(401, "invalid_assertion");
    const stored = unb64url(passkey.public_key as string);
    const jwk = { kty: "EC", crv: "P-256", x: b64url(stored.slice(0, 32)), y: b64url(stored.slice(32)), ext: true };
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const message = concatBytes(raw, new Uint8Array(await crypto.subtle.digest("SHA-256", client)));
    const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(signature), message);
    if (!valid) throw new HttpError(401, "invalid_assertion");
    const previous = passkey.sign_count as number;
    if (previous !== 0 && parsed.count <= previous) throw new HttpError(401, "invalid_assertion", "the credential counter did not advance");

    const user = await one<UserRow>(db, "SELECT * FROM users WHERE id = ? AND status = 'active'", passkey.user_id);
    if (!user) throw new HttpError(401, "invalid_assertion");
    await exec(db, "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?", parsed.count, now(), passkey.id);
    const token = await createSession(user.id, c.req.header("user-agent") ?? "");
    await audit(null, user.id, "auth.passkey_login", "passkey", passkey.id);
    return c.json({ token, user: publicUser(user) });
  });

  api.delete("/auth/passkeys/:id", async (c) => {
    const user = requireUser(c);
    const res = await exec(db, "DELETE FROM passkeys WHERE id = ? AND user_id = ?", c.req.param("id"), user.id);
    if (!res.meta.changes) throw notFound("passkey_not_found");
    await audit(null, user.id, "user.passkey_remove", "passkey", c.req.param("id"));
    return c.json({ ok: true });
  });

  api.get("/auth/tokens", async (c) => {
    const user = requireUser(c);
    const tokens = await many(db, "SELECT id, name, prefix, expires_at, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC", user.id);
    return c.json({ tokens });
  });

  api.post("/auth/tokens", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 120 })!;
    const days = body?.expires_in === undefined || body?.expires_in === null
      ? null
      : Number.isInteger(body.expires_in) && body.expires_in >= 1 && body.expires_in <= 3650
        ? body.expires_in
        : (() => { throw bad("invalid_request", "expires_in is a number of days, 1 to 3650"); })();
    const token = `fta_${randomToken(32)}`;
    const id = uuid();
    await exec(
      db,
      "INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, expires_at, created_at) VALUES (?,?,?,?,?,?,?)",
      id, user.id, name, token.slice(0, 12), await sha256Hex(token), days === null ? null : now() + days * 86400, now(),
    );
    await audit(null, user.id, "token.create", "api_token", id, { name });
    return c.json({ id, token, prefix: token.slice(0, 12) }, 201);
  });

  api.delete("/auth/tokens/:id", async (c) => {
    const user = requireUser(c);
    const res = await exec(db, "DELETE FROM api_tokens WHERE id = ? AND user_id = ?", c.req.param("id"), user.id);
    if (!res.meta.changes) throw notFound();
    await audit(null, user.id, "token.delete", "api_token", c.req.param("id"));
    return c.json({ ok: true });
  });

  api.post("/auth/password/forgot", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const email = str(body, "email", { required: true, max: 256 })!.toLowerCase();
    if (!validEmail(email)) throw bad("invalid_email");
    const user = await one<any>(db, "SELECT * FROM users WHERE email = ? AND status = 'active'", email);
    if (user) {
      const recent = await one<any>(db, "SELECT * FROM password_resets WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", user.id);
      if (!recent || recent.created_at <= now() - 60) {
        await exec(db, "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL", now(), user.id);
        const random = new DataView(crypto.getRandomValues(new Uint8Array(4)).buffer).getUint32(0);
        const code = String(random % 1_000_000).padStart(6, "0");
        await exec(
          db,
          "INSERT INTO password_resets (id, user_id, code_hash, attempts, expires_at, created_at) VALUES (?,?,?,0,?,?)",
          uuid(), user.id, await hashPassword(code), now() + 900, now(),
        );
        await sendMail(email, "FastTier password reset code", `Your FastTier verification code is ${code}. It expires in 15 minutes.`);
      }
    }
    return c.json({ ok: true });
  });

  api.post("/auth/password/reset", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const email = str(body, "email", { required: true, max: 256 })!.toLowerCase();
    const code = str(body, "code", { required: true, max: 16 })!;
    const password = str(body, "password", { required: true, max: 256 })!;
    if (password.length < 8) throw bad("weak_password", "password must be at least 8 characters");
    const user = await one<any>(db, "SELECT * FROM users WHERE email = ? AND status = 'active'", email);
    if (!user) throw bad("invalid_code");
    const reset = await one<any>(db, "SELECT * FROM password_resets WHERE user_id = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1", user.id);
    if (!reset || reset.attempts >= 5 || reset.expires_at < now()) throw bad("invalid_code");
    if (!(await verifyPassword(code, reset.code_hash))) {
      await exec(db, "UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?", reset.id);
      throw bad("invalid_code");
    }
    await exec(db, "UPDATE password_resets SET used_at = ? WHERE id = ?", now(), reset.id);
    await exec(db, "UPDATE users SET password_hash = ? WHERE id = ?", await hashPassword(password), user.id);
    await exec(db, "DELETE FROM sessions WHERE user_id = ?", user.id);
    await audit(null, user.id, "auth.password_reset", "user", user.id);
    return c.json({ ok: true });
  });

  api.get("/auth/oidc/meta", async (c) => {
    const enabled = Boolean((await setting("oidc_issuer")) && (await setting("oidc_client_id")));
    return c.json({ enabled, label: (await setting("oidc_label")) ?? "" });
  });

  api.post("/auth/oidc/start", async (c) => {
    const provider = await oidcProvider();
    const body = await c.req.json().catch(() => ({}));
    const wanted = str(body, "redirect", { max: 512 }) ?? "/p";
    const redirectTo = wanted.startsWith("/p") ? wanted : "/p";
    const state = randomToken(24);
    const verifier = randomToken(32);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const redirectUri = await oidcCallbackUrl(c);
    await exec(db, "DELETE FROM oidc_states WHERE created_at < ?", now() - 3600);
    await exec(
      db,
      "INSERT INTO oidc_states (state, verifier, redirect_uri, redirect_to, created_at) VALUES (?,?,?,?,?)",
      state, verifier, redirectUri, redirectTo, now(),
    );
    const params = new URLSearchParams({
      response_type: "code", client_id: provider.client_id, redirect_uri: redirectUri,
      scope: "openid email profile", state, nonce: state,
      code_challenge: b64url(new Uint8Array(digest)), code_challenge_method: "S256",
    });
    return c.json({ url: `${provider.auth_url}?${params}`, state });
  });

  api.get("/auth/oidc/callback", async (c) => {
    const code = c.req.query("code") ?? "";
    const state = c.req.query("state") ?? "";
    if (!code || !state) throw bad("invalid_state");
    const pending = await one<any>(db, "SELECT * FROM oidc_states WHERE state = ?", state);
    if (!pending) throw bad("invalid_state");
    await exec(db, "DELETE FROM oidc_states WHERE state = ?", state);
    if (pending.created_at < now() - 600) throw bad("invalid_state");

    const provider = await oidcProvider();
    const form = new URLSearchParams({
      grant_type: "authorization_code", code, redirect_uri: pending.redirect_uri,
      client_id: provider.client_id, code_verifier: pending.verifier,
    });
    if (provider.client_secret) form.set("client_secret", provider.client_secret);
    let tokens: any;
    try {
      const response = await fetch(provider.token_url, {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form,
      });
      if (!response.ok) throw bad("oidc_failed");
      tokens = await response.json();
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw bad("oidc_failed");
    }
    if (!tokens?.id_token) throw bad("oidc_failed");
    const claims = await verifyIdToken(provider, tokens.id_token, state);
    const subject = typeof claims.sub === "string" && claims.sub ? claims.sub : "";
    if (!subject) throw bad("oidc_failed");
    if (claims.email_verified === false || claims.email_verified === "false") throw bad("email_unverified");
    const email = typeof claims.email === "string" ? claims.email.toLowerCase() : "";
    if (!email) throw bad("oidc_no_email");

    let user = await one<any>(db, "SELECT * FROM users WHERE oidc_issuer = ? AND oidc_subject = ?", provider.issuer, subject);
    if (!user) {
      user = await one<any>(db, "SELECT * FROM users WHERE email = ?", email);
      if (user) {
        if (user.oidc_subject && user.oidc_subject !== subject) throw bad("oidc_conflict");
        await exec(db, "UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ?", provider.issuer, subject, user.id);
      } else {
        const id = uuid();
        await exec(
          db,
          "INSERT INTO users (id, email, username, password_hash, display_name, is_super_admin, created_at, oidc_issuer, oidc_subject) VALUES (?,?,NULL,NULL,?,0,?,?,?)",
          id, email, typeof claims.name === "string" && claims.name ? claims.name : email, now(), provider.issuer, subject,
        );
        user = await one<any>(db, "SELECT * FROM users WHERE id = ?", id);
      }
    }

    const ticket = randomToken(24);
    await exec(
      db,
      "INSERT INTO oidc_tickets (ticket_hash, user_id, redirect_to, expires_at, created_at) VALUES (?,?,?,?,?)",
      await sha256Hex(ticket), user.id, pending.redirect_to, now() + 120, now(),
    );
    const base = ((await setting("public_url")) ?? "").replace(/\/+$/, "");
    return c.redirect(`${base}/#/p/oidc?ticket=${ticket}`, 303);
  });

  api.post("/auth/oidc/exchange", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const ticket = str(body, "ticket", { required: true, max: 128 })!;
    const hash = await sha256Hex(ticket);
    const row = await one<any>(db, "SELECT * FROM oidc_tickets WHERE ticket_hash = ?", hash);
    if (!row) throw bad("invalid_ticket");
    await exec(db, "DELETE FROM oidc_tickets WHERE ticket_hash = ?", hash);
    if (row.expires_at < now()) throw bad("invalid_ticket");
    const user = await one<any>(db, "SELECT * FROM users WHERE id = ? AND status = 'active'", row.user_id);
    if (!user) throw bad("invalid_ticket");
    const token = await createSession(user.id, c.req.header("user-agent") ?? "");
    await audit(null, user.id, "auth.oidc_login", "user", user.id);
    return c.json({ token, user: publicUser(user), redirect: row.redirect_to });
  });

  api.post("/auth/totp/setup", async (c) => {
    const user = requireUser(c);
    if (user.totp_enabled) throw new HttpError(409, "totp_already_enabled");
    const seed = crypto.getRandomValues(new Uint8Array(20));
    const { secret } = call<{ secret: string }>("totp.secret", { seed_hex: hex(seed) });
    await exec(db, "UPDATE users SET totp_pending = ? WHERE id = ?", secret, user.id);
    return c.json({ secret, otpauth_url: otpauthUrl(secret, user.email ?? user.username ?? "account") });
  });

  api.post("/auth/totp/enable", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const code = str(body, "code", { required: true, max: 16 })!;
    if (!user.totp_pending) throw bad("totp_not_started");
    const { ok } = call<{ ok: boolean }>("totp.verify", { secret: user.totp_pending, code, at: now() });
    if (!ok) throw new HttpError(401, "invalid_totp");
    await exec(db, "UPDATE users SET totp_secret = ?, totp_pending = NULL, totp_enabled = 1 WHERE id = ?", user.totp_pending, user.id);
    await audit(null, user.id, "user.totp_enable", "user", user.id);
    return c.json({ ok: true });
  });

  api.post("/auth/totp/disable", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const password = str(body, "password", { required: true })!;
    await authenticate(user.email ?? user.username ?? "", password);
    await exec(db, "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled = 0 WHERE id = ?", user.id);
    await audit(null, user.id, "user.totp_disable", "user", user.id);
    return c.json({ ok: true });
  });

  api.post("/auth/logout", async (c) => {
    const session = c.get("session");
    if (session) await exec(db, "DELETE FROM sessions WHERE token_hash = ?", session);
    return c.json({ ok: true });
  });

  api.get("/me", async (c) => {
    const user = requireUser(c);
    const orgs = user.is_super_admin
      ? (await many(db, "SELECT o.*, 'owner' AS role FROM organizations o WHERE NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = o.id AND m.user_id = ? AND m.status = 'suspended') ORDER BY o.name", user.id)).map((o) => ({ ...orgView(o), role: o.role }))
      : (await many(db, "SELECT o.*, m.role FROM org_members m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? AND m.status = 'active' ORDER BY o.name", user.id)).map(
          (o) => ({ ...orgView(o), role: o.role }),
        );
    return c.json({ user: publicUser(user), orgs });
  });

  // ---------------------------------------------------------- organizations
  api.get("/orgs/discover", async (c) => {
    const q = (c.req.query("q") ?? "").trim().toLowerCase();
    const rows = await many(
      db,
      "SELECT * FROM organizations WHERE (hidden = 0 AND (? = '' OR lower(name) LIKE ? OR slug LIKE ?)) OR slug = ? ORDER BY name LIMIT 50",
      q, `%${q}%`, `%${q}%`, q,
    );
    return c.json({
      orgs: rows.map((o) => ({ id: o.id, slug: o.slug, name: o.name, self_enroll: !!o.self_enroll, allow_pending: !!o.allow_pending })),
    });
  });

  api.post("/orgs", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 100 })!;
    const slug = (str(body, "slug", { required: true, max: 48 })!).toLowerCase();
    if (!/^[a-z0-9][a-z0-9-]{1,47}$/.test(slug)) throw bad("invalid_slug");
    if (await one(db, "SELECT 1 FROM organizations WHERE slug = ?", slug)) throw new HttpError(409, "slug_taken");
    const id = uuid();
    await db.batch([
      db.prepare("INSERT INTO organizations (id, slug, name, hidden, self_enroll, allow_pending, created_at) VALUES (?,?,?,?,?,?,?)").bind(
        id, slug, name, flag(body, "hidden") ?? 0, flag(body, "self_enroll") ?? 0, flag(body, "allow_pending") ?? 0, now(),
      ),
      db.prepare("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)").bind(id, user.id, "owner", now()),
    ]);
    await audit(id, user.id, "org.create", "org", id);
    return c.json(orgView((await one(db, "SELECT * FROM organizations WHERE id = ?", id))!), 201);
  });

  api.get("/orgs/:org", async (c) => {
    const { org, role } = await orgAccess(c, c.req.param("org"));
    return c.json({ ...orgView(org), role });
  });

  api.patch("/orgs/:org", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const body = await c.req.json().catch(() => ({}));
    const sets: string[] = [];
    const values: unknown[] = [];
    const name = str(body, "name", { max: 100 });
    if (name !== undefined) (sets.push("name = ?"), values.push(name));
    for (const key of ["hidden", "self_enroll", "allow_pending"]) {
      const v = flag(body, key);
      if (v !== undefined) (sets.push(`${key} = ?`), values.push(v));
    }
    if (body.max_terminals_per_user !== undefined) {
      const n = body.max_terminals_per_user;
      if (!Number.isInteger(n) || n < 0 || n > 10000) throw bad("invalid_request", "max_terminals_per_user");
      sets.push("max_terminals_per_user = ?");
      values.push(n);
    }
    if (body.device_key_days !== undefined) {
      const n = body.device_key_days;
      if (!Number.isInteger(n) || n < 0 || n > 3650) throw bad("invalid_request", "device_key_days");
      sets.push("device_key_days = ?");
      values.push(n);
    }
    if (sets.length) {
      await exec(db, `UPDATE organizations SET ${sets.join(", ")}, revision = revision + 1 WHERE id = ?`, ...values, org.id);
      await audit(org.id, user.id, "org.update", "org", org.id, body);
    }
    return c.json(orgView((await one(db, "SELECT * FROM organizations WHERE id = ?", org.id))!));
  });

  // ---------------------------------------------------------------- members
  api.get("/orgs/:org/members", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const rows = await many(
      db,
      "SELECT u.id, u.email, u.username, u.display_name, m.role, m.status, m.created_at FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.created_at",
      org.id,
    );
    return c.json({ members: rows });
  });

  async function ownerCount(orgId: string) {
    return (await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.role = 'owner' AND m.status = 'active' AND u.status = 'active'", orgId))!.n;
  }

  // Mirrors an external directory: adds an account by email, creating a
  // password-less one when needed. Ownership is only granted by role changes.
  api.post("/orgs/:org/members", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const body = await c.req.json().catch(() => ({}));
    const email = str(body, "email", { required: true, max: 254 })!.trim().toLowerCase();
    if (!validEmail(email)) throw bad("invalid_email");
    const role = (str(body, "role") ?? "member") as Role;
    if (!ROLES.includes(role) || role === "owner") throw bad("invalid_role");
    const requestedName = str(body, "display_name", { max: 100 });
    const displayName = requestedName ?? email.split("@")[0];
    const existing = await one<{ id: string }>(db, "SELECT id FROM users WHERE lower(email) = ?", email);
    let userId: string;
    if (existing) {
      userId = existing.id;
      if (await one(db, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", org.id, userId)) throw new HttpError(409, "already_member");
      if (requestedName !== undefined) await exec(db, "UPDATE users SET display_name = ? WHERE id = ?", displayName, userId);
    } else {
      userId = uuid();
      await exec(db, "INSERT INTO users (id, email, display_name, status, created_at) VALUES (?,?,?,?,?)", userId, email, displayName, "active", now());
    }
    await exec(db, "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)", org.id, userId, role, now());
    await audit(org.id, user.id, "member.add", "user", userId, { email, role });
    background(c, emitWebhook(org.id, "member.joined", { user_id: userId, email, role }));
    return c.json(await one(db, "SELECT u.id, u.email, u.username, u.display_name, m.role, m.status, m.created_at FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND m.user_id = ?", org.id, userId), 201);
  });

  api.patch("/orgs/:org/members/:user", async (c) => {
    const { user, org, role: actorRole } = await orgAccess(c, c.req.param("org"), MANAGE);
    const target = c.req.param("user");
    const body = await c.req.json().catch(() => ({}));
    const current = await one<{ role: Role; status: string }>(db, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", org.id, target);
    if (!current) throw notFound("member_not_found");
    if (Object.hasOwn(body, "status")) {
      const status = body.status;
      if (!["active", "suspended"].includes(status) || Object.hasOwn(body, "role")) throw bad("invalid_request");
      if (current.role === "owner" && actorRole !== "owner") throw forbidden();
      if (current.status !== status) {
        if (current.role === "owner" && status === "suspended" && (await ownerCount(org.id)) <= 1) throw bad("last_owner");
        await exec(db, "UPDATE org_members SET status = ? WHERE org_id = ? AND user_id = ?", status, org.id, target);
        await bump(org.id);
        await audit(org.id, user.id, "member.status", "user", target, { status });
      }
      return c.json({ ok: true });
    }
    const role = str(body, "role", { required: true }) as Role;
    if (!ROLES.includes(role)) throw bad("invalid_role");
    if (actorRole !== "owner" && (role === "owner" || current.role === "owner")) throw forbidden();
    if (current.status === "active" && current.role === "owner" && role !== "owner" && (await ownerCount(org.id)) <= 1) throw bad("last_owner");
    await exec(db, "UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ?", role, org.id, target);
    await audit(org.id, user.id, "member.role", "user", target, { role });
    return c.json({ ok: true });
  });

  api.delete("/orgs/:org/members/:user", async (c) => {
    const { user, org, role: actorRole } = await orgAccess(c, c.req.param("org"), MANAGE);
    const target = c.req.param("user");
    const current = await one<{ role: Role; status: string }>(db, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", org.id, target);
    if (!current) throw notFound("member_not_found");
    if (current.role === "owner" && actorRole !== "owner") throw forbidden();
    if (current.status === "active" && current.role === "owner" && (await ownerCount(org.id)) <= 1) throw bad("last_owner");
    await db.batch([
      db.prepare("DELETE FROM org_members WHERE org_id = ? AND user_id = ?").bind(org.id, target),
      db.prepare("DELETE FROM terminals WHERE org_id = ? AND user_id = ?").bind(org.id, target),
      db.prepare("UPDATE nodes SET owner_user_id = NULL WHERE org_id = ? AND owner_user_id = ?").bind(org.id, target),
    ]);
    await bump(org.id);
    await audit(org.id, user.id, "member.remove", "user", target);
    return c.json({ ok: true });
  });

  // ------------------------------------------------------------ invitations
  async function usableInvite(code: string) {
    const invite = await one<any>(db, "SELECT * FROM invitations WHERE code = ?", code);
    if (!invite) throw bad("invalid_invite");
    if (invite.expires_at && invite.expires_at < now()) throw bad("invite_expired");
    if (invite.used_count >= invite.max_uses) throw bad("invite_exhausted");
    return invite;
  }

  async function consumeInvite(invite: any, userId: string) {
    const existing = await one(db, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", invite.org_id, userId);
    if (existing) return;
    await db.batch([
      db.prepare("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?,?,?,?)").bind(invite.org_id, userId, invite.role, now()),
      db.prepare("UPDATE invitations SET used_count = used_count + 1 WHERE id = ?").bind(invite.id),
    ]);
    await audit(invite.org_id, userId, "invite.accept", "invitation", invite.id);
  }

  api.post("/orgs/:org/invitations", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const body = await c.req.json().catch(() => ({}));
    const kind = str(body, "kind") ?? "code";
    if (!["code", "link", "email", "phone"].includes(kind)) throw bad("invalid_kind");
    const target = str(body, "target");
    if ((kind === "email" || kind === "phone") && !target) throw bad("invalid_request", "target is required");
    if (kind === "email" && !validEmail(target!)) throw bad("invalid_email");
    if (kind === "phone" && !validPhone(target!)) throw bad("invalid_phone");
    const role = (str(body, "role") ?? "member") as Role;
    if (!ROLES.includes(role) || role === "owner") throw bad("invalid_role");
    const maxUses = body.max_uses === undefined ? 1 : Number(body.max_uses);
    if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100000) throw bad("invalid_request", "max_uses");
    const expiresIn = body.expires_in === undefined ? 7 * 86400 : Number(body.expires_in);
    const id = uuid();
    const code = randomToken(12);
    await exec(
      db,
      "INSERT INTO invitations (id, org_id, code, kind, target, role, max_uses, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
      id, org.id, code, kind, target ?? null, role, maxUses, expiresIn > 0 ? now() + expiresIn : null, user.id, now(),
    );
    await audit(org.id, user.id, "invite.create", "invitation", id, { kind, role });
    if (kind === "email" || kind === "phone") {
      const base = ((await setting("public_url")) ?? "").replace(/\/+$/, "");
      const link = `${base}/#/p/join/${code}`;
      const validity = expiresIn > 0 ? `It expires in ${Math.floor(expiresIn / 86400)} days.` : "It does not expire.";
      const notice = `You have been invited to join ${org.name} on FastTier as ${role}.\n\nOpen ${link} to accept.\n\n${validity}`;
      if (kind === "email") await sendMail(target!, `Join ${org.name} on FastTier`, notice);
      else await sendSms(target!, notice);
    }
    return c.json({ id, code, kind, target: target ?? null, role, max_uses: maxUses, link: `/#/p/join/${code}` }, 201);
  });

  api.get("/orgs/:org/invitations", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), MANAGE);
    return c.json({
      invitations: await many(db, "SELECT id, code, kind, target, role, max_uses, used_count, expires_at, created_at FROM invitations WHERE org_id = ? ORDER BY created_at DESC", org.id),
    });
  });

  api.delete("/orgs/:org/invitations/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const res = await exec(db, "DELETE FROM invitations WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!res.meta.changes) throw notFound();
    await audit(org.id, user.id, "invite.delete", "invitation", c.req.param("id"));
    return c.json({ ok: true });
  });

  api.post("/invitations/accept", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const invite = await usableInvite(str(body, "code", { required: true })!);
    await consumeInvite(invite, user.id);
    const org = await one<any>(db, "SELECT * FROM organizations WHERE id = ?", invite.org_id);
    background(c, emitWebhook(org.id, "member.joined", { user_id: user.id, email: user.email, role: invite.role }));
    return c.json({ org: orgView(org), role: invite.role });
  });

  // --------------------------------------------------------------- networks
  const networkView = (n: any) => ({
    id: n.id,
    org_id: n.org_id,
    name: n.name,
    cidr: n.cidr,
    topology: n.topology,
    discovery: !!n.discovery,
    created_at: n.created_at,
  });

  async function getNetwork(orgId: string, id: string) {
    const network = await one<any>(db, "SELECT * FROM networks WHERE id = ? AND org_id = ?", id, orgId);
    if (!network) throw notFound("network_not_found");
    return network;
  }

  api.get("/orgs/:org/networks", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    return c.json({ networks: (await many(db, "SELECT * FROM networks WHERE org_id = ? ORDER BY name", org.id)).map(networkView) });
  });

  api.post("/orgs/:org/networks", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 64 })!;
    const cidr = str(body, "cidr", { required: true })!;
    const topology = str(body, "topology") ?? "mesh";
    if (!["mesh", "hub_spoke", "custom"].includes(topology)) throw bad("invalid_topology");
    const existing = await many<{ cidr: string }>(db, "SELECT cidr FROM networks WHERE org_id = ?", org.id);
    const overlaps = call<string[]>("ipam.overlaps", { cidr, others: existing.map((n) => n.cidr) });
    if (overlaps.length) throw bad("cidr_overlap", `overlaps ${overlaps.join(", ")}`);
    if (await one(db, "SELECT 1 FROM networks WHERE org_id = ? AND name = ?", org.id, name)) throw new HttpError(409, "name_taken");
    await enforceQuota(org.id, "networks");
    const id = uuid();
    await db.batch([
      db.prepare(
        "INSERT INTO networks (id, org_id, name, cidr, topology, discovery, network_name, network_secret, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      ).bind(id, org.id, name, cidr, topology, flag(body, "discovery") ?? 1, `ft-${id.slice(0, 8)}`, randomToken(18), now()),
      db.prepare("INSERT INTO acl_policies (network_id, updated_at) VALUES (?,?)").bind(id, now()),
    ]);
    await bump(org.id);
    await audit(org.id, user.id, "network.create", "network", id, { name, cidr });
    return c.json(networkView((await one(db, "SELECT * FROM networks WHERE id = ?", id))!), 201);
  });

  api.get("/orgs/:org/networks/:id", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    const members = [
      ...(await many(db, "SELECT n.id, n.name, 'node' AS kind, nn.ip FROM node_networks nn JOIN nodes n ON n.id = nn.node_id WHERE nn.network_id = ?", network.id)),
      ...(await many(db, "SELECT t.id, t.name, 'terminal' AS kind, tn.ip FROM terminal_networks tn JOIN terminals t ON t.id = tn.terminal_id WHERE tn.network_id = ?", network.id)),
    ];
    return c.json({ ...networkView(network), members });
  });

  api.patch("/orgs/:org/networks/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const sets: string[] = [];
    const values: unknown[] = [];
    const name = str(body, "name", { max: 64 });
    if (name !== undefined) (sets.push("name = ?"), values.push(name));
    const topology = str(body, "topology");
    if (topology !== undefined) {
      if (!["mesh", "hub_spoke", "custom"].includes(topology)) throw bad("invalid_topology");
      sets.push("topology = ?");
      values.push(topology);
    }
    const discovery = flag(body, "discovery");
    if (discovery !== undefined) (sets.push("discovery = ?"), values.push(discovery));
    if (sets.length) {
      await exec(db, `UPDATE networks SET ${sets.join(", ")} WHERE id = ?`, ...values, network.id);
      await bump(org.id);
      await audit(org.id, user.id, "network.update", "network", network.id, body);
    }
    return c.json(networkView((await one(db, "SELECT * FROM networks WHERE id = ?", network.id))!));
  });

  api.delete("/orgs/:org/networks/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    await exec(db, "DELETE FROM networks WHERE id = ?", network.id);
    await bump(org.id);
    await audit(org.id, user.id, "network.delete", "network", network.id);
    return c.json({ ok: true });
  });

  // ------------------------------------------------------------ IP assignment
  async function allocateIp(network: any, preferred?: string): Promise<string> {
    const used = [
      ...(await many<{ ip: string }>(db, "SELECT ip FROM node_networks WHERE network_id = ?", network.id)),
      ...(await many<{ ip: string }>(db, "SELECT ip FROM terminal_networks WHERE network_id = ?", network.id)),
    ].map((r) => r.ip);
    const result = call<{ ip: string }>("ipam.allocate", { cidr: network.cidr, used, preferred });
    return result.ip;
  }

  async function joinDevice(kind: "node" | "terminal", deviceId: string, network: any, preferred?: string) {
    const table = kind === "node" ? "node_networks" : "terminal_networks";
    const column = kind === "node" ? "node_id" : "terminal_id";
    const existing = await one<{ ip: string }>(db, `SELECT ip FROM ${table} WHERE ${column} = ? AND network_id = ?`, deviceId, network.id);
    if (existing) return existing.ip;
    const ip = await allocateIp(network, preferred);
    await exec(db, `INSERT INTO ${table} (${column}, network_id, ip) VALUES (?,?,?)`, deviceId, network.id, ip);
    return ip;
  }

  // ------------------------------------------------------------------- ACL
  api.get("/orgs/:org/networks/:id/acl", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const acl = (await one<any>(db, "SELECT * FROM acl_policies WHERE network_id = ?", network.id))!;
    return c.json({ default_action: acl.default_action, rules: json(acl.rules) });
  });

  api.put("/orgs/:org/networks/:id/acl", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const defaultAction = str(body, "default_action") ?? "allow";
    if (!["allow", "deny"].includes(defaultAction)) throw bad("invalid_action");
    if (!Array.isArray(body.rules)) throw bad("invalid_request", "rules must be an array");
    // The domain crate validates the rule shape by dry-running an evaluation.
    call("acl.evaluate", {
      default_action: defaultAction,
      rules: body.rules,
      subject: {},
      target: { ip: "0.0.0.0" },
      now: now(),
    });
    await exec(db, "UPDATE acl_policies SET default_action = ?, rules = ?, updated_at = ? WHERE network_id = ?", defaultAction, JSON.stringify(body.rules), now(), network.id);
    await bump(org.id);
    await audit(org.id, user.id, "acl.update", "network", network.id);
    return c.json({ default_action: defaultAction, rules: body.rules });
  });

  api.post("/orgs/:org/networks/:id/acl/test", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const acl = (await one<any>(db, "SELECT * FROM acl_policies WHERE network_id = ?", network.id))!;
    const decision = call("acl.evaluate", {
      default_action: acl.default_action,
      rules: json(acl.rules),
      subject: body.subject ?? {},
      target: body.target ?? { ip: "0.0.0.0" },
      now: Number.isInteger(body.now) ? body.now : now(),
    });
    return c.json(decision);
  });

  // ---------------------------------------------------------------- routes
  api.get("/orgs/:org/networks/:id/routes", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    await reconcileGateways(org.id);
    const rows = await many(db, "SELECT r.*, a.via_node_id AS forwarding_node_id FROM routes r LEFT JOIN advertised_routes a ON a.id = r.id WHERE r.network_id = ? ORDER BY r.created_at", network.id);
    return c.json({ routes: rows.map((r) => ({ ...r, approved: !!r.approved, enabled: !!r.enabled })) });
  });

  async function requireRouteMembership(networkId: string, nodeId: string) {
    if (!(await one(db, "SELECT 1 FROM node_networks WHERE node_id = ? AND network_id = ?", nodeId, networkId))) {
      throw bad("node_not_in_network", nodeId);
    }
  }

  api.post("/orgs/:org/networks/:id/routes", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const kind = str(body, "kind") ?? "subnet";
    if (!["subnet", "exit", "static"].includes(kind)) throw bad("invalid_kind");
    const cidr = kind === "exit" ? "0.0.0.0/0" : str(body, "cidr", { required: true })!;
    const mapped = str(body, "mapped_cidr", { max: 256 })?.trim() || null;
    if (mapped && kind !== "subnet") throw bad("invalid_mapped_cidr", "only subnet routes can be remapped");
    const via = str(body, "via_node_id", { required: true })!;
    const backup = str(body, "backup_node_id");
    if (kind === "subnet" && backup === via) throw bad("duplicate_gateway");
    for (const nodeId of [via, backup].filter(Boolean) as string[]) {
      if (!(await one(db, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", nodeId, org.id))) throw bad("node_not_found", nodeId);
      if (kind === "subnet" || kind === "static") await requireRouteMembership(network.id, nodeId);
    }
    if (kind !== "exit") {
      const clash = call<string[]>("ipam.overlaps", { cidr, others: [network.cidr] });
      if (clash.length) throw bad("route_overlaps_network", "route overlaps the virtual network range");
    }
    let mappedCidr: string | null = null;
    if (mapped) {
      const real = call<{ cidr: string; prefix: number }>("ipam.normalise", { cidr });
      let translated: { cidr: string; prefix: number };
      try {
        translated = call<{ cidr: string; prefix: number }>("ipam.normalise", { cidr: mapped });
      } catch {
        throw bad("invalid_mapped_cidr", "the mapped range is not a valid CIDR");
      }
      if (real.prefix !== translated.prefix) throw bad("invalid_mapped_cidr", "the mapped range must have the same prefix length as the route");
      mappedCidr = translated.cidr;
      const existing = await many<any>(db, "SELECT cidr, mapped_cidr FROM routes WHERE network_id = ? AND (enabled = 1 OR mapped_cidr IS NOT NULL)", network.id);
      const used = [network.cidr, real.cidr, ...existing.flatMap((r) => [r.cidr, r.mapped_cidr].filter(Boolean))];
      if (call<string[]>("ipam.overlaps", { cidr: mappedCidr, others: used }).length) {
        throw bad("mapped_cidr_overlaps", "the mapped range overlaps the network or another route");
      }
    }
    const id = uuid();
    await exec(
      db,
      "INSERT INTO routes (id, network_id, cidr, mapped_cidr, kind, via_node_id, backup_node_id, approved, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      id, network.id, cidr, mappedCidr, kind, via, backup ?? null, flag(body, "approved") ?? 0, now(),
    );
    await bump(org.id);
    await audit(org.id, user.id, "route.create", "route", id, { cidr, mapped_cidr: mappedCidr, kind });
    return c.json({ id, mapped_cidr: mappedCidr }, 201);
  });

  api.post("/orgs/:org/networks/:id/routes/:rid/approve", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const route = await one<{ kind: string; via_node_id: string; backup_node_id: string | null }>(db,
      "SELECT kind, via_node_id, backup_node_id FROM routes WHERE id = ? AND network_id = ?", c.req.param("rid"), network.id);
    if (!route) throw notFound();
    if (route.kind === "subnet" || route.kind === "static") {
      await requireRouteMembership(network.id, route.via_node_id);
      if (route.backup_node_id) await requireRouteMembership(network.id, route.backup_node_id);
    }
    const res = await exec(db, "UPDATE routes SET approved = 1 WHERE id = ? AND network_id = ?", c.req.param("rid"), network.id);
    if (!res.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "route.approve", "route", c.req.param("rid"));
    return c.json({ ok: true });
  });

  api.patch("/orgs/:org/networks/:id/routes/:rid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => null);
    if (typeof body?.enabled !== "boolean") throw bad("invalid_request", "enabled");
    const rid = c.req.param("rid");
    const result = await exec(db, "UPDATE routes SET enabled = ? WHERE id = ? AND network_id = ?", body.enabled ? 1 : 0, rid, network.id);
    if (!result.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "route.update", "route", rid, { enabled: body.enabled });
    return c.json({ ok: true });
  });

  api.delete("/orgs/:org/networks/:id/routes/:rid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM routes WHERE id = ? AND network_id = ?", c.req.param("rid"), network.id);
    if (!res.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "route.delete", "route", c.req.param("rid"));
    return c.json({ ok: true });
  });

  // --------------------------------------------------------- port forwards
  const portField = (body: any, key: string): number => {
    if (!Number.isInteger(body[key]) || body[key] < 1 || body[key] > 65535) throw bad("invalid_request", key);
    return body[key];
  };

  api.get("/orgs/:org/networks/:id/forwards", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    const rows = await many(db, "SELECT * FROM port_forwards WHERE network_id = ? ORDER BY created_at", network.id);
    return c.json({ forwards: rows.map((r) => ({ ...r, enabled: !!r.enabled })) });
  });

  api.post("/orgs/:org/networks/:id/forwards", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const proto = str(body, "proto") ?? "tcp";
    if (!["tcp", "udp"].includes(proto)) throw bad("invalid_proto");
    const nodeId = str(body, "node_id", { required: true })!;
    const publicPort = portField(body, "public_port");
    const targetPort = portField(body, "target_port");
    const targetIp = str(body, "target_ip", { required: true })!;
    const label = str(body, "label") ?? "";
    if (!(await one(db, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", nodeId, network.id, org.id))) {
      throw bad("node_not_in_network");
    }
    const routes = await many<any>(db, "SELECT cidr, mapped_cidr FROM routes WHERE network_id = ? AND approved = 1 AND enabled = 1 AND kind != 'exit'", network.id);
    const hits = call<string[]>("ipam.overlaps", { cidr: `${targetIp}/32`, others: [network.cidr, ...routes.flatMap((r) => [r.cidr, r.mapped_cidr].filter(Boolean))] });
    if (!hits.length) throw bad("target_unreachable", "target is outside the virtual network and its approved routes");
    if (await one(db, "SELECT 1 FROM port_forwards WHERE node_id = ? AND proto = ? AND public_port = ?", nodeId, proto, publicPort)) throw new HttpError(409, "port_in_use");
    const id = uuid();
    await exec(
      db,
      "INSERT INTO port_forwards (id, network_id, node_id, proto, public_port, target_ip, target_port, label, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      id, network.id, nodeId, proto, publicPort, targetIp, targetPort, label, now(),
    );
    await bump(org.id);
    await audit(org.id, user.id, "forward.create", "port_forward", id, { proto, public_port: publicPort });
    return c.json({ id }, 201);
  });

  api.delete("/orgs/:org/networks/:id/forwards/:fid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM port_forwards WHERE id = ? AND network_id = ?", c.req.param("fid"), network.id);
    if (!res.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "forward.delete", "port_forward", c.req.param("fid"));
    return c.json({ ok: true });
  });

  // ----------------------------------------------------------- access gateway
  const GATEWAY_REQUIRE = ["public", "login", "org", "rules"];
  const SIGNING_KEY = "gateway_signing_key";
  const GRANT_TTL = 3600;

  async function signingKey() {
    let row = await one<{ value: string }>(db, "SELECT value FROM settings WHERE key = ?", SIGNING_KEY);
    if (!row) {
      const seed = crypto.getRandomValues(new Uint8Array(32));
      await exec(db, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", SIGNING_KEY, btoa(String.fromCharCode(...seed)));
      row = (await one<{ value: string }>(db, "SELECT value FROM settings WHERE key = ?", SIGNING_KEY))!;
    }
    return { privateKey: row.value, pair: call<{ public_key: string; kid: string }>("jwt.keypair", { seed: row.value }) };
  }

  api.get("/gateway/jwks", async (c) => {
    const { pair } = await signingKey();
    return c.json(call("jwt.jwks", { keys: [{ kid: pair.kid, x: pair.public_key }] }));
  });

  const stringList = (value: unknown, key: string, allowed?: string[]): string[] => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value) || value.length > 50) throw bad("invalid_request", `${key} must be a list of at most 50 strings`);
    return value.map((item) => {
      const text = typeof item === "string" ? item.trim() : "";
      if (!text || text.length > 120) throw bad("invalid_request", key);
      if (allowed && !allowed.includes(text)) throw bad("invalid_request", `${key}: unknown value ${text}`);
      return text;
    });
  };

  const policyOf = (body: any) => {
    const require = str(body, "require", { max: 16 }) ?? "public";
    if (!GATEWAY_REQUIRE.includes(require)) throw bad("invalid_request", "require");
    return {
      require,
      roles: stringList(body?.roles, "roles", ROLES),
      emails: stringList(body?.emails, "emails"),
      email_domains: stringList(body?.email_domains, "email_domains"),
    };
  };

  const appPolicy = (row: any, grants: any[] = []) => ({ require: row.require, roles: json(row.roles), emails: json(row.emails), email_domains: json(row.email_domains), grants });
  const appView = (r: any) => ({
    id: r.id, network_id: r.network_id, node_id: r.node_id, host: r.host, scheme: r.scheme, target_ip: r.target_ip,
    target_port: r.target_port, label: r.label, policy: appPolicy(r), enabled: !!r.enabled, created_at: r.created_at,
  });

  api.get("/orgs/:org/networks/:id/apps", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    const rows = await many(db, "SELECT * FROM gateway_apps WHERE network_id = ? ORDER BY created_at", network.id);
    return c.json({ apps: rows.map(appView) });
  });

  api.post("/orgs/:org/networks/:id/apps", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const host = call<{ host: string }>("access.host", { host: str(body, "host", { required: true, max: 253 }) }).host;
    const scheme = str(body, "scheme", { max: 8 }) ?? "http";
    if (!["http", "https"].includes(scheme)) throw bad("invalid_request", "scheme");
    const nodeId = str(body, "node_id", { required: true })!;
    const targetIp = str(body, "target_ip", { required: true })!;
    const targetPort = portField(body, "target_port");
    const label = str(body, "label", { max: 120 }) ?? "";
    const policy = policyOf(body.policy);
    if (!(await one(db, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", nodeId, network.id, org.id))) {
      throw bad("node_not_in_network");
    }
    const routes = await many<any>(db, "SELECT cidr, mapped_cidr FROM routes WHERE network_id = ? AND approved = 1 AND enabled = 1 AND kind != 'exit'", network.id);
    const hits = call<string[]>("ipam.overlaps", { cidr: `${targetIp}/32`, others: [network.cidr, ...routes.flatMap((r) => [r.cidr, r.mapped_cidr].filter(Boolean))] });
    if (!hits.length) throw bad("target_unreachable", "target is outside the virtual network and its approved routes");
    if (await one(db, "SELECT 1 FROM gateway_apps WHERE host = ?", host)) throw new HttpError(409, "host_in_use");
    const id = uuid();
    await exec(
      db,
      "INSERT INTO gateway_apps (id, org_id, network_id, node_id, host, scheme, target_ip, target_port, label, require, roles, emails, email_domains, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      id, org.id, network.id, nodeId, host, scheme, targetIp, targetPort, label, policy.require,
      JSON.stringify(policy.roles), JSON.stringify(policy.emails), JSON.stringify(policy.email_domains), now(),
    );
    await bump(org.id);
    await audit(org.id, user.id, "app.create", "gateway_app", id, { host, require: policy.require });
    return c.json({ id }, 201);
  });

  api.patch("/orgs/:org/networks/:id/apps/:aid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const row = await one<any>(db, "SELECT * FROM gateway_apps WHERE id = ? AND network_id = ?", c.req.param("aid"), network.id);
    if (!row) throw notFound();
    const body = await c.req.json().catch(() => ({}));
    const label = str(body, "label", { max: 120 }) ?? row.label;
    const enabled = flag(body, "enabled") ?? row.enabled;
    const policy = body.policy && typeof body.policy === "object" ? policyOf(body.policy) : { require: row.require, ...Object.fromEntries(["roles", "emails", "email_domains"].map((k) => [k, json(row[k])])) } as ReturnType<typeof policyOf>;
    await exec(
      db,
      "UPDATE gateway_apps SET label = ?, enabled = ?, require = ?, roles = ?, emails = ?, email_domains = ? WHERE id = ?",
      label, enabled, policy.require, JSON.stringify(policy.roles), JSON.stringify(policy.emails), JSON.stringify(policy.email_domains), row.id,
    );
    await bump(org.id);
    await audit(org.id, user.id, "app.update", "gateway_app", row.id, { require: policy.require, enabled: !!enabled });
    return c.json({ ok: true });
  });

  api.delete("/orgs/:org/networks/:id/apps/:aid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM gateway_apps WHERE id = ? AND network_id = ?", c.req.param("aid"), network.id);
    if (!res.meta.changes) throw notFound();
    await exec(db, "DELETE FROM access_grants WHERE app_id = ?", c.req.param("aid"));
    await bump(org.id);
    await audit(org.id, user.id, "app.delete", "gateway_app", c.req.param("aid"));
    return c.json({ ok: true });
  });

  const emailOk = (email: string) => {
    const parts = email.split("@");
    return parts.length === 2 && parts[0].length > 0 && parts[1].includes(".") && !parts[1].startsWith(".") && !parts[1].endsWith(".") && !/\s/.test(email) && email.length <= 254;
  };
  const grantView = (r: any) => ({ id: r.id, email: r.email, expires_at: r.expires_at, created_at: r.created_at });

  api.get("/orgs/:org/networks/:id/apps/:aid/grants", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    const rows = await many(db, "SELECT * FROM access_grants WHERE app_id = ? AND org_id = ? AND expires_at > ? ORDER BY expires_at", c.req.param("aid"), org.id, now());
    return c.json({ grants: rows.map(grantView) });
  });

  api.post("/orgs/:org/networks/:id/apps/:aid/grants", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    if (!(await one(db, "SELECT 1 FROM gateway_apps WHERE id = ? AND network_id = ?", c.req.param("aid"), network.id))) throw notFound();
    const body = await c.req.json().catch(() => ({}));
    const email = str(body, "email", { required: true, max: 254 })!.toLowerCase();
    if (!emailOk(email)) throw bad("invalid_email");
    const hours = Number(body.hours ?? 0);
    if (!Number.isInteger(hours) || hours < 1 || hours > 720) throw bad("invalid_request", "hours");
    const expiresAt = now() + hours * 3600;
    const grantId = uuid();
    await exec(db, "DELETE FROM access_grants WHERE app_id = ? AND email = ?", c.req.param("aid"), email);
    await exec(
      db,
      "INSERT INTO access_grants (id, org_id, app_id, email, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
      grantId, org.id, c.req.param("aid"), email, expiresAt, user.id, now(),
    );
    await bump(org.id);
    await audit(org.id, user.id, "app.grant", "gateway_app", c.req.param("aid"), { email, expires_at: expiresAt });
    background(c, emitWebhook(org.id, "app.grant", { app: c.req.param("aid"), email, expires_at: expiresAt }));
    return c.json({ id: grantId, email, expires_at: expiresAt }, 201);
  });

  api.delete("/orgs/:org/networks/:id/apps/:aid/grants/:gid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM access_grants WHERE id = ? AND app_id = ? AND org_id = ?", c.req.param("gid"), c.req.param("aid"), org.id);
    if (!res.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "app.ungrant", "gateway_app", c.req.param("aid"), { grant: c.req.param("gid") });
    return c.json({ ok: true });
  });

  // The same rules run in the Rust backend through the shared domain build.
  const pluginConfig = (kind: string, name: string, config: any) => {
    const result = domain.call<any>("plugins.config", { kind, name, config });
    if ("error" in result) {
      const [code, ...rest] = String(result.error).split(": ");
      throw bad(code, rest.join(": "));
    }
    return result.ok;
  };
  const pluginAction = (kind: string) => (kind === "wol" ? "wake" : kind === "printer" || kind === "desktop" ? "check" : kind === "usb" ? "share" : null);
  const pluginView = (r: any) => {
    const config = json(r.config, {});
    let dnsSd: any = null;
    let desktop: any = null;
    if (r.kind === "printer" && typeof config.display_name === "string") {
      const record = domain.call<any>("plugins.dns_sd", { name: config.display_name, protocol: config.protocol, host: config.host, port: config.port });
      if (!("error" in record)) dnsSd = record.ok;
    }
    if (r.kind === "desktop") {
      const link = domain.call<any>("plugins.desktop", { protocol: config.protocol, host: config.host, port: config.port });
      if (!("error" in link)) desktop = link.ok;
    }
    return {
      id: r.id, network_id: r.network_id, node_id: r.node_id, kind: r.kind, name: r.name,
      config, enabled: !!r.enabled, created_at: r.created_at, dns_sd: dnsSd, desktop,
    };
  };

  api.get("/orgs/:org/networks/:id/plugins", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    const rows = await many(db, "SELECT * FROM plugins WHERE network_id = ? ORDER BY created_at", network.id);
    return c.json({ plugins: rows.map(pluginView) });
  });

  api.post("/orgs/:org/networks/:id/plugins", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const kind = str(body, "kind", { required: true, max: 32 })!;
    if (kind !== "wol" && kind !== "printer" && kind !== "desktop" && kind !== "usb") throw bad("invalid_kind");
    const name = str(body, "name", { required: true, max: 120 })!;
    const nodeId = str(body, "node_id", { required: true, max: 64 })!;
    if (!(await one(db, "SELECT 1 FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.node_id = ? AND x.network_id = ? AND n.org_id = ?", nodeId, network.id, org.id))) {
      throw bad("node_not_in_network");
    }
    const config = pluginConfig(kind, name, body?.config);
    if (await one(db, "SELECT 1 FROM plugins WHERE network_id = ? AND name = ?", network.id, name)) throw new HttpError(409, "name_in_use");
    const pluginId = uuid();
    await exec(
      db,
      "INSERT INTO plugins (id, org_id, network_id, node_id, kind, name, config, created_at) VALUES (?,?,?,?,?,?,?,?)",
      pluginId, org.id, network.id, nodeId, kind, name, JSON.stringify(config), now(),
    );
    await bump(org.id);
    await audit(org.id, user.id, "plugin.create", "plugin", pluginId, { kind, name });
    return c.json({ id: pluginId }, 201);
  });

  api.patch("/orgs/:org/networks/:id/plugins/:pid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const row = await one<any>(db, "SELECT * FROM plugins WHERE id = ? AND network_id = ?", c.req.param("pid"), network.id);
    if (!row) throw notFound();
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { max: 120 }) ?? row.name;
    const enabled = flag(body, "enabled") ?? row.enabled;
    await exec(db, "UPDATE plugins SET name = ?, enabled = ? WHERE id = ?", name, enabled, row.id);
    await bump(org.id);
    await audit(org.id, user.id, "plugin.update", "plugin", row.id, { name, enabled: !!enabled });
    return c.json({ ok: true });
  });

  api.delete("/orgs/:org/networks/:id/plugins/:pid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM plugins WHERE id = ? AND network_id = ?", c.req.param("pid"), network.id);
    if (!res.meta.changes) throw notFound();
    await exec(db, "DELETE FROM plugin_jobs WHERE plugin_id = ? AND status = 'pending'", c.req.param("pid"));
    await bump(org.id);
    await audit(org.id, user.id, "plugin.delete", "plugin", c.req.param("pid"));
    return c.json({ ok: true });
  });

  api.post("/orgs/:org/networks/:id/plugins/:pid/run", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const row = await one<any>(db, "SELECT * FROM plugins WHERE id = ? AND network_id = ?", c.req.param("pid"), network.id);
    if (!row) throw notFound();
    if (!row.enabled) throw bad("plugin_disabled");
    const body = await c.req.json().catch(() => ({}));
    const action = str(body, "action", { max: 32 }) ?? pluginAction(row.kind) ?? "run";
    if (action !== pluginAction(row.kind)) throw bad("invalid_action");
    const jobId = uuid();
    await exec(db, "INSERT INTO plugin_jobs (id, org_id, plugin_id, action, status, created_at) VALUES (?,?,?,?,'pending',?)", jobId, org.id, row.id, action, now());
    await bump(org.id);
    await audit(org.id, user.id, "plugin.run", "plugin", row.id, { action, job: jobId });
    background(c, emitWebhook(org.id, "plugin.run", { plugin: row.id, action, job: jobId }));
    return c.json({ id: jobId, status: "pending" });
  });

  api.post("/control/v2/jobs/:jid", async (c) => {
    const { kind, device } = await deviceAuth(c);
    const body = await c.req.json().catch(() => ({}));
    const status = str(body, "status", { required: true, max: 16 })!;
    if (status !== "done" && status !== "failed") throw bad("invalid_status");
    const detail = str(body, "detail", { max: 500 }) ?? "";
    return idempotent(c, kind, device.id, async () => {
      const row = await one<any>(db, "SELECT j.id, p.node_id FROM plugin_jobs j JOIN plugins p ON p.id = j.plugin_id WHERE j.id = ?", c.req.param("jid"));
      if (!row) throw notFound("job_not_found");
      if (row.node_id !== device.id) throw new HttpError(403, "not_job_owner");
      const res = await exec(db, "UPDATE plugin_jobs SET status = ?, detail = ?, finished_at = ? WHERE id = ? AND status = 'pending'", status, detail, now(), row.id);
      if (!res.meta.changes) throw new HttpError(409, "job_finished");
      return c.json({ ok: true });
    });
  });

  // --------------------------------------------------------------- webhooks
  const WEBHOOK_EVENTS = ["member.joined", "node.enrolled", "terminal.enrolled", "plugin.run", "app.grant", "payment.paid", "node.offline", "node.online", "terminal.offline", "terminal.online"];

  const hmacHex = async (secret: string, message: string) => {
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
    return [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
  };

  async function sendWebhook(hook: any, event: string, data: unknown) {
    const body = JSON.stringify({ event, org_id: hook.org_id, at: now(), data });
    return postWebhook(hook, event, body);
  }

  /** Posts one body with a fresh signature, records the attempt and returns the delivery id. */
  async function postWebhook(hook: any, event: string, body: string) {
    const timestamp = String(now());
    const signature = `sha256=${await hmacHex(hook.secret, `${timestamp}.${body}`)}`;
    let status = "failed";
    let code: number | null = null;
    let error = "";
    try {
      const response = await fetch(hook.url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fasttier-event": event,
          "x-fasttier-timestamp": timestamp,
          "x-fasttier-signature": signature,
        },
        body,
      });
      code = response.status;
      if (response.ok) status = "ok";
      else error = `HTTP ${code}`;
    } catch (caught: any) {
      error = String(caught?.message ?? caught);
    }
    const id = uuid();
    await exec(
      db,
      "INSERT INTO webhook_deliveries (id, org_id, webhook_id, event, status, response_code, error, payload, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      id, hook.org_id, hook.id, event, status, code, error.slice(0, 500), body, now(),
    );
    return { id, status, response_code: code, error };
  }

  async function emitWebhook(orgId: string, event: string, data: unknown) {
    for (const hook of await many<any>(db, "SELECT * FROM webhooks WHERE org_id = ? AND enabled = 1", orgId)) {
      const events = json(hook.events, []) as string[];
      if (events.length && !events.includes(event)) continue;
      await sendWebhook(hook, event, data);
    }
  }

  /** Deliveries happen after the response; fall back to awaiting where waitUntil is absent. */
  function background(c: any, task: Promise<unknown>) {
    const settled = task.catch(() => {});
    try {
      c.executionCtx.waitUntil(settled);
    } catch {
      /* nothing left to wait for */
    }
  }

  const webhookView = (r: any) => ({ id: r.id, url: r.url, events: json(r.events, []), enabled: !!r.enabled, created_at: r.created_at });

  const webhookUrl = (value: string) => {
    let url: URL;
    try { url = new URL(value); } catch { throw bad("invalid_url"); }
    if (url.protocol !== "http:" && url.protocol !== "https:") throw bad("invalid_url");
    return url.toString();
  };

  const webhookEvents = (value: unknown): string[] => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value) || value.length > WEBHOOK_EVENTS.length) throw bad("invalid_request", "events must be a list");
    for (const event of value) if (!WEBHOOK_EVENTS.includes(String(event))) throw bad("invalid_event");
    return value.map(String);
  };

  api.get("/orgs/:org/webhooks", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const rows = await many(db, "SELECT * FROM webhooks WHERE org_id = ? ORDER BY created_at", org.id);
    return c.json({ webhooks: rows.map(webhookView) });
  });

  api.post("/orgs/:org/webhooks", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const body = await c.req.json().catch(() => ({}));
    const url = webhookUrl(str(body, "url", { required: true, max: 2048 })!);
    const events = webhookEvents(body.events);
    const id = uuid();
    const secret = `whsec_${randomToken(32)}`;
    await exec(db, "INSERT INTO webhooks (id, org_id, url, secret, events, created_at) VALUES (?,?,?,?,?,?)", id, org.id, url, secret, JSON.stringify(events), now());
    await bump(org.id);
    await audit(org.id, user.id, "webhook.create", "webhook", id, { url, events });
    return c.json({ id, secret }, 201);
  });

  api.patch("/orgs/:org/webhooks/:wid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const row = await one<any>(db, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", c.req.param("wid"), org.id);
    if (!row) throw notFound();
    const body = await c.req.json().catch(() => ({}));
    const url = body.url === undefined || body.url === null ? row.url : webhookUrl(str(body, "url", { required: true, max: 2048 })!);
    const events = body.events === undefined || body.events === null ? json(row.events, []) : webhookEvents(body.events);
    const enabled = flag(body, "enabled") ?? row.enabled;
    await exec(db, "UPDATE webhooks SET url = ?, events = ?, enabled = ? WHERE id = ?", url, JSON.stringify(events), enabled, row.id);
    await bump(org.id);
    await audit(org.id, user.id, "webhook.update", "webhook", row.id, { url, enabled: !!enabled });
    return c.json({ ok: true });
  });

  api.delete("/orgs/:org/webhooks/:wid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const res = await exec(db, "DELETE FROM webhooks WHERE id = ? AND org_id = ?", c.req.param("wid"), org.id);
    if (!res.meta.changes) throw notFound();
    await exec(db, "DELETE FROM webhook_deliveries WHERE webhook_id = ?", c.req.param("wid"));
    await bump(org.id);
    await audit(org.id, user.id, "webhook.delete", "webhook", c.req.param("wid"));
    return c.json({ ok: true });
  });

  api.get("/orgs/:org/webhooks/:wid/deliveries", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const rows = await many(
      db,
      "SELECT id, event, status, response_code, error, created_at FROM webhook_deliveries WHERE webhook_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT 50",
      c.req.param("wid"), org.id,
    );
    return c.json({ deliveries: rows });
  });

  api.post("/orgs/:org/webhooks/:wid/deliveries/:did/retry", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const delivery = await one<any>(
      db,
      "SELECT event, payload FROM webhook_deliveries WHERE id = ? AND webhook_id = ? AND org_id = ?",
      c.req.param("did"), c.req.param("wid"), org.id,
    );
    if (!delivery) throw notFound();
    const hook = await one<any>(db, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", c.req.param("wid"), org.id);
    if (!hook) throw notFound();
    if (!hook.enabled) throw new HttpError(409, "webhook_disabled");
    if (typeof delivery.payload !== "string") throw new HttpError(409, "payload_unavailable");
    const result = await postWebhook(hook, delivery.event, delivery.payload);
    await audit(org.id, user.id, "webhook.retry", "webhook", hook.id, { delivery: c.req.param("did"), status: result.status });
    return c.json(result);
  });

  api.post("/orgs/:org/webhooks/:wid/test", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const row = await one<any>(db, "SELECT * FROM webhooks WHERE id = ? AND org_id = ?", c.req.param("wid"), org.id);
    if (!row) throw notFound();
    const result = await sendWebhook(row, "test", { message: "FastTier webhook test" });
    await audit(org.id, user.id, "webhook.test", "webhook", row.id, { status: result.status });
    return c.json(result);
  });

  api.post("/gateway/grant", async (c) => {
    const user = requireUser(c);
    const body = await c.req.json().catch(() => ({}));
    const host = call<{ host: string }>("access.host", { host: str(body, "host", { required: true, max: 253 }) }).host;
    const row = await one<any>(db, "SELECT * FROM gateway_apps WHERE host = ? AND enabled = 1", host);
    if (!row) throw notFound("app_not_found");
    if (row.require === "public") throw bad("app_is_public");
    const membership = await one<{ role: string; status: string }>(db, "SELECT role, status FROM org_members WHERE org_id = ? AND user_id = ?", row.org_id, user.id);
    if (membership?.status === "suspended") throw forbidden("access_denied");
    const role = membership?.role ?? null;
    const grants = await many<any>(db, "SELECT email, expires_at FROM access_grants WHERE app_id = ? AND expires_at > ?", row.id, now());
    const decision = call<{ allow: boolean; reason: string }>("access.evaluate", { policy: appPolicy(row, grants), subject: { email: user.email, role }, now: now() });
    if (!decision.allow) throw new HttpError(403, "access_denied", decision.reason);
    const { privateKey } = await signingKey();
    const issued = now();
    const { token } = call<{ token: string }>("jwt.sign", {
      private_key: privateKey,
      claims: { iss: "fasttier", sub: user.id, email: user.email, aud: host, org: row.org_id, role, iat: issued, exp: issued + GRANT_TTL },
    });
    return c.json({ token, expires_at: issued + GRANT_TTL });
  });

  // ------------------------------------------------------------------- DNS
  const DNS_TYPES = ["A", "AAAA", "CNAME", "TXT", "SRV", "MX"];

  api.get("/orgs/:org/networks/:id/dns", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const network = await getNetwork(org.id, c.req.param("id"));
    return c.json({ records: await many(db, "SELECT id, name, type, value, ttl FROM dns_records WHERE network_id = ? ORDER BY name, type", network.id) });
  });

  api.post("/orgs/:org/networks/:id/dns", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 253 })!.toLowerCase();
    const type = (str(body, "type", { required: true }) as string).toUpperCase();
    const value = str(body, "value", { required: true, max: 512 })!;
    if (!DNS_TYPES.includes(type)) throw bad("invalid_dns_type");
    if (!/^(@|[a-z0-9_*]([a-z0-9_.-]*[a-z0-9_])?)$/.test(name)) throw bad("invalid_dns_name");
    // The domain crate rejects anything that is not a valid IPv4 address.
    if (type === "A") call("ipam.overlaps", { cidr: `${value}/32`, others: [] });
    const ttl = body.ttl === undefined ? 60 : Number(body.ttl);
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 86400) throw bad("invalid_ttl");
    if (await one(db, "SELECT 1 FROM dns_records WHERE network_id = ? AND name = ? AND type = ? AND value = ?", network.id, name, type, value)) {
      throw new HttpError(409, "record_exists");
    }
    const id = uuid();
    await exec(db, "INSERT INTO dns_records (id, network_id, name, type, value, ttl) VALUES (?,?,?,?,?,?)", id, network.id, name, type, value, ttl);
    await bump(org.id);
    await audit(org.id, user.id, "dns.create", "dns", id, { name, type, value });
    return c.json({ id }, 201);
  });

  api.delete("/orgs/:org/networks/:id/dns/:rid", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const network = await getNetwork(org.id, c.req.param("id"));
    const res = await exec(db, "DELETE FROM dns_records WHERE id = ? AND network_id = ?", c.req.param("rid"), network.id);
    if (!res.meta.changes) throw notFound();
    await bump(org.id);
    await audit(org.id, user.id, "dns.delete", "dns", c.req.param("rid"));
    return c.json({ ok: true });
  });

  // ------------------------------------------------------------- join keys
  api.get("/orgs/:org/join-keys", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const rows = await many(db, "SELECT id, label, network_ids, tags, max_uses, used_count, expires_at, device_ttl, created_at FROM join_keys WHERE org_id = ? ORDER BY created_at DESC", org.id);
    return c.json({ keys: rows.map((r) => ({ ...r, network_ids: json(r.network_ids), tags: json(r.tags) })) });
  });

  api.post("/orgs/:org/join-keys", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const body = await c.req.json().catch(() => ({}));
    const networkIds: string[] = Array.isArray(body.network_ids) ? body.network_ids : [];
    for (const id of networkIds) await getNetwork(org.id, String(id));
    const tags: string[] = Array.isArray(body.tags) ? body.tags.map(String) : [];
    const maxUses = body.max_uses === undefined || body.max_uses === null ? null : Number(body.max_uses);
    if (maxUses !== null && (!Number.isInteger(maxUses) || maxUses < 1)) throw bad("invalid_request", "max_uses");
    const expiresIn = body.expires_in === undefined || body.expires_in === null ? null : Number(body.expires_in);
    const deviceTtl = body.device_ttl === undefined || body.device_ttl === null || body.device_ttl === 0 ? null : Number(body.device_ttl);
    if (deviceTtl !== null && (!Number.isInteger(deviceTtl) || deviceTtl < 1 || deviceTtl > MAX_DEVICE_TTL)) throw bad("invalid_request", "device_ttl");
    const key = `ftk_${randomToken(24)}`;
    const id = uuid();
    await exec(
      db,
      "INSERT INTO join_keys (id, org_id, key_hash, label, network_ids, tags, max_uses, expires_at, device_ttl, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      id, org.id, await sha256Hex(key), str(body, "label") ?? "", JSON.stringify(networkIds), JSON.stringify(tags), maxUses,
      expiresIn ? now() + expiresIn : null, deviceTtl, user.id, now(),
    );
    await audit(org.id, user.id, "joinkey.create", "join_key", id);
    return c.json({ id, key }, 201);
  });

  api.delete("/orgs/:org/join-keys/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const res = await exec(db, "DELETE FROM join_keys WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!res.meta.changes) throw notFound();
    await audit(org.id, user.id, "joinkey.delete", "join_key", c.req.param("id"));
    return c.json({ ok: true });
  });

  // ----------------------------------------------------------------- nodes
  const parseHealth = (value: unknown) => {
    if (typeof value !== "string" || !value) return null;
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch { return null; }
  };
  const healthWarnings = (health: any) => {
    const out: string[] = [];
    if (health?.disk_encrypted === false) out.push("disk_not_encrypted");
    if (health?.firewall === false) out.push("firewall_off");
    return out;
  };

  const upgradeView = (n: any) =>
    n.upgrade_version
      ? {
          version: n.upgrade_version,
          url: n.upgrade_url,
          sha256: n.upgrade_sha256,
          status: n.upgrade_status,
          detail: n.upgrade_detail,
          requested_at: n.upgrade_requested_at,
          reported_at: n.upgrade_reported_at,
        }
      : null;

  const nodeView = (n: any) => ({
    local_ssh: !!n.local_ssh_allowed,
    local_ssh_allowed: !!n.local_ssh_allowed,
    local_ssh_ready: !!n.local_ssh_ready,
    id: n.id,
    org_id: n.org_id,
    owner_user_id: n.owner_user_id,
    name: n.name,
    status: n.status,
    online: !!n.last_seen && n.last_seen > now() - ONLINE_WINDOW,
    alerted: n.alert_at !== null && n.alert_at !== undefined,
    last_seen: n.last_seen,
    os: n.os,
    version: n.version,
    public_addrs: json(n.public_addrs),
    tags: json(n.tags),
    allow_relay: !!n.allow_relay,
    allow_terminal: !!n.allow_terminal,
    max_terminals: n.max_terminals,
    wg_port: n.wg_port,
    vless_port: n.vless_port,
    load: n.load,
    key_expires_at: n.key_expires_at,
    expires_at: n.expires_at,
    health: parseHealth(n.health),
    health_at: n.health_at,
    warnings: healthWarnings(parseHealth(n.health)),
    upgrade: upgradeView(n),
  });

  api.get("/orgs/:org/nodes", async (c) => {
    const { org, user, role } = await orgAccess(c, c.req.param("org"));
    await sweepExpired();
    const rows = await many(db, `SELECT nodes.*, EXISTS (SELECT 1 FROM member_local_ssh_grants g WHERE g.org_id=nodes.org_id AND g.device_id=nodes.id AND g.user_id=?) AS local_ssh_allowed FROM nodes WHERE org_id=? AND (? OR owner_user_id=? OR id IN
      (SELECT device_id FROM member_device_reads WHERE org_id=? AND user_id=?)) ORDER BY created_at`,
      user.id, org.id, Number(NETWORK.includes(role)), user.id, org.id, user.id);
    return c.json({ nodes: rows.map(nodeView) });
  });

  async function getNode(orgId: string, id: string) {
    const node = await one<any>(db, "SELECT * FROM nodes WHERE id = ? AND org_id = ?", id, orgId);
    if (!node) throw notFound("node_not_found");
    return node;
  }

  api.patch("/orgs/:org/nodes/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const sets: string[] = [];
    const values: unknown[] = [];
    const name = str(body, "name", { max: 100 });
    if (name !== undefined) (sets.push("name = ?"), values.push(name));
    const status = str(body, "status");
    if (status !== undefined) {
      if (!["active", "disabled"].includes(status)) throw bad("invalid_status");
      sets.push("status = ?");
      values.push(status);
    }
    for (const key of ["allow_relay", "allow_terminal"]) {
      const v = flag(body, key);
      if (v !== undefined) (sets.push(`${key} = ?`), values.push(v));
    }
    if (body.max_terminals !== undefined) {
      if (body.max_terminals !== null && (!Number.isInteger(body.max_terminals) || body.max_terminals < 0)) throw bad("invalid_request", "max_terminals");
      sets.push("max_terminals = ?");
      values.push(body.max_terminals);
    }
    if (body.wg_port !== undefined) {
      if (!Number.isInteger(body.wg_port) || body.wg_port < 1 || body.wg_port > 65535) throw bad("invalid_request", "wg_port");
      sets.push("wg_port = ?");
      values.push(body.wg_port);
    }
    if (body.vless_port !== undefined) {
      // null turns the VLESS portal off for this node.
      if (body.vless_port !== null && (!Number.isInteger(body.vless_port) || body.vless_port < 1 || body.vless_port > 65535)) throw bad("invalid_request", "vless_port");
      sets.push("vless_port = ?");
      values.push(body.vless_port);
    }
    if (Array.isArray(body.tags)) (sets.push("tags = ?"), values.push(JSON.stringify(body.tags.map(String))));
    if (body.expires_in !== undefined) {
      sets.push("expires_at = ?");
      values.push(expiryValue(body.expires_in));
    }
    if (sets.length) {
      await exec(db, `UPDATE nodes SET ${sets.join(", ")} WHERE id = ?`, ...values, node.id);
      await bump(org.id);
      await audit(org.id, user.id, "node.update", "node", node.id, body);
    }
    return c.json(nodeView((await one(db, "SELECT * FROM nodes WHERE id = ?", node.id))!));
  });

  // Queue one binary per node; the node downloads, verifies and reports it.
  api.put("/orgs/:org/nodes/:id/upgrade", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const version = str(body, "version", { required: true, max: 64 })!;
    if (/\s/.test(version)) throw bad("invalid_version");
    const url = str(body, "url", { required: true, max: 2048 })!;
    let parsed: URL;
    try { parsed = new URL(url); } catch { throw bad("invalid_download_url"); }
    if (!["http:", "https:"].includes(parsed.protocol)) throw bad("invalid_download_url");
    const sha256 = str(body, "sha256", { required: true, max: 64 })!;
    if (!/^[0-9a-fA-F]{64}$/.test(sha256)) throw bad("invalid_sha256");
    await exec(
      db,
      "UPDATE nodes SET upgrade_version = ?, upgrade_url = ?, upgrade_sha256 = ?, upgrade_status = 'pending', upgrade_detail = NULL, upgrade_requested_at = ?, upgrade_reported_at = NULL WHERE id = ?",
      version, url, sha256.toLowerCase(), now(), node.id,
    );
    await bump(org.id);
    await audit(org.id, user.id, "node.upgrade", "node", node.id, { version, url });
    return c.json(nodeView((await one(db, "SELECT * FROM nodes WHERE id = ?", node.id))!));
  });

  api.delete("/orgs/:org/nodes/:id/upgrade", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    if (!node.upgrade_version) throw notFound("upgrade_not_found");
    await exec(
      db,
      "UPDATE nodes SET upgrade_version = NULL, upgrade_url = NULL, upgrade_sha256 = NULL, upgrade_status = NULL, upgrade_detail = NULL, upgrade_requested_at = NULL, upgrade_reported_at = NULL WHERE id = ?",
      node.id,
    );
    await bump(org.id);
    await audit(org.id, user.id, "node.upgrade.cancel", "node", node.id, { version: node.upgrade_version });
    return c.json(nodeView((await one(db, "SELECT * FROM nodes WHERE id = ?", node.id))!));
  });

  api.delete("/orgs/:org/nodes/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    await exec(db, "DELETE FROM nodes WHERE id = ?", node.id);
    await bump(org.id);
    await audit(org.id, user.id, "node.delete", "node", node.id);
    return c.json({ ok: true });
  });

  api.post("/orgs/:org/nodes/:id/approve", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    if (node.status !== "pending") throw bad("not_pending");
    const body = await c.req.json().catch(() => ({}));
    const owner = str(body, "owner_user_id");
    if (owner && !(await one(db, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", org.id, owner))) throw bad("owner_not_member");
    const networks = await Promise.all((Array.isArray(body.network_ids) ? body.network_ids : []).map((id: unknown) => getNetwork(org.id, String(id))));
    for (const network of networks) await joinDevice("node", node.id, network);
    await exec(db, "UPDATE nodes SET status = 'active', owner_user_id = ? WHERE id = ?", owner ?? null, node.id);
    await bump(org.id);
    await audit(org.id, user.id, "node.approve", "node", node.id, { owner });
    background(c, emitWebhook(org.id, "node.enrolled", { device_id: node.id, name: node.name, status: "active", approved: true }));
    return c.json(nodeView((await one(db, "SELECT * FROM nodes WHERE id = ?", node.id))!));
  });

  api.post("/orgs/:org/nodes/:id/networks", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const network = await getNetwork(org.id, str(body, "network_id", { required: true })!);
    const ip = await joinDevice("node", node.id, network, str(body, "ip"));
    await bump(org.id);
    await audit(org.id, user.id, "node.join", "node", node.id, { network: network.id, ip });
    return c.json({ ip }, 201);
  });

  api.delete("/orgs/:org/nodes/:id/networks/:network", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const node = await getNode(org.id, c.req.param("id"));
    await exec(db, "DELETE FROM node_networks WHERE node_id = ? AND network_id = ?", node.id, c.req.param("network"));
    await bump(org.id);
    await audit(org.id, user.id, "node.leave", "node", node.id, { network: c.req.param("network") });
    return c.json({ ok: true });
  });

  // --------------------------------------------------------- node templates
  const templateConfig = (value: any) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) throw bad("invalid_request", "config must be an object");
    const allowed = ["allow_relay", "allow_terminal", "max_terminals", "tags"];
    for (const key of Object.keys(value)) if (!allowed.includes(key)) throw bad("invalid_request", `unknown config field ${key}`);
    const flagOf = (key: string) => {
      if (value[key] === undefined) return true;
      if (typeof value[key] !== "boolean") throw bad("invalid_request", `${key} must be a boolean`);
      return value[key] as boolean;
    };
    let max_terminals: number | null = null;
    if (value.max_terminals !== undefined && value.max_terminals !== null) {
      if (!Number.isInteger(value.max_terminals) || value.max_terminals < 0 || value.max_terminals > 10000) {
        throw bad("invalid_request", "max_terminals must be between 0 and 10000");
      }
      max_terminals = value.max_terminals;
    }
    const tags: string[] = [];
    if (value.tags !== undefined) {
      if (!Array.isArray(value.tags)) throw bad("invalid_request", "tags must be an array");
      if (value.tags.length > 20) throw bad("invalid_request", "at most 20 tags");
      for (const tag of value.tags) {
        if (typeof tag !== "string" || !tag.trim()) throw bad("invalid_request", "tags must be strings");
        const clean = tag.trim();
        if ([...clean].length > 32) throw bad("invalid_request", "a tag must be at most 32 characters");
        if (!tags.includes(clean)) tags.push(clean);
      }
    }
    return { allow_relay: flagOf("allow_relay"), allow_terminal: flagOf("allow_terminal"), max_terminals, tags };
  };
  const templateView = (row: any) => ({
    id: row.id,
    org_id: row.org_id,
    name: row.name,
    config: json(row.config, {}),
    created_at: row.created_at,
  });
  const getTemplate = async (orgId: string, id: string) => {
    const row = await one<any>(db, "SELECT * FROM node_templates WHERE id = ? AND org_id = ?", id, orgId);
    if (!row) throw notFound("template_not_found");
    return row;
  };

  api.get("/orgs/:org/node-templates", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const rows = await many<any>(db, "SELECT * FROM node_templates WHERE org_id = ? ORDER BY created_at, name", org.id);
    return c.json({ templates: rows.map(templateView) });
  });

  api.post("/orgs/:org/node-templates", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 40 })!.trim();
    if (!name) throw bad("invalid_name");
    const config = templateConfig(body.config);
    if (await one(db, "SELECT 1 FROM node_templates WHERE org_id = ? AND name = ?", org.id, name)) throw new HttpError(409, "name_taken");
    const id = uuid();
    await exec(db, "INSERT INTO node_templates (id, org_id, name, config, created_at) VALUES (?,?,?,?,?)", id, org.id, name, JSON.stringify(config), now());
    await audit(org.id, user.id, "node_template.create", "node_template", id, { name });
    return c.json(templateView((await one(db, "SELECT * FROM node_templates WHERE id = ?", id))!), 201);
  });

  api.patch("/orgs/:org/node-templates/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const template = await getTemplate(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { max: 40 });
    if (name !== undefined) {
      const clean = name.trim();
      if (!clean) throw bad("invalid_name");
      if (await one(db, "SELECT 1 FROM node_templates WHERE org_id = ? AND name = ? AND id != ?", org.id, clean, template.id)) throw new HttpError(409, "name_taken");
      await exec(db, "UPDATE node_templates SET name = ? WHERE id = ?", clean, template.id);
    }
    if (body.config !== undefined && body.config !== null) {
      const config = templateConfig(body.config);
      await exec(db, "UPDATE node_templates SET config = ? WHERE id = ?", JSON.stringify(config), template.id);
    }
    await audit(org.id, user.id, "node_template.update", "node_template", template.id);
    return c.json(templateView((await one(db, "SELECT * FROM node_templates WHERE id = ?", template.id))!));
  });

  api.delete("/orgs/:org/node-templates/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const template = await getTemplate(org.id, c.req.param("id"));
    await exec(db, "DELETE FROM node_templates WHERE id = ?", template.id);
    await audit(org.id, user.id, "node_template.delete", "node_template", template.id);
    return c.json({ ok: true });
  });

  api.post("/orgs/:org/node-templates/:id/apply", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const template = await getTemplate(org.id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    if (!Array.isArray(body.node_ids) || !body.node_ids.length || body.node_ids.length > 500) throw bad("invalid_node_ids");
    const config = json(template.config, {});
    const tags = JSON.stringify(Array.isArray(config.tags) ? config.tags : []);
    for (const node of body.node_ids) {
      if (typeof node !== "string" || !node) throw bad("invalid_node_ids");
      if (!(await one(db, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", node, org.id))) throw notFound("node_not_found");
    }
    let applied = 0;
    for (const node of body.node_ids) {
      const result = await exec(
        db,
        "UPDATE nodes SET allow_relay = ?, allow_terminal = ?, max_terminals = ?, tags = ? WHERE id = ? AND org_id = ?",
        config.allow_relay === false ? 0 : 1,
        config.allow_terminal === false ? 0 : 1,
        config.max_terminals ?? null,
        tags,
        node,
        org.id,
      );
      if (!result.meta.changes) throw notFound("node_not_found");
      applied += result.meta.changes;
    }
    await bump(org.id);
    await audit(org.id, user.id, "node_template.apply", "node_template", template.id, { nodes: applied });
    return c.json({ applied });
  });

  directoryBrowse(api, db, now, c => requireUser(c).id, deviceAuth);

  // ------------------------------------------------------------------ files
  const FILE_CHUNK = 64 * 1024;
  const FILE_MAX = 8 * 1024 * 1024;
  const FILE_QUOTA = 256 * 1024 * 1024;
  const FILE_TTL = 7 * 86400;
  const fileView = (row: any) => ({
    id: row.id,
    name: row.name,
    size: row.size,
    sha256: row.sha256,
    content_type: row.content_type,
    target_kind: row.target_kind,
    target_id: row.target_id,
    uploader_user_id: row.uploader_user_id,
    downloads: row.downloads,
    created_at: row.created_at,
    expires_at: row.expires_at,
  });
  const fileName = (raw: string | undefined) => {
    const name = (raw ?? "").trim();
    if (!name || [...name].length > 255 || /[/\\\u0000-\u001f\u007f-\u009f]/.test(name)) throw bad("invalid_name");
    return name;
  };
  const fileTarget = async (orgId: string, raw: string | undefined) => {
    const text = raw ?? "";
    const colon = text.indexOf(":");
    const kind = colon === -1 ? text : text.slice(0, colon);
    const id = colon === -1 ? null : text.slice(colon + 1);
    if (kind === "org" && id === null) return { kind, id };
    if (!id) throw bad("invalid_target");
    if (kind === "user") {
      if (!(await one(db, "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?", orgId, id))) throw bad("invalid_target");
    } else if (kind === "node") {
      if (!(await one(db, "SELECT 1 FROM nodes WHERE id = ? AND org_id = ?", id, orgId))) throw bad("invalid_target");
    } else if (kind === "terminal") {
      if (!(await one(db, "SELECT 1 FROM terminals WHERE id = ? AND org_id = ?", id, orgId))) throw bad("invalid_target");
    } else {
      throw bad("invalid_target");
    }
    return { kind, id };
  };
  const canSeeFile = async (row: any, userId: string) => {
    if (row.uploader_user_id === userId) return true;
    if (row.target_kind === "org") return true;
    if (row.target_kind === "user") return row.target_id === userId;
    if (row.target_kind === "node") return !!(await one(db, "SELECT 1 FROM nodes WHERE id = ? AND owner_user_id = ?", row.target_id, userId));
    if (row.target_kind === "terminal") return !!(await one(db, "SELECT 1 FROM terminals WHERE id = ? AND user_id = ?", row.target_id, userId));
    return false;
  };

  api.get("/orgs/:org/files", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    await exec(db, "DELETE FROM files WHERE org_id = ? AND expires_at <= ?", org.id, now());
    const rows = NETWORK.includes(role)
      ? await many<any>(db, "SELECT * FROM files WHERE org_id = ? AND expires_at > ? ORDER BY created_at DESC", org.id, now())
      : await many<any>(
          db,
          "SELECT * FROM files WHERE org_id = ? AND expires_at > ? AND (uploader_user_id = ? OR target_kind = 'org' OR (target_kind = 'user' AND target_id = ?) OR (target_kind = 'node' AND target_id IN (SELECT id FROM nodes WHERE owner_user_id = ?)) OR (target_kind = 'terminal' AND target_id IN (SELECT id FROM terminals WHERE user_id = ?))) ORDER BY created_at DESC",
          org.id, now(), user.id, user.id, user.id, user.id,
        );
    return c.json({ files: rows.map(fileView) });
  });

  api.post("/orgs/:org/files", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"));
    const name = fileName(c.req.query("name"));
    const target = await fileTarget(org.id, c.req.query("to"));
    const bytes = new Uint8Array(await c.req.arrayBuffer());
    if (bytes.length > FILE_MAX) throw bad("file_too_large", `a file may be at most ${FILE_MAX} bytes`);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const sha = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const expected = (c.req.query("sha256") ?? "").trim();
    if (expected && expected.toLowerCase() !== sha) throw bad("hash_mismatch");
    await exec(db, "DELETE FROM files WHERE org_id = ? AND expires_at <= ?", org.id, now());
    const used = Number((await one<any>(db, "SELECT COALESCE(SUM(size), 0) AS total FROM files WHERE org_id = ? AND expires_at > ?", org.id, now()))?.total ?? 0);
    if (used + bytes.length > FILE_QUOTA) throw bad("file_quota_exceeded", "the organisation's file quota is full");
    const contentType = (c.req.header("content-type") ?? "").slice(0, 128) || "application/octet-stream";
    const id = uuid();
    const at = now();
    const statements = [
      db.prepare(
        "INSERT INTO files (id, org_id, uploader_user_id, name, size, sha256, content_type, target_kind, target_id, downloads, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
      ).bind(id, org.id, user.id, name, bytes.length, sha, contentType, target.kind, target.id, 0, at, at + FILE_TTL),
    ];
    for (let index = 0; index * FILE_CHUNK < bytes.length; index++) {
      statements.push(db.prepare("INSERT INTO file_chunks (file_id, idx, data) VALUES (?,?,?)").bind(id, index, bytes.slice(index * FILE_CHUNK, (index + 1) * FILE_CHUNK)));
    }
    await db.batch(statements);
    await audit(org.id, user.id, "file.upload", "file", id, { name, size: bytes.length, target_kind: target.kind, target_id: target.id });
    return c.json(fileView((await one(db, "SELECT * FROM files WHERE id = ?", id))!), 201);
  });

  api.get("/orgs/:org/files/:id", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const row = await one<any>(db, "SELECT * FROM files WHERE id = ? AND org_id = ? AND expires_at > ?", c.req.param("id"), org.id, now());
    if (!row) throw notFound("file_not_found");
    if (!NETWORK.includes(role) && !(await canSeeFile(row, user.id))) throw notFound("file_not_found");
    const chunks = await many<any>(db, "SELECT data FROM file_chunks WHERE file_id = ? ORDER BY idx", row.id);
    const parts = chunks.map((chunk) => (chunk.data instanceof ArrayBuffer ? new Uint8Array(chunk.data) : (chunk.data as Uint8Array)));
    const body = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      body.set(part, offset);
      offset += part.length;
    }
    await exec(db, "UPDATE files SET downloads = downloads + 1 WHERE id = ?", row.id);
    return new Response(body, {
      status: 200,
      headers: {
        "content-type": row.content_type,
        "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(row.name).replace(/[!'()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`)}`,
        "content-length": String(body.length),
        "x-file-sha256": row.sha256,
      },
    });
  });

  api.delete("/orgs/:org/files/:id", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const row = await one<any>(db, "SELECT * FROM files WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!row) throw notFound("file_not_found");
    if (row.uploader_user_id !== user.id && !NETWORK.includes(role)) throw forbidden();
    await exec(db, "DELETE FROM files WHERE id = ?", row.id);
    await audit(org.id, user.id, "file.delete", "file", row.id, { name: row.name });
    return c.json({ ok: true });
  });

  api.get("/orgs/:org/member-groups", async c => {
    const { org } = await orgAccess(c,c.req.param('org'),MANAGE);
    const groups = await many(db,'SELECT id,name FROM member_groups WHERE org_id=? ORDER BY name,id',org.id);
    const members = await many(db,'SELECT group_id,user_id FROM group_members WHERE org_id=? ORDER BY group_id,user_id',org.id);
    const devices = await many(db,'SELECT group_id,device_id,local_ssh FROM group_devices WHERE org_id=? ORDER BY group_id,device_id',org.id);
    return c.json({groups,members,devices});
  });
  api.post('/orgs/:org/member-groups', async c => {
    const { org, user } = await orgAccess(c,c.req.param('org'),MANAGE);
    const name = str(await c.req.json().catch(() => ({})), 'name', {required:true,max:64})!.trim();
    if (!name) throw bad('invalid_request');
    const id = uuid();
    const inserted = await exec(db,'INSERT INTO member_groups(org_id,id,name) VALUES(?,?,?) ON CONFLICT(org_id,name) DO NOTHING',org.id,id,name);
    if (!inserted.meta.changes) throw new HttpError(409,'group_name_taken');
    await audit(org.id,user.id,'group.create','member_group',id,{});
    return c.json({id,name},201);
  });
  api.delete('/orgs/:org/member-groups/:id',async c => {
    const { org, user } = await orgAccess(c,c.req.param('org'),MANAGE);
    const id = c.req.param('id');
    if (!(await exec(db,'DELETE FROM member_groups WHERE org_id=? AND id=?',org.id,id)).meta.changes) throw notFound('group_not_found');
    await audit(org.id,user.id,'group.delete','member_group',id,{});
    return c.json({ok:true});
  });
  api.on(['PUT','DELETE'],'/orgs/:org/member-groups/:id/:kind/:target',async c => {
    const { org, user } = await orgAccess(c,c.req.param('org'),MANAGE);
    const {id,kind,target} = c.req.param();
    if (kind === 'local-ssh') {
      const enabled = c.req.method === 'PUT';
      const updated = await exec(db, 'UPDATE group_devices SET local_ssh=? WHERE org_id=? AND group_id=? AND device_id=?', Number(enabled), org.id, id, target);
      if (!updated.meta.changes) throw notFound('binding_not_found');
      await audit(org.id, user.id, 'group.local_ssh', 'member_group', id, {device_id:target, enabled});
      return c.json({ok:true});
    }
    if (kind !== 'members' && kind !== 'devices') throw notFound('binding_not_found');
    const [table,column,source,key] = kind === 'members' ? ['group_members','user_id','org_members','user_id'] : ['group_devices','device_id','nodes','id'];
    if (!(await one(db,'SELECT 1 FROM member_groups WHERE org_id=? AND id=?',org.id,id))) throw notFound('group_not_found');
    const adding = c.req.method === 'PUT';
    if (adding) {
      if (!(await one(db,`SELECT 1 FROM ${source} WHERE org_id=? AND ${key}=?`,org.id,target))) throw notFound('target_not_found');
      await exec(db,`INSERT INTO ${table}(org_id,group_id,${column}) VALUES(?,?,?) ON CONFLICT DO NOTHING`,org.id,id,target);
    } else {
      await exec(db,`DELETE FROM ${table} WHERE org_id=? AND group_id=? AND ${column}=?`,org.id,id,target);
    }
    await audit(org.id,user.id,adding?'group.bind':'group.unbind','member_group',id,{kind,target_id:target});
    return c.json({ok:true});
  });

  api.get("/orgs/:org/lan-assets", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    return c.json({ assets: await many(db, "SELECT * FROM lan_assets WHERE org_id = ? ORDER BY name, id", org.id) });
  });

  api.post("/orgs/:org/lan-assets", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const body = await c.req.json().catch(() => ({}));
    const name = str(body, "name", { required: true, max: 64 })!.trim();
    if (!name) throw bad("invalid_request");
    const network = str(body, "network_id", { required: true, max: 64 })!;
    const gateway = str(body, "gateway_id", { required: true, max: 64 })!;
    const address = str(body, "address", { required: true, max: 15 })!;
    const parts = address.split(".");
    if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || String(Number(p)) !== p || Number(p) > 255)) throw bad("invalid_address");
    const mac = str(body, "mac", { max: 17 })?.toLowerCase() ?? null;
    if (mac && (mac.length !== 17 || !/^([a-f0-9]{2}:){5}[a-f0-9]{2}$/.test(mac))) throw bad("invalid_mac");
    const id = uuid();
    const inserted = await exec(db, `INSERT INTO lan_assets(id,org_id,name,address,network_id,gateway_id,mac)
      SELECT ?,?,?,?,?,?,? FROM node_networks nn JOIN nodes n ON n.id=nn.node_id JOIN networks w ON w.id=nn.network_id
      WHERE n.id=? AND w.id=? AND n.org_id=? AND w.org_id=? ON CONFLICT(network_id,address) DO NOTHING`,
      id, org.id, name, address, network, gateway, mac, gateway, network, org.id, org.id);
    if (!inserted.meta.changes) {
      if (await one(db, "SELECT 1 FROM lan_assets WHERE org_id=? AND network_id=? AND address=?", org.id, network, address)) throw new HttpError(409, "address_taken");
      throw bad("invalid_gateway");
    }
    await audit(org.id, user.id, "lan_asset.create", "lan_asset", id, {});
    return c.json({ id, org_id: org.id, name, address, network_id: network, gateway_id: gateway, mac }, 201);
  });

  api.delete("/orgs/:org/lan-assets/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const id = c.req.param("id");
    if (!(await exec(db, "DELETE FROM lan_assets WHERE id=? AND org_id=?", id, org.id)).meta.changes) throw notFound("asset_not_found");
    await audit(org.id, user.id, "lan_asset.delete", "lan_asset", id, {});
    return c.json({ ok: true });
  });

  // ------------------------------------------------------------- terminals
  const terminalView = (t: any) => ({
    id: t.id,
    user_id: t.user_id,
    org_id: t.org_id,
    name: t.name,
    protocol: t.protocol,
    node_id: t.node_id,
    status: t.status,
    last_seen: t.last_seen,
    alerted: t.alert_at !== null && t.alert_at !== undefined,
    key_expires_at: t.key_expires_at,
    expires_at: t.expires_at,
    health: parseHealth(t.health),
    health_at: t.health_at,
    warnings: healthWarnings(parseHealth(t.health)),
  });

  api.get("/orgs/:org/terminals", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    await sweepExpired();
    const all = NETWORK.includes(role);
    const rows = all
      ? await many(db, "SELECT * FROM terminals WHERE org_id = ? ORDER BY created_at", org.id)
      : await many(db, "SELECT * FROM terminals WHERE org_id = ? AND user_id = ? ORDER BY created_at", org.id, user.id);
    return c.json({ terminals: rows.map(terminalView) });
  });

  api.patch("/orgs/:org/terminals/:id", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const terminal = await one<any>(db, "SELECT * FROM terminals WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!terminal) throw notFound("terminal_not_found");
    const manager = NETWORK.includes(role);
    if (!manager && terminal.user_id !== user.id) throw forbidden();
    const body = await c.req.json().catch(() => ({}));
    const sets: string[] = [];
    const values: unknown[] = [];
    const name = str(body, "name", { max: 100 });
    if (name !== undefined) (sets.push("name = ?"), values.push(name));
    const status = str(body, "status");
    if (status !== undefined) {
      if (!["active", "disabled"].includes(status)) throw bad("invalid_status");
      if (!manager) throw forbidden();
      sets.push("status = ?");
      values.push(status);
    }
    if (body.node_id !== undefined) {
      if (!manager) throw forbidden();
      if (body.node_id !== null) await getNode(org.id, String(body.node_id));
      sets.push("node_id = ?");
      values.push(body.node_id);
    }
    if (body.expires_in !== undefined) {
      if (!manager) throw forbidden();
      sets.push("expires_at = ?");
      values.push(expiryValue(body.expires_in));
    }
    if (sets.length) {
      await exec(db, `UPDATE terminals SET ${sets.join(", ")} WHERE id = ?`, ...values, terminal.id);
      await bump(org.id);
      await audit(org.id, user.id, "terminal.update", "terminal", terminal.id, body);
    }
    return c.json(terminalView((await one(db, "SELECT * FROM terminals WHERE id = ?", terminal.id))!));
  });

  api.delete("/orgs/:org/terminals/:id", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const terminal = await one<any>(db, "SELECT * FROM terminals WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!terminal) throw notFound("terminal_not_found");
    if (!NETWORK.includes(role) && terminal.user_id !== user.id) throw forbidden();
    await exec(db, "DELETE FROM terminals WHERE id = ?", terminal.id);
    await bump(org.id);
    await audit(org.id, user.id, "terminal.delete", "terminal", terminal.id);
    return c.json({ ok: true });
  });

  // --------------------------------------------------------- key rotation
  async function rotateDevice(org: any, user: UserRow, kind: "node" | "terminal", id: string, body: any) {
    let expiresAt: number | null;
    if (body.expires_in === undefined || body.expires_in === null) {
      const days = Number(org.device_key_days ?? 0);
      expiresAt = days > 0 ? now() + days * 86_400 : null;
    } else {
      const seconds = body.expires_in;
      if (!Number.isInteger(seconds) || seconds < 1 || seconds > 31_536_000) throw bad("invalid_request", "expires_in");
      expiresAt = now() + seconds;
    }
    const token = `ftd_${randomToken(32)}`;
    const table = kind === "node" ? "nodes" : "terminals";
    await exec(db, `UPDATE ${table} SET token_hash = ?, key_expires_at = ? WHERE id = ?`, await sha256Hex(token), expiresAt, id);
    await bump(org.id);
    await audit(org.id, user.id, "device.rotate", kind, id, { expires_at: expiresAt });
    return { device_token: token, key_expires_at: expiresAt };
  }

  api.post("/orgs/:org/nodes/:id/rotate", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const node = await getNode(org.id, c.req.param("id"));
    if (!NETWORK.includes(role) && node.owner_user_id !== user.id) throw forbidden();
    return c.json(await rotateDevice(org, user, "node", node.id, await c.req.json().catch(() => ({}))));
  });

  api.post("/orgs/:org/terminals/:id/rotate", async (c) => {
    const { user, org, role } = await orgAccess(c, c.req.param("org"));
    const terminal = await one<any>(db, "SELECT * FROM terminals WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!terminal) throw notFound("terminal_not_found");
    if (!NETWORK.includes(role) && terminal.user_id !== user.id) throw forbidden();
    return c.json(await rotateDevice(org, user, "terminal", terminal.id, await c.req.json().catch(() => ({}))));
  });

  // ----------------------------------------------------------------- audit
  api.get("/orgs/:org/audit", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), AUDIT);
    const limit = Math.min(Number(c.req.query("limit") ?? 50) || 50, 200);
    const rows = await many(
      db,
      "SELECT id, actor_user_id, action, target_kind, target_id, detail, created_at FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
      org.id, limit,
    );
    return c.json({ logs: rows.map((r) => ({ ...r, detail: json(r.detail, {}) })) });
  });

  // ----------------------------------------------------------------- billing
  const SETTINGS = ["registration", "billing_enforce", "billing_default_entitlements", "public_url", "epay_url", "epay_pid", "epay_key", "mail_provider", "mail_from", "resend_key", "oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_label", "sms_provider", "sms_webhook_url", "sms_webhook_token", "captcha_provider", "turnstile_site_key", "turnstile_secret", "turnstile_verify_url", "turnstile_script_url", "passkey_rp_id", "passkey_rp_name", "passkey_origin", "stripe_secret", "stripe_webhook_secret", "stripe_base_url", "stripe_currency", "alert_offline_seconds", "brand_name", "brand_logo_url", "scim_token"];
  const SECRET_SETTINGS = ["epay_key", "resend_key", "oidc_client_secret", "sms_webhook_token", "turnstile_secret", "stripe_secret", "stripe_webhook_secret", "scim_token"];
  const MASK = "********";
  const cents = (value: unknown, key: string, min = 0) => {
    if (!Number.isInteger(value) || (value as number) < min || (value as number) > 10 ** 12) throw bad("invalid_request", `${key} must be an integer >= ${min}`);
    return value as number;
  };
  const requireSuper = (c: Context<{ Variables: Vars }>) => {
    const user = requireUser(c);
    if (!user.is_super_admin) throw forbidden();
    return user;
  };
  const setting = async (key: string) => (await one<{ value: string }>(db, "SELECT value FROM settings WHERE key = ?", key))?.value ?? null;

  /** Records every message in `mail_outbox`; delivery failures stay on the row. */
  async function sendMail(to: string, subject: string, body: string) {
    let used = (await setting("mail_provider")) ?? "capture";
    let error = "";
    if (used === "resend") {
      const key = await setting("resend_key");
      const from = await setting("mail_from");
      if (!key || !from) {
        used = "capture";
        error = "resend is not configured";
      } else {
        try {
          const response = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
            body: JSON.stringify({ from, to: [to], subject, text: body }),
          });
          if (!response.ok) error = `resend HTTP ${response.status}`;
        } catch (caught: any) {
          error = String(caught?.message ?? caught).slice(0, 500);
        }
      }
    }
    await exec(
      db,
      "INSERT INTO mail_outbox (id, to_addr, subject, body, provider, error, created_at) VALUES (?,?,?,?,?,?,?)",
      uuid(), to, subject, body, used, error, now(),
    );
  }

  /** Records every message in `sms_outbox`; a gateway failure stays on the row. */
  async function sendSms(to: string, text: string) {
    let used = (await setting("sms_provider")) ?? "capture";
    let error = "";
    if (used === "webhook") {
      const url = await setting("sms_webhook_url");
      const token = await setting("sms_webhook_token");
      if (!url) {
        used = "capture";
        error = "sms webhook is not configured";
      } else {
        try {
          const response = await fetch(url, {
            method: "POST",
            headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
            body: JSON.stringify({ to, text }),
          });
          if (!response.ok) error = `webhook HTTP ${response.status}`;
        } catch (caught: any) {
          error = String(caught?.message ?? caught).slice(0, 500);
        }
      }
    }
    await exec(
      db,
      "INSERT INTO sms_outbox (id, to_phone, body, provider, error, created_at) VALUES (?,?,?,?,?,?)",
      uuid(), to, text, used, error, now(),
    );
  }

  /** Asks the configured captcha provider; the browser never verifies itself. */
  async function requireCaptcha(body: any) {
    if ((await setting("captcha_provider")) !== "turnstile") return;
    const token = str(body, "captcha_token", { max: 2048 });
    if (!token) throw bad("invalid_captcha");
    const secret = await setting("turnstile_secret");
    if (!secret) throw bad("captcha_unavailable");
    const url = (await setting("turnstile_verify_url")) || "https://challenges.cloudflare.com/turnstile/v0/siteverify";
    let result: any;
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ secret, response: token }),
      });
      result = await response.json();
    } catch {
      throw bad("captcha_unavailable");
    }
    if (result?.success !== true) throw bad("invalid_captcha");
  }

  /** Discovery, the callback URL and RS256 verification shared by the OIDC routes. */
  async function oidcProvider() {
    const configured = await setting("oidc_issuer");
    const clientId = await setting("oidc_client_id");
    if (!configured || !clientId) throw bad("oidc_unavailable");
    const issuer = configured.replace(/\/+$/, "");
    let meta: any;
    try {
      const response = await fetch(`${issuer}/.well-known/openid-configuration`);
      if (!response.ok) throw new Error("discovery");
      meta = await response.json();
    } catch {
      throw bad("oidc_unavailable");
    }
    if (String(meta?.issuer ?? "").replace(/\/+$/, "") !== issuer) throw bad("oidc_unavailable");
    const endpoint = (key: string) => {
      const value = meta?.[key];
      if (typeof value !== "string" || !value.startsWith("http")) throw bad("oidc_unavailable");
      return value;
    };
    return {
      issuer,
      auth_url: endpoint("authorization_endpoint"),
      token_url: endpoint("token_endpoint"),
      jwks_url: endpoint("jwks_uri"),
      client_id: clientId,
      client_secret: (await setting("oidc_client_secret")) ?? "",
    };
  }

  async function oidcCallbackUrl(c: Context) {
    const base = ((await setting("public_url")) ?? "").replace(/\/+$/, "");
    return `${base || new URL(c.req.url).origin}/api/platform/v1/auth/oidc/callback`;
  }

  async function verifyIdToken(provider: any, token: string, nonce: string): Promise<any> {
    const [head, payload, signature] = token.split(".");
    if (!head || !payload || !signature) throw bad("oidc_failed");
    let header: any, claims: any;
    try {
      header = JSON.parse(new TextDecoder().decode(unb64url(head)));
      claims = JSON.parse(new TextDecoder().decode(unb64url(payload)));
    } catch {
      throw bad("oidc_failed");
    }
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (header.alg !== "RS256"
      || String(claims.iss ?? "").replace(/\/+$/, "") !== provider.issuer
      || !audience.includes(provider.client_id)
      || !(Number(claims.exp) >= now())
      || claims.nonce !== nonce) {
      throw bad("oidc_failed");
    }
    let keys: any[] = [];
    try {
      const document: any = await (await fetch(provider.jwks_url)).json();
      keys = document?.keys ?? [];
    } catch {
      throw bad("oidc_failed");
    }
    const jwk = keys.find((key) => key.kty === "RSA" && (!header.kid || key.kid === header.kid));
    if (!jwk) throw bad("oidc_failed");
    let valid = false;
    try {
      const key = await crypto.subtle.importKey(
        "jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"],
      );
      valid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5", key, unb64url(signature), new TextEncoder().encode(`${head}.${payload}`),
      );
    } catch {
      throw bad("oidc_failed");
    }
    if (!valid) throw bad("oidc_failed");
    return claims;
  }

  /** Plans, add-ons and the free-tier default merged into one set of quotas. */
  async function entitlementsOf(orgId: string): Promise<Record<string, any>> {
    const subs = await many<any>(
      db,
      "SELECT s.qty, p.kind, p.payload FROM subscriptions s JOIN products p ON p.id = s.product_id WHERE s.org_id = ? AND (s.expires_at IS NULL OR s.expires_at > ?)",
      orgId, now(),
    );
    const plans: unknown[] = [json((await setting("billing_default_entitlements")) ?? "{}", {})];
    const addons: unknown[] = [];
    for (const sub of subs) {
      const payload = json(sub.payload, {});
      if (sub.kind === "plan") for (let i = 0; i < sub.qty; i++) plans.push(payload);
      else addons.push({ ...payload, qty: sub.qty });
    }
    return call("pricing.entitlements", { plans, addons });
  }

  const enforcing = async () => (await setting("billing_enforce")) === "1";

  async function enforceQuota(orgId: string, resource: "networks" | "nodes" | "terminals") {
    if (!(await enforcing())) return;
    const quota = (await entitlementsOf(orgId))[resource];
    if (quota === "unlimited") return;
    const used = (await one<{ n: number }>(db, `SELECT COUNT(*) AS n FROM ${resource} WHERE org_id = ?`, orgId))!.n;
    if (used >= quota) throw new HttpError(402, "quota_exceeded", `the ${resource} allowance of ${quota} is used up`);
  }

  const balanceOf = async (orgId: string) => (await one<{ balance_cents: number }>(db, "SELECT balance_cents FROM wallets WHERE org_id = ?", orgId))?.balance_cents ?? 0;

  /** Moves money in or out of an organization's wallet and records the ledger entry. */
  async function moveMoney(orgId: string, delta: number, kind: string, ref = "", note = "") {
    if (delta > 0) {
      await exec(
        db,
        "INSERT INTO wallets (org_id, balance_cents, updated_at) VALUES (?,?,?) ON CONFLICT(org_id) DO UPDATE SET balance_cents = balance_cents + excluded.balance_cents, updated_at = excluded.updated_at",
        orgId, delta, now(),
      );
    } else {
      const changed = await exec(db, "UPDATE wallets SET balance_cents = balance_cents + ?, updated_at = ? WHERE org_id = ? AND balance_cents + ? >= 0", delta, now(), orgId, delta);
      if (changed.meta.changes === 0) throw new HttpError(402, "insufficient_balance");
    }
    const balance = await balanceOf(orgId);
    await exec(db, "INSERT INTO wallet_ledger (id, org_id, delta_cents, balance_after, kind, ref, note, created_at) VALUES (?,?,?,?,?,?,?,?)", uuid(), orgId, delta, balance, kind, ref, note.slice(0, 200), now());
    return balance;
  }

  const productView = (p: any) => ({
    id: p.id, code: p.code, kind: p.kind, name: p.name, description: p.description,
    price_cents: p.price_cents, months: p.months, payload: json(p.payload, {}), active: !!p.active, sort: p.sort,
  });

  function checkPayload(kind: string, payload: any) {
    if (!payload || typeof payload !== "object") throw bad("invalid_request", "payload");
    if (kind === "plan") call("pricing.entitlements", { plans: [payload] });
    else call("pricing.entitlements", { plans: [], addons: [{ ...payload, qty: 1 }] });
  }

  api.get("/billing/products", async (c) => {
    requireUser(c);
    return c.json({ products: (await many(db, "SELECT * FROM products WHERE active = 1 ORDER BY sort, price_cents")).map(productView) });
  });

  api.get("/admin/products", async (c) => {
    requireSuper(c);
    return c.json({ products: (await many(db, "SELECT * FROM products ORDER BY sort, price_cents")).map(productView) });
  });

  api.post("/admin/products", async (c) => {
    const user = requireSuper(c);
    const body = await c.req.json().catch(() => ({}));
    const code = str(body, "code", { required: true, max: 40 })!;
    if (!/^[a-z0-9][a-z0-9_-]{1,39}$/.test(code)) throw bad("invalid_request", "code");
    const kind = str(body, "kind", { required: true })!;
    if (kind !== "plan" && kind !== "addon") throw bad("invalid_kind");
    checkPayload(kind, body.payload);
    if (await one(db, "SELECT 1 FROM products WHERE code = ?", code)) throw new HttpError(409, "code_taken");
    const id = uuid();
    await exec(
      db,
      "INSERT INTO products (id, code, kind, name, description, price_cents, months, payload, active, sort, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      id, code, kind, str(body, "name", { required: true, max: 100 })!, str(body, "description", { max: 500 }) ?? "",
      cents(body.price_cents, "price_cents"), cents(body.months ?? 1, "months"), JSON.stringify(body.payload),
      flag(body, "active") ?? 1, cents(body.sort ?? 0, "sort"), now(),
    );
    await audit(null, user.id, "product.create", "product", id, { code });
    return c.json(productView((await one(db, "SELECT * FROM products WHERE id = ?", id))!), 201);
  });

  api.patch("/admin/products/:id", async (c) => {
    const user = requireSuper(c);
    const product = await one<any>(db, "SELECT * FROM products WHERE id = ?", c.req.param("id"));
    if (!product) throw notFound("product_not_found");
    const body = await c.req.json().catch(() => ({}));
    const sets: string[] = [];
    const values: unknown[] = [];
    const name = str(body, "name", { max: 100 });
    if (name !== undefined) (sets.push("name = ?"), values.push(name));
    if (body.description !== undefined) (sets.push("description = ?"), values.push(str(body, "description", { max: 500 }) ?? ""));
    if (body.price_cents !== undefined) (sets.push("price_cents = ?"), values.push(cents(body.price_cents, "price_cents")));
    if (body.sort !== undefined) (sets.push("sort = ?"), values.push(cents(body.sort, "sort")));
    const active = flag(body, "active");
    if (active !== undefined) (sets.push("active = ?"), values.push(active));
    if (sets.length) await exec(db, `UPDATE products SET ${sets.join(", ")} WHERE id = ?`, ...values, product.id);
    await audit(null, user.id, "product.update", "product", product.id);
    return c.json(productView((await one(db, "SELECT * FROM products WHERE id = ?", product.id))!));
  });

  api.get("/admin/mail", async (c) => {
    requireSuper(c);
    const limit = Math.min(Number(c.req.query("limit") ?? 50) || 50, 200);
    const rows = await many<any>(db, "SELECT id, to_addr, subject, body, provider, error, created_at FROM mail_outbox ORDER BY created_at DESC, rowid DESC LIMIT ?", limit);
    return c.json({
      messages: rows.map((row) => ({
        id: row.id, to: row.to_addr, subject: row.subject, body: row.body,
        provider: row.provider, error: row.error, created_at: row.created_at,
      })),
    });
  });

  api.get("/admin/sms", async (c) => {
    requireSuper(c);
    const limit = Math.min(Number(c.req.query("limit") ?? 50) || 50, 200);
    const rows = await many<any>(db, "SELECT id, to_phone, body, provider, error, created_at FROM sms_outbox ORDER BY created_at DESC, rowid DESC LIMIT ?", limit);
    return c.json({
      messages: rows.map((row) => ({
        id: row.id, to: row.to_phone, body: row.body,
        provider: row.provider, error: row.error, created_at: row.created_at,
      })),
    });
  });

  // ----------------------------------------------------- platform directory
  const directoryQuery = (c: Context<{ Variables: Vars }>) => {
    const pattern = `%${(c.req.query("q") ?? "").trim().toLowerCase()}%`;
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 200);
    const offset = Math.max(Number(c.req.query("offset") ?? 0) || 0, 0);
    return { pattern, limit, offset };
  };

  api.get("/admin/orgs", async (c) => {
    requireSuper(c);
    const { pattern, limit, offset } = directoryQuery(c);
    const rows = await many<any>(
      db,
      `SELECT o.id, o.slug, o.name, o.hidden, o.created_at,
              (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id) AS members,
              (SELECT COUNT(*) FROM networks n WHERE n.org_id = o.id) AS networks,
              (SELECT COUNT(*) FROM nodes d WHERE d.org_id = o.id) AS nodes,
              (SELECT COUNT(*) FROM terminals t WHERE t.org_id = o.id) AS terminals,
              COALESCE((SELECT balance_cents FROM wallets w WHERE w.org_id = o.id), 0) AS balance_cents
         FROM organizations o
        WHERE lower(o.name) LIKE ? OR lower(o.slug) LIKE ?
        ORDER BY o.created_at DESC, o.rowid
        LIMIT ? OFFSET ?`,
      pattern, pattern, limit, offset,
    );
    const total = await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM organizations WHERE lower(name) LIKE ? OR lower(slug) LIKE ?", pattern, pattern);
    return c.json({
      orgs: rows.map((row) => ({
        id: row.id, slug: row.slug, name: row.name, hidden: !!row.hidden, created_at: row.created_at,
        members: row.members, networks: row.networks, nodes: row.nodes, terminals: row.terminals,
        balance_cents: row.balance_cents,
      })),
      total: total?.n ?? 0,
    });
  });

  api.get("/admin/users", async (c) => {
    requireSuper(c);
    const { pattern, limit, offset } = directoryQuery(c);
    const rows = await many<any>(
      db,
      `SELECT u.id, u.email, u.username, u.phone, u.display_name, u.is_super_admin, u.status, u.created_at,
              (SELECT COUNT(*) FROM org_members m WHERE m.user_id = u.id) AS orgs,
              (SELECT COUNT(*) FROM terminals t WHERE t.user_id = u.id) AS terminals
         FROM users u
        WHERE lower(COALESCE(u.email, '')) LIKE ? OR lower(COALESCE(u.username, '')) LIKE ? OR lower(u.display_name) LIKE ?
        ORDER BY u.created_at DESC, u.rowid
        LIMIT ? OFFSET ?`,
      pattern, pattern, pattern, limit, offset,
    );
    const total = await one<{ n: number }>(
      db,
      "SELECT COUNT(*) AS n FROM users WHERE lower(COALESCE(email, '')) LIKE ? OR lower(COALESCE(username, '')) LIKE ? OR lower(display_name) LIKE ?",
      pattern, pattern, pattern,
    );
    return c.json({
      users: rows.map((row) => ({
        id: row.id, email: row.email, username: row.username, phone: row.phone,
        display_name: row.display_name, is_super_admin: !!row.is_super_admin, status: row.status,
        created_at: row.created_at, orgs: row.orgs, terminals: row.terminals,
      })),
      total: total?.n ?? 0,
    });
  });

  api.patch("/admin/users/:id", async (c) => {
    const actor = requireSuper(c);
    const id = c.req.param("id");
    const body = await c.req.json().catch(() => ({}));
    const status = str(body, "status", { required: true, max: 16 })!;
    if (!["active", "disabled"].includes(status)) throw bad("invalid_request", "status must be active or disabled");
    if (id === actor.id) throw bad("self_target");
    const target = await one<any>(db, "SELECT * FROM users WHERE id = ?", id);
    if (!target) throw notFound("user_not_found");
    if (status === "disabled" && target.is_super_admin) {
      const remaining = await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM users WHERE is_super_admin = 1 AND status = 'active' AND id != ?", id);
      if ((remaining?.n ?? 0) === 0) throw bad("last_super_admin");
    }
    await exec(db, "UPDATE users SET status = ? WHERE id = ?", status, id);
    if (status === "disabled") {
      await exec(db, "DELETE FROM sessions WHERE user_id = ?", id);
      await exec(db, "DELETE FROM api_tokens WHERE user_id = ?", id);
    }
    await audit(null, actor.id, status === "disabled" ? "user.disable" : "user.enable", "user", id);
    return c.json({ user: { id, status } });
  });

  api.get("/admin/orders", async (c) => {
    requireSuper(c);
    const { pattern, limit, offset } = directoryQuery(c);
    const rows = await many<any>(
      db,
      `SELECT o.id, o.org_id, g.name AS org_name, o.user_id, o.product_name, o.qty, o.periods,
              o.total_cents, o.status, o.created_at
         FROM orders o JOIN organizations g ON g.id = o.org_id
        WHERE lower(g.name) LIKE ? OR lower(o.product_name) LIKE ?
        ORDER BY o.created_at DESC, o.rowid DESC
        LIMIT ? OFFSET ?`,
      pattern, pattern, limit, offset,
    );
    const total = await one<{ n: number }>(
      db,
      "SELECT COUNT(*) AS n FROM orders o JOIN organizations g ON g.id = o.org_id WHERE lower(g.name) LIKE ? OR lower(o.product_name) LIKE ?",
      pattern, pattern,
    );
    return c.json({
      orders: rows.map((row) => ({
        id: row.id, org_id: row.org_id, org_name: row.org_name, user_id: row.user_id,
        product_name: row.product_name, qty: row.qty, periods: row.periods,
        total_cents: row.total_cents, status: row.status, created_at: row.created_at,
      })),
      total: total?.n ?? 0,
    });
  });

  api.get("/admin/settings", async (c) => {
    requireSuper(c);
    const rows = await many<{ key: string; value: string }>(db, "SELECT key, value FROM settings");
    return c.json({
      settings: Object.fromEntries(rows.filter((r) => SETTINGS.includes(r.key)).map((r) => [r.key, SECRET_SETTINGS.includes(r.key) && r.value ? MASK : r.value])),
    });
  });

  api.put("/admin/settings", async (c) => {
    const user = requireSuper(c);
    const body = await c.req.json().catch(() => ({}));
    const key = str(body, "key", { required: true })!;
    const value = str(body, "value", { required: true, max: 2000 })!;
    if (!SETTINGS.includes(key)) throw bad("invalid_setting");
    if (key === "registration" && !["open", "closed", "invite_only"].includes(value)) throw bad("invalid_request", "value");
    if (key === "billing_enforce" && !["0", "1"].includes(value)) throw bad("invalid_request", "value");
    if (key === "billing_default_entitlements") call("pricing.entitlements", { plans: [json(value, null)] });
    if ((key === "public_url" || key === "epay_url" || key === "oidc_issuer" || key === "sms_webhook_url" || key === "turnstile_verify_url" || key === "turnstile_script_url" || key === "passkey_origin" || key === "stripe_base_url") && !/^https?:\/\/[^\s/]+[^\s]*$/.test(value)) throw bad("invalid_request", "value must be an http(s) URL");
    if (key === "mail_provider" && !["capture", "resend"].includes(value)) throw bad("invalid_request", "value");
    if (key === "sms_provider" && !["capture", "webhook"].includes(value)) throw bad("invalid_request", "value");
    if (key === "captcha_provider" && !["off", "turnstile"].includes(value)) throw bad("invalid_request", "value");
    if (key === "stripe_currency" && !/^[a-z]{3}$/.test(value)) throw bad("invalid_request", "value must be a three-letter currency code");
    if (key === "alert_offline_seconds" && (!/^\d+$/.test(value) || Number(value) > 86400)) throw bad("invalid_request", "value must be seconds between 0 and 86400");
    if (key === "brand_name" && [...value].length > 40) throw bad("invalid_request", "value must be at most 40 characters");
    if (key === "brand_logo_url" && !/^https?:\/\/[^\s/]+[^\s]*$/.test(value)) throw bad("invalid_request", "value must be an http(s) URL");
    if (key === "scim_token" && value.length < 16) throw bad("invalid_request", "value must be at least 16 characters");
    const secret = SECRET_SETTINGS.includes(key);
    await exec(db, "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value);
    await audit(null, user.id, "setting.update", "setting", key, secret ? {} : { value });
    return c.json({ key, value: secret ? MASK : value });
  });

  /** Public: the login page and the shell read this before any session exists. */
  api.get("/branding", async (c) => {
    const name = (await setting("brand_name"))?.trim() ?? "";
    return c.json({ name: name || "FastTier", logo_url: (await setting("brand_logo_url")) ?? "" });
  });

  /** Offline alerts are off at 0; the sweep is idempotent and run by cron or an admin. */
  const alertThreshold = async () => {
    const seconds = Number(await setting("alert_offline_seconds"));
    return Number.isInteger(seconds) && seconds >= 1 && seconds <= 86400 ? seconds : 0;
  };

  api.post("/admin/alerts/patrol", async (c) => {
    requireSuper(c);
    // Temporary devices are removed before the patrol looks at what is online.
    const expired = await sweepExpired();
    // Housekeeping: the dashboard reads at most a week, so a month is plenty.
    await exec(db, "DELETE FROM traffic_hourly WHERE hour < ?", now() - 30 * 86400);
    const seconds = await alertThreshold();
    const offline: Record<string, number> = { node: 0, terminal: 0 };
    const recovered: Record<string, number> = { node: 0, terminal: 0 };
    if (seconds > 0) {
      for (const [table, kind] of [["nodes", "node"], ["terminals", "terminal"]] as const) {
        const stale = await many<any>(
          db,
          `SELECT id, org_id, name, last_seen FROM ${table} WHERE status = 'active' AND alert_at IS NULL AND COALESCE(last_seen, created_at) <= ?`,
          now() - seconds,
        );
        for (const row of stale) {
          const claimed = await exec(db, `UPDATE ${table} SET alert_at = ? WHERE id = ? AND alert_at IS NULL`, now(), row.id);
          if (!claimed.meta.changes) continue;
          background(c, emitWebhook(row.org_id, `${kind}.offline`, { device_id: row.id, name: row.name, last_seen: row.last_seen }));
          offline[kind] += 1;
        }
        const back = await many<any>(
          db,
          `SELECT id, org_id, name, last_seen FROM ${table} WHERE status = 'active' AND alert_at IS NOT NULL AND last_seen IS NOT NULL AND last_seen > ?`,
          now() - ONLINE_WINDOW,
        );
        for (const row of back) {
          const cleared = await exec(db, `UPDATE ${table} SET alert_at = NULL WHERE id = ? AND alert_at IS NOT NULL`, row.id);
          if (!cleared.meta.changes) continue;
          background(c, emitWebhook(row.org_id, `${kind}.online`, { device_id: row.id, name: row.name, last_seen: row.last_seen }));
          recovered[kind] += 1;
        }
      }
    }
    return c.json({ threshold_seconds: seconds, offline, recovered, expired });
  });

  // ------------------------------------------------------------------- scim
  const SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User";
  const SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
  const SCIM_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
  const SCIM_MAX = 200;
  const scimFail = (c: any, status: number, detail: string) => c.json({ schemas: [SCIM_ERROR], detail, status }, status);
  const sameText = (left: string, right: string) => left.length === right.length
    && [...left].reduce((diff, character, index) => diff | (character.charCodeAt(0) ^ right.charCodeAt(index)), 0) === 0;

  /** Null when the bearer token matches; otherwise the SCIM error to return. */
  const scimAuthorize = async (c: any) => {
    const stored = (await setting("scim_token")) ?? "";
    if (!stored) return scimFail(c, 401, "SCIM provisioning is not configured");
    const header = c.req.header("authorization") ?? "";
    const supplied = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!sameText(supplied, stored)) return scimFail(c, 401, "invalid SCIM token");
    return null;
  };

  const scimResource = (user: any) => ({
    schemas: [SCIM_USER],
    id: user.id,
    userName: user.email || user.username || "",
    name: { formatted: user.display_name || user.email || "" },
    displayName: user.display_name || user.email || "",
    emails: [{ value: user.email ?? "", primary: true }],
    active: user.status === "active",
    meta: { resourceType: "User" },
  });

  api.get("/scim/v2/ServiceProviderConfig", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    return c.json({
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: SCIM_MAX },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer token", primary: true }],
    });
  });

  api.get("/scim/v2/Users", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    const filter = (c.req.query("filter") ?? "").trim();
    let name: string | null = null;
    if (filter) {
      const match = /^username\s+eq\s+(.+)$/i.exec(filter);
      if (!match) return scimFail(c, 400, "only userName eq is supported");
      name = match[1].trim().replace(/^"|"$/g, "").trim().toLowerCase();
      if (!name) return scimFail(c, 400, "filter value is empty");
    }
    const start = Number(c.req.query("startIndex") ?? 1);
    const count = Number(c.req.query("count") ?? 100);
    if (!Number.isInteger(start) || start < 1 || !Number.isInteger(count) || count < 1) return scimFail(c, 400, "startIndex and count must be positive");
    const limit = Math.min(count, SCIM_MAX);
    const total = name
      ? await one<any>(db, "SELECT COUNT(*) AS n FROM users WHERE lower(email) = ? OR lower(username) = ?", name, name)
      : await one<any>(db, "SELECT COUNT(*) AS n FROM users");
    const rows = name
      ? await many<any>(db, "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ? ORDER BY created_at, id LIMIT ? OFFSET ?", name, name, limit, start - 1)
      : await many<any>(db, "SELECT * FROM users ORDER BY created_at, id LIMIT ? OFFSET ?", limit, start - 1);
    return c.json({ schemas: [SCIM_LIST], totalResults: total?.n ?? 0, startIndex: start, itemsPerPage: rows.length, Resources: rows.map(scimResource) });
  });

  api.get("/scim/v2/Users/:id", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    const user = await one<any>(db, "SELECT * FROM users WHERE id = ?", c.req.param("id"));
    if (!user) return scimFail(c, 404, "user not found");
    return c.json(scimResource(user));
  });

  api.post("/scim/v2/Users", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    const body = await c.req.json().catch(() => ({}));
    const userName = typeof body.userName === "string" ? body.userName.trim().toLowerCase() : "";
    if (!userName) return scimFail(c, 400, "userName is required");
    if (!validEmail(userName)) return scimFail(c, 400, "userName must be an email address");
    const formatted = (typeof body.name?.formatted === "string" ? body.name.formatted : typeof body.displayName === "string" ? body.displayName : "").trim();
    const display = formatted || userName.split("@")[0];
    const status = body.active === false ? "disabled" : "active";
    if (await one(db, "SELECT id FROM users WHERE lower(email) = ? OR lower(username) = ?", userName, userName)) return scimFail(c, 409, "userName is already taken");
    const id = uuid();
    await exec(db, "INSERT INTO users (id, email, username, display_name, password_hash, status, created_at) VALUES (?,?,?,?,?,?,?)", id, userName, null, display, null, status, now());
    await audit(null, null, "scim.user_create", "user", id, { status });
    return c.json(scimResource(await one<any>(db, "SELECT * FROM users WHERE id = ?", id)), 201);
  });

  api.patch("/scim/v2/Users/:id", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    const id = c.req.param("id");
    if (!(await one(db, "SELECT id FROM users WHERE id = ?", id))) return scimFail(c, 404, "user not found");
    const body = await c.req.json().catch(() => ({}));
    const operations = Array.isArray(body.Operations) ? body.Operations : [];
    if (!operations.length) return scimFail(c, 400, "Operations is required");
    let status: string | null = null;
    let name: string | null = null;
    for (const operation of operations) {
      const action = String(operation?.op ?? "").toLowerCase();
      if (action !== "replace" && action !== "add") return scimFail(c, 400, "only replace and add are supported");
      const path = String(operation?.path ?? "").toLowerCase();
      if (path === "active") {
        if (typeof operation.value !== "boolean") return scimFail(c, 400, "active must be a boolean");
        status = operation.value ? "active" : "disabled";
      } else if (path === "name.formatted" || path === "displayname") {
        if (typeof operation.value !== "string" || !operation.value.trim()) return scimFail(c, 400, "name.formatted must be a string");
        name = operation.value.trim();
      } else if (path === "") {
        if (typeof operation.value?.active === "boolean") status = operation.value.active ? "active" : "disabled";
        if (typeof operation.value?.name?.formatted === "string" && operation.value.name.formatted.trim()) name = operation.value.name.formatted.trim();
      } else return scimFail(c, 400, "unsupported path");
    }
    if (status) {
      await exec(db, "UPDATE users SET status = ? WHERE id = ?", status, id);
      if (status === "disabled") {
        await exec(db, "DELETE FROM sessions WHERE user_id = ?", id);
        await exec(db, "DELETE FROM api_tokens WHERE user_id = ?", id);
      }
    }
    if (name) await exec(db, "UPDATE users SET display_name = ? WHERE id = ?", name, id);
    await audit(null, null, "scim.user_update", "user", id, { status, name });
    return c.json(scimResource(await one<any>(db, "SELECT * FROM users WHERE id = ?", id)));
  });

  api.delete("/scim/v2/Users/:id", async (c) => {
    const denied = await scimAuthorize(c);
    if (denied) return denied;
    const id = c.req.param("id");
    if (!(await one(db, "SELECT id FROM users WHERE id = ?", id))) return scimFail(c, 404, "user not found");
    await exec(db, "UPDATE users SET status = 'disabled' WHERE id = ?", id);
    await exec(db, "DELETE FROM sessions WHERE user_id = ?", id);
    await exec(db, "DELETE FROM api_tokens WHERE user_id = ?", id);
    await audit(null, null, "scim.user_delete", "user", id);
    return c.body(null, 204);
  });

  api.post("/admin/orgs/:org/wallet", async (c) => {
    const user = requireSuper(c);
    const org = await one<any>(db, "SELECT id FROM organizations WHERE id = ?", c.req.param("org"));
    if (!org) throw notFound("org_not_found");
    const body = await c.req.json().catch(() => ({}));
    const delta = cents(body.cents, "cents", -(10 ** 12));
    if (delta === 0) throw bad("invalid_request", "cents must not be zero");
    const balance = await moveMoney(org.id, delta, "adjust", user.id, str(body, "note", { max: 200 }) ?? "");
    await audit(org.id, user.id, "wallet.adjust", "wallet", org.id, { cents: delta });
    return c.json({ balance_cents: balance });
  });

  api.get("/admin/redeem-codes", async (c) => {
    requireSuper(c);
    return c.json({ codes: await many(db, "SELECT id, cents, max_uses, used_count, expires_at, note, created_at FROM redeem_codes ORDER BY created_at DESC LIMIT 200") });
  });

  api.post("/admin/redeem-codes", async (c) => {
    const user = requireSuper(c);
    const body = await c.req.json().catch(() => ({}));
    const value = cents(body.cents, "cents", 1);
    const maxUses = cents(body.max_uses ?? 1, "max_uses", 1);
    const expiresIn = body.expires_in === undefined ? null : cents(body.expires_in, "expires_in", 1);
    const code = str(body, "code", { max: 64 }) ?? `FTR-${randomToken(8).toUpperCase()}`;
    const hash = await sha256Hex(code);
    if (await one(db, "SELECT 1 FROM redeem_codes WHERE code_hash = ?", hash)) throw new HttpError(409, "code_taken");
    const id = uuid();
    await exec(
      db,
      "INSERT INTO redeem_codes (id, code_hash, cents, max_uses, expires_at, note, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
      id, hash, value, maxUses, expiresIn ? now() + expiresIn : null, str(body, "note", { max: 200 }) ?? "", user.id, now(),
    );
    await audit(null, user.id, "redeem_code.create", "redeem_code", id, { cents: value });
    return c.json({ id, code, cents: value, max_uses: maxUses }, 201);
  });

  api.delete("/admin/redeem-codes/:id", async (c) => {
    const user = requireSuper(c);
    const changed = await exec(db, "DELETE FROM redeem_codes WHERE id = ?", c.req.param("id"));
    if (changed.meta.changes === 0) throw notFound();
    await audit(null, user.id, "redeem_code.delete", "redeem_code", c.req.param("id"));
    return c.json({ ok: true });
  });

  api.get("/orgs/:org/billing", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), BILLING);
    const used = async (table: string) => (await one<{ n: number }>(db, `SELECT COUNT(*) AS n FROM ${table} WHERE org_id = ?`, org.id))!.n;
    const subs = await many<any>(
      db,
      "SELECT s.id, s.product_id, p.name AS product_name, p.kind, s.qty, s.starts_at, s.expires_at FROM subscriptions s JOIN products p ON p.id = s.product_id WHERE s.org_id = ? ORDER BY s.created_at DESC",
      org.id,
    );
    return c.json({
      balance_cents: await balanceOf(org.id),
      enforce: await enforcing(),
      entitlements: await entitlementsOf(org.id),
      usage: { networks: await used("networks"), nodes: await used("nodes"), terminals: await used("terminals") },
      subscriptions: subs.map((s) => ({ ...s, active: s.expires_at === null || s.expires_at > now() })),
    });
  });

  api.get("/orgs/:org/billing/ledger", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), BILLING);
    const limit = Math.min(200, Math.max(1, Number(c.req.query("limit") ?? 50) || 50));
    return c.json({ entries: await many(db, "SELECT id, delta_cents, balance_after, kind, ref, note, created_at FROM wallet_ledger WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?", org.id, limit) });
  });

  api.get("/orgs/:org/billing/orders", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), BILLING);
    return c.json({ orders: await many(db, "SELECT id, product_id, product_name, qty, periods, subtotal_cents, discount_cents, total_cents, status, created_at FROM orders WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100", org.id) });
  });

  api.post("/orgs/:org/billing/purchase", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), BILLING);
    const body = await c.req.json().catch(() => ({}));
    const product = await one<any>(db, "SELECT * FROM products WHERE id = ? AND active = 1", str(body, "product_id", { required: true })!);
    if (!product) throw notFound("product_not_found");
    const qty = cents(body.qty ?? 1, "qty", 1);
    const periods = cents(body.periods ?? 1, "periods", 1);
    if (qty > 1000 || periods > 120) throw bad("invalid_request", "qty or periods too large");
    if (product.kind === "plan" && qty !== 1) throw bad("invalid_request", "plans are bought one at a time");
    if (product.months === 0 && periods !== 1) throw bad("invalid_request", "one-off products have a single period");
    const quote = call<{ subtotal_cents: number; discount_cents: number; total_cents: number }>("pricing.quote", {
      items: [{ unit_cents: product.price_cents, qty, months: product.months > 0 ? periods : 1 }],
    });

    const orderId = uuid();
    if (quote.total_cents > 0) await moveMoney(org.id, -quote.total_cents, "purchase", orderId, product.name);
    const start = now();
    try {
      await db.batch([
        db.prepare("INSERT INTO orders (id, org_id, user_id, product_id, product_name, qty, periods, subtotal_cents, discount_cents, total_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(orderId, org.id, user.id, product.id, product.name, qty, periods, quote.subtotal_cents, quote.discount_cents, quote.total_cents, "paid", start),
        db.prepare("INSERT INTO subscriptions (id, org_id, product_id, order_id, qty, starts_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(uuid(), org.id, product.id, orderId, qty, start, product.months > 0 ? start + periods * product.months * 30 * 86400 : null, start),
      ]);
    } catch (error) {
      if (quote.total_cents > 0) await moveMoney(org.id, quote.total_cents, "refund", orderId, "order failed");
      throw error;
    }
    await bump(org.id);
    await audit(org.id, user.id, "billing.purchase", "order", orderId, { product: product.code, total_cents: quote.total_cents });
    return c.json({ order_id: orderId, ...quote, balance_cents: await balanceOf(org.id) }, 201);
  });

  api.post("/orgs/:org/billing/redeem", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), BILLING);
    const body = await c.req.json().catch(() => ({}));
    const code = await one<any>(db, "SELECT * FROM redeem_codes WHERE code_hash = ?", await sha256Hex(str(body, "code", { required: true })!.trim()));
    if (!code) throw bad("invalid_code");
    if (code.expires_at && code.expires_at < now()) throw bad("code_expired");
    if (await one(db, "SELECT 1 FROM redemptions WHERE code_id = ? AND org_id = ?", code.id, org.id)) throw new HttpError(409, "already_redeemed");
    const claimed = await exec(db, "UPDATE redeem_codes SET used_count = used_count + 1 WHERE id = ? AND used_count < max_uses", code.id);
    if (claimed.meta.changes === 0) throw bad("code_exhausted");
    await exec(db, "INSERT INTO redemptions (code_id, org_id, user_id, redeemed_at) VALUES (?,?,?,?)", code.id, org.id, user.id, now());
    const balance = await moveMoney(org.id, code.cents, "redeem", code.id, code.note);
    await audit(org.id, user.id, "billing.redeem", "redeem_code", code.id, { cents: code.cents });
    return c.json({ credited_cents: code.cents, balance_cents: balance });
  });

  // ------------------------------------------------------ payment gateways
  const CHANNELS = ["alipay", "wxpay", "qqpay"];
  const money = (amountCents: number) => `${Math.floor(amountCents / 100)}.${String(amountCents % 100).padStart(2, "0")}`;

  async function epayConfig() {
    const [url, pid, key, publicUrl] = await Promise.all(["epay_url", "epay_pid", "epay_key", "public_url"].map(setting));
    if (!url || !pid || !key || !publicUrl) return null;
    return { url: url.replace(/\/+$/, ""), pid, key, publicUrl: publicUrl.replace(/\/+$/, "") };
  }

  async function stripeConfig() {
    const [secret, webhookSecret, base, currency, publicUrl] = await Promise.all(
      ["stripe_secret", "stripe_webhook_secret", "stripe_base_url", "stripe_currency", "public_url"].map(setting),
    );
    if (!secret || !webhookSecret || !publicUrl) return null;
    return {
      secret,
      webhookSecret,
      base: (base || "https://api.stripe.com").replace(/\/+$/, ""),
      currency: currency || "cny",
      publicUrl: publicUrl.replace(/\/+$/, ""),
    };
  }

  api.get("/billing/providers", async (c) => {
    requireUser(c);
    const providers: { id: string; channels: string[] }[] = [];
    if (await epayConfig()) providers.push({ id: "epay", channels: CHANNELS });
    if (await stripeConfig()) providers.push({ id: "stripe", channels: ["card"] });
    return c.json({ providers });
  });

  async function topupEpay(c: Context<{ Variables: Vars }>, org: { id: string }, user: { id: string }, body: any, amount: number) {
    const channel = str(body, "channel", { max: 16 }) ?? "alipay";
    if (!CHANNELS.includes(channel)) throw bad("invalid_channel");
    const config = await epayConfig();
    if (!config) throw bad("provider_unavailable");
    const id = uuid().replaceAll("-", "");
    await exec(
      db,
      "INSERT INTO payments (id, org_id, user_id, provider, channel, amount_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
      id, org.id, user.id, "epay", channel, amount, "pending", now(),
    );
    const params: Record<string, string> = {
      pid: config.pid, type: channel, out_trade_no: id,
      notify_url: `${config.publicUrl}/api/platform/v1/payments/epay/notify`,
      return_url: `${config.publicUrl}/#/p/billing`,
      name: "FastTier top-up", money: money(amount),
    };
    const { sign } = call<{ sign: string }>("payments.epay_sign", { params, key: config.key });
    const query = Object.entries({ ...params, sign, sign_type: "MD5" }).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
    await audit(org.id, user.id, "billing.topup", "payment", id, { cents: amount, channel });
    return c.json({ payment_id: id, pay_url: `${config.url}/submit.php?${query}` }, 201);
  }

  async function topupStripe(c: Context<{ Variables: Vars }>, org: { id: string }, user: { id: string }, body: any, amount: number) {
    const channel = str(body, "channel", { max: 16 }) ?? "card";
    if (channel !== "card") throw bad("invalid_channel");
    const config = await stripeConfig();
    if (!config) throw bad("provider_unavailable");
    const id = uuid().replaceAll("-", "");
    await exec(
      db,
      "INSERT INTO payments (id, org_id, user_id, provider, channel, amount_cents, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
      id, org.id, user.id, "stripe", "card", amount, "pending", now(),
    );
    const form = new URLSearchParams({
      mode: "payment",
      success_url: `${config.publicUrl}/#/p/billing?paid=1`,
      cancel_url: `${config.publicUrl}/#/p/billing`,
      client_reference_id: id,
      "line_items[0][quantity]": "1",
      "line_items[0][price_data][currency]": config.currency,
      "line_items[0][price_data][unit_amount]": String(amount),
      "line_items[0][price_data][product_data][name]": "FastTier top-up",
      "payment_intent_data[metadata][payment_id]": id,
    });
    let url: string | null = null;
    try {
      const response = await fetch(`${config.base}/v1/checkout/sessions`, {
        method: "POST",
        headers: { authorization: `Bearer ${config.secret}`, "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (response.ok) {
        const session = await response.json().catch(() => null) as any;
        url = typeof session?.url === "string" ? session.url : null;
      }
    } catch { /* a gateway failure is recorded on the payment */ }
    if (!url) {
      await exec(db, "UPDATE payments SET status = 'failed' WHERE id = ?", id);
      throw new HttpError(502, "stripe_unavailable");
    }
    await audit(org.id, user.id, "billing.topup", "payment", id, { cents: amount, channel: "card" });
    return c.json({ payment_id: id, pay_url: url }, 201);
  }

  api.post("/orgs/:org/billing/topup", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), BILLING);
    const body = await c.req.json().catch(() => ({}));
    const provider = str(body, "provider", { required: true })!;
    const amount = cents(body.cents, "cents", 1);
    if (provider === "epay") return topupEpay(c, org, user, body, amount);
    if (provider === "stripe") return topupStripe(c, org, user, body, amount);
    throw bad("invalid_provider");
  });

  api.get("/orgs/:org/billing/payments", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), BILLING);
    return c.json({
      payments: await many(db, "SELECT id, provider, channel, amount_cents, status, created_at, paid_at FROM payments WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100", org.id),
    });
  });

  /** The gateway calls this with a signed GET (or form POST); the body must be exactly `success` once handled. */
  async function epayNotify(c: Context<{ Variables: Vars }>) {
    const fail = () => c.text("fail", 400);
    const params: Record<string, string> = Object.fromEntries(new URL(c.req.url).searchParams);
    if (c.req.method === "POST") {
      const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
      for (const [k, v] of Object.entries(form)) if (typeof v === "string") params[k] = v;
    }
    const config = await epayConfig();
    if (!config || params.pid !== config.pid) return fail();
    if (!call<{ valid: boolean }>("payments.epay_verify", { params, key: config.key }).valid) return fail();
    const payment = await one<any>(db, "SELECT * FROM payments WHERE id = ? AND provider = 'epay'", params.out_trade_no ?? "");
    if (!payment) return fail();
    if (params.trade_status !== "TRADE_SUCCESS") return c.text("success");
    if (!/^\d+(\.\d{1,2})?$/.test(params.money ?? "")) return fail();
    const [whole, fraction = ""] = params.money.split(".");
    if (Number(whole) * 100 + Number(fraction.padEnd(2, "0")) !== payment.amount_cents) return fail();
    const claimed = await exec(db, "UPDATE payments SET status = 'paid', paid_at = ?, provider_ref = ? WHERE id = ? AND status = 'pending'", now(), (params.trade_no ?? "").slice(0, 100), payment.id);
    if (claimed.meta.changes === 1) {
      try {
        await moveMoney(payment.org_id, payment.amount_cents, "topup", payment.id, `epay ${payment.channel}`);
      } catch (error) {
        await exec(db, "UPDATE payments SET status = 'pending', paid_at = NULL WHERE id = ?", payment.id);
        throw error;
      }
      await audit(payment.org_id, payment.user_id, "billing.paid", "payment", payment.id, { cents: payment.amount_cents });
      background(c, emitWebhook(payment.org_id, "payment.paid", { payment_id: payment.id, amount_cents: payment.amount_cents, provider: "epay", channel: payment.channel }));
    }
    return c.text("success");
  }
  api.get("/payments/epay/notify", epayNotify);
  api.post("/payments/epay/notify", epayNotify);

  const sameDigest = (left: string, right: string) => left.length === right.length
    && [...left].reduce((diff, character, index) => diff | (character.charCodeAt(0) ^ right.charCodeAt(index)), 0) === 0;

  /** Stripe signs `{t}.{raw body}` with HMAC-SHA256 and sends `t=…,v1=…`. */
  api.post("/payments/stripe/webhook", async (c) => {
    const config = await stripeConfig();
    if (!config) throw bad("provider_unavailable");
    const signature = c.req.header("stripe-signature") ?? "";
    let timestamp: number | null = null;
    const candidates: string[] = [];
    for (const part of signature.split(",")) {
      const [key, value] = part.trim().split("=");
      if (key === "t" && value) {
        const parsed = Number(value);
        timestamp = Number.isInteger(parsed) ? parsed : null;
      } else if (key === "v1" && value) {
        candidates.push(value);
      }
    }
    if (timestamp === null || Math.abs(now() - timestamp) > 300) throw bad("invalid_signature");
    const raw = await c.req.text();
    const expected = await hmacHex(config.webhookSecret, `${timestamp}.${raw}`);
    if (!candidates.some((candidate) => sameDigest(candidate, expected))) throw bad("invalid_signature");
    let event: any;
    try { event = JSON.parse(raw); } catch { throw bad("invalid_event"); }
    if (event?.type !== "checkout.session.completed") return c.json({ ok: true, ignored: true });
    const session = event?.data?.object ?? {};
    if (session.payment_status !== "paid") return c.json({ ok: true, ignored: true });
    const payment = await one<any>(
      db, "SELECT * FROM payments WHERE id = ? AND provider = 'stripe'",
      typeof session.client_reference_id === "string" ? session.client_reference_id : "",
    );
    if (!payment) throw notFound("payment_not_found");
    if (session.amount_total !== payment.amount_cents || String(session.currency ?? "").toLowerCase() !== config.currency.toLowerCase()) {
      throw bad("amount_mismatch");
    }
    const claimed = await exec(
      db, "UPDATE payments SET status = 'paid', paid_at = ?, provider_ref = ? WHERE id = ? AND status = 'pending'",
      now(), String(session.id ?? "").slice(0, 100), payment.id,
    );
    if (claimed.meta.changes === 1) {
      try {
        await moveMoney(payment.org_id, payment.amount_cents, "topup", payment.id, "stripe card");
      } catch (error) {
        await exec(db, "UPDATE payments SET status = 'pending', paid_at = NULL WHERE id = ?", payment.id);
        throw error;
      }
      await audit(payment.org_id, payment.user_id, "billing.paid", "payment", payment.id, { cents: payment.amount_cents });
      background(c, emitWebhook(payment.org_id, "payment.paid", { payment_id: payment.id, amount_cents: payment.amount_cents, provider: "stripe", channel: "card" }));
    }
    return c.json({ ok: true });
  });

  // ----------------------------------------------------------------- limits
  const SCOPE_KINDS = ["org", "network", "node", "terminal", "user"];
  const MAX_COUNT = 2 ** 50;
  type Period = { start: number | null; end: number | null };

  function count(body: any, key: string): number | null {
    const value = body?.[key];
    if (value === undefined || value === null) return null;
    if (!Number.isInteger(value) || value < 0 || value > MAX_COUNT) throw bad("invalid_request", `${key} must be a non-negative integer`);
    return value;
  }

  async function usageOf(policy: any): Promise<{ used: number; period: Period }> {
    const period = call<Period>("limits.period", { cycle: json(policy.cycle, { kind: "never" }), now: now() });
    const bucket = await one<any>(db, "SELECT up_bytes, down_bytes FROM usage_buckets WHERE policy_id = ? AND period_start = ?", policy.id, period.start ?? 0);
    return { used: (bucket?.up_bytes ?? 0) + (bucket?.down_bytes ?? 0), period };
  }

  async function policyView(policy: any) {
    const { used, period } = await usageOf(policy);
    return {
      id: policy.id,
      scope_kind: policy.scope_kind,
      scope_id: policy.scope_id,
      traffic_bytes: policy.traffic_bytes,
      bandwidth_up_bps: policy.bandwidth_up_bps,
      bandwidth_down_bps: policy.bandwidth_down_bps,
      cycle: json(policy.cycle, { kind: "never" }),
      on_exceed: json(policy.on_exceed, { kind: "block" }),
      used_bytes: used,
      period,
      created_at: policy.created_at,
      updated_at: policy.updated_at,
    };
  }

  async function deviceScopes(kind: "node" | "terminal", device: any): Promise<Set<string>> {
    const scopes = new Set<string>([`org:${device.org_id}`, `${kind}:${device.id}`]);
    const userId = kind === "node" ? device.owner_user_id : device.user_id;
    if (userId) scopes.add(`user:${userId}`);
    const joined = await many<any>(
      db,
      kind === "node" ? "SELECT network_id FROM node_networks WHERE node_id = ?" : "SELECT network_id FROM terminal_networks WHERE terminal_id = ?",
      device.id,
    );
    for (const row of joined) scopes.add(`network:${row.network_id}`);
    return scopes;
  }

  /** The strictest verdict across every scope that applies to the device. */
  async function verdictFor(kind: "node" | "terminal", device: any) {
    const scopes = await deviceScopes(kind, device);
    const policies = (await many<any>(db, "SELECT * FROM limit_policies WHERE org_id = ?", device.org_id)).filter((p) => scopes.has(`${p.scope_kind}:${p.scope_id}`));
    const input = [];
    for (const policy of policies) {
      input.push({
        scope: `${policy.scope_kind}:${policy.scope_id}`,
        traffic_bytes: policy.traffic_bytes,
        bandwidth_up_bps: policy.bandwidth_up_bps,
        bandwidth_down_bps: policy.bandwidth_down_bps,
        cycle: json(policy.cycle, { kind: "never" }),
        on_exceed: json(policy.on_exceed, { kind: "block" }),
        used_bytes: (await usageOf(policy)).used,
      });
    }
    if (await enforcing()) {
      const cap = (await entitlementsOf(device.org_id)).bandwidth_bps;
      if (typeof cap === "number" && cap > 0) {
        input.push({ scope: `plan:${device.org_id}`, bandwidth_up_bps: cap, bandwidth_down_bps: cap, cycle: { kind: "never" }, on_exceed: { kind: "block" }, used_bytes: 0 });
      }
    }
    return call<Record<string, unknown>>("limits.evaluate", { policies: input });
  }

  /** Adds a device's reported traffic to lifetime totals and to every matching policy bucket. */
  async function creditUsage(kind: "node" | "terminal", device: any, body: any) {
    const usage = body?.usage;
    if (!usage || typeof usage !== "object") return;
    const delta = (value: any): [number, number] => [count(value, "up") ?? 0, count(value, "down") ?? 0];
    const entries: [string, string, number, number][] = [];
    const [up, down] = delta(usage);
    const userId = kind === "node" ? device.owner_user_id : device.user_id;
    entries.push(["org", device.org_id, up, down], [kind, device.id, up, down]);
    if (userId) entries.push(["user", userId, up, down]);
    if (usage.networks && typeof usage.networks === "object") {
      const scopes = await deviceScopes(kind, device);
      for (const [networkId, value] of Object.entries<any>(usage.networks)) {
        if (!scopes.has(`network:${networkId}`)) continue;
        const [nUp, nDown] = delta(value);
        entries.push(["network", networkId, nUp, nDown]);
      }
    }
    const policies = await many<any>(db, "SELECT * FROM limit_policies WHERE org_id = ?", device.org_id);
    const hour = Math.floor(now() / 3600) * 3600;
    for (const [scopeKind, scopeId, addUp, addDown] of entries) {
      if (addUp + addDown === 0) continue;
      await exec(
        db,
        "INSERT INTO usage_totals (org_id, scope_kind, scope_id, up_bytes, down_bytes, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(scope_kind, scope_id) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes, updated_at = excluded.updated_at",
        device.org_id, scopeKind, scopeId, addUp, addDown, now(),
      );
      await exec(
        db,
        "INSERT INTO traffic_hourly (org_id, scope_kind, scope_id, hour, up_bytes, down_bytes) VALUES (?,?,?,?,?,?) ON CONFLICT(scope_kind, scope_id, hour) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes",
        device.org_id, scopeKind, scopeId, hour, addUp, addDown,
      );
      for (const policy of policies) {
        if (policy.scope_kind !== scopeKind || policy.scope_id !== scopeId) continue;
        const period = call<Period>("limits.period", { cycle: json(policy.cycle, { kind: "never" }), now: now() });
        await exec(
          db,
          "INSERT INTO usage_buckets (policy_id, period_start, up_bytes, down_bytes) VALUES (?,?,?,?) ON CONFLICT(policy_id, period_start) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes, down_bytes = down_bytes + excluded.down_bytes",
          policy.id, period.start ?? 0, addUp, addDown,
        );
      }
    }
  }

  api.get("/orgs/:org/limits", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const rows = await many<any>(db, "SELECT * FROM limit_policies WHERE org_id = ? ORDER BY scope_kind, created_at", org.id);
    return c.json({ policies: await Promise.all(rows.map(policyView)) });
  });

  api.put("/orgs/:org/limits", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const body = await c.req.json().catch(() => ({}));
    const scopeKind = str(body, "scope_kind", { required: true })!;
    if (!SCOPE_KINDS.includes(scopeKind)) throw bad("invalid_scope");
    const scopeId = scopeKind === "org" ? org.id : str(body, "scope_id", { required: true })!;
    const exists: Record<string, string> = {
      network: "SELECT id FROM networks WHERE id = ? AND org_id = ?",
      node: "SELECT id FROM nodes WHERE id = ? AND org_id = ?",
      terminal: "SELECT id FROM terminals WHERE id = ? AND org_id = ?",
      user: "SELECT user_id AS id FROM org_members WHERE user_id = ? AND org_id = ?",
    };
    if (scopeKind !== "org" && !(await one(db, exists[scopeKind], scopeId, org.id))) throw notFound("scope_not_found");

    const traffic = count(body, "traffic_bytes");
    const up = count(body, "bandwidth_up_bps");
    const down = count(body, "bandwidth_down_bps");
    if (traffic === null && up === null && down === null) throw bad("invalid_request", "at least one limit is required");
    const cycle = body.cycle ?? { kind: "never" };
    call("limits.period", { cycle, now: now() });
    const exceed = body.on_exceed ?? { kind: "block" };
    let onExceed: unknown;
    if (exceed.kind === "block") onExceed = { kind: "block" };
    else if (exceed.kind === "throttle" && Number.isInteger(exceed.rate_bps) && exceed.rate_bps > 0 && exceed.rate_bps <= MAX_COUNT) onExceed = { kind: "throttle", rate_bps: exceed.rate_bps };
    else throw bad("invalid_request", "on_exceed");

    const existing = await one<any>(db, "SELECT id FROM limit_policies WHERE org_id = ? AND scope_kind = ? AND scope_id = ?", org.id, scopeKind, scopeId);
    const id = existing?.id ?? uuid();
    if (existing) {
      await exec(
        db,
        "UPDATE limit_policies SET traffic_bytes = ?, bandwidth_up_bps = ?, bandwidth_down_bps = ?, cycle = ?, on_exceed = ?, updated_at = ? WHERE id = ?",
        traffic, up, down, JSON.stringify(cycle), JSON.stringify(onExceed), now(), id,
      );
    } else {
      await exec(
        db,
        "INSERT INTO limit_policies (id, org_id, scope_kind, scope_id, traffic_bytes, bandwidth_up_bps, bandwidth_down_bps, cycle, on_exceed, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        id, org.id, scopeKind, scopeId, traffic, up, down, JSON.stringify(cycle), JSON.stringify(onExceed), now(), now(),
      );
    }
    await bump(org.id);
    await audit(org.id, user.id, existing ? "limit.update" : "limit.create", scopeKind, scopeId);
    return c.json(await policyView((await one<any>(db, "SELECT * FROM limit_policies WHERE id = ?", id))!), existing ? 200 : 201);
  });

  api.delete("/orgs/:org/limits/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), MANAGE);
    const policy = await one<any>(db, "SELECT * FROM limit_policies WHERE id = ? AND org_id = ?", c.req.param("id"), org.id);
    if (!policy) throw notFound();
    await exec(db, "DELETE FROM usage_buckets WHERE policy_id = ?", policy.id);
    await exec(db, "DELETE FROM limit_policies WHERE id = ?", policy.id);
    await bump(org.id);
    await audit(org.id, user.id, "limit.delete", policy.scope_kind, policy.scope_id);
    return c.json({ ok: true });
  });

  api.get("/orgs/:org/usage", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const totals = await many(db, "SELECT scope_kind, scope_id, up_bytes, down_bytes, updated_at FROM usage_totals WHERE org_id = ? ORDER BY scope_kind, scope_id", org.id);
    return c.json({ totals });
  });

  /** Hourly traffic for the last `hours` (1–168), zero-filled, plus top talkers. */
  api.get("/orgs/:org/traffic", async (c) => {
    const { org } = await orgAccess(c, c.req.param("org"));
    const raw = new URL(c.req.url).searchParams.get("hours");
    const hours = raw === null ? 24 : Number(raw);
    if (!Number.isInteger(hours) || hours < 1 || hours > 168) throw bad("invalid_request", "hours must be between 1 and 168");
    const to = Math.floor(now() / 3600) * 3600;
    const from = to - (hours - 1) * 3600;
    const rows = await many<any>(db, "SELECT hour, SUM(up_bytes) AS up_bytes, SUM(down_bytes) AS down_bytes FROM traffic_hourly WHERE org_id = ? AND scope_kind = 'org' AND hour >= ? GROUP BY hour ORDER BY hour", org.id, from);
    const buckets = new Map<number, { up: number; down: number }>(rows.map((row) => [row.hour, { up: row.up_bytes, down: row.down_bytes }]));
    const series: { hour: number; up_bytes: number; down_bytes: number }[] = [];
    let upTotal = 0;
    let downTotal = 0;
    for (let hour = from; hour <= to; hour += 3600) {
      const point = buckets.get(hour) ?? { up: 0, down: 0 };
      upTotal += point.up;
      downTotal += point.down;
      series.push({ hour, up_bytes: point.up, down_bytes: point.down });
    }
    const top: Record<string, unknown> = {};
    for (const kind of ["network", "node", "terminal"]) {
      const list = await many<any>(db, "SELECT scope_id, SUM(up_bytes) AS up_bytes, SUM(down_bytes) AS down_bytes FROM traffic_hourly WHERE org_id = ? AND scope_kind = ? AND hour >= ? GROUP BY scope_id ORDER BY SUM(up_bytes) + SUM(down_bytes) DESC LIMIT 10", org.id, kind, from);
      top[kind] = list.map((row) => ({ id: row.scope_id, up_bytes: row.up_bytes, down_bytes: row.down_bytes }));
    }
    return c.json({ hours, from, to, total: { up_bytes: upTotal, down_bytes: downTotal }, series, top });
  });

  // ------------------------------------------------------------ control v2
  function healthReport(value: unknown): Record<string, unknown> | null {
    if (value === undefined || value === null) return null;
    if (typeof value !== "object" || Array.isArray(value)) throw bad("invalid_health");
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (key === "disk_encrypted" || key === "firewall") {
        if (typeof item !== "boolean") throw bad("invalid_health");
        out[key] = item;
      } else if (key === "os_version" || key === "agent_version") {
        if (typeof item !== "string") throw bad("invalid_health");
        out[key] = item.slice(0, 64);
      } else if (key === "uptime") {
        if (!Number.isInteger(item) || (item as number) < 0 || (item as number) > 1_000_000_000) throw bad("invalid_health");
        out[key] = item;
      }
    }
    return out;
  }

  api.post("/control/v2/enroll", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const kind = str(body, "kind", { required: true });
    const method = str(body, "method", { required: true });
    if (kind !== "node" && kind !== "terminal") throw bad("invalid_kind");
    const generateKey = body.generate_key === true;
    if (generateKey && kind !== "terminal") throw bad("generate_key_terminals_only");
    const name = str(body, "name", { max: 100 }) ?? kind;
    let publicKey = str(body, "public_key", { max: 256 }) ?? "";
    let wgPrivateKey: string | null = null;
    if (generateKey) {
      if (publicKey) throw bad("invalid_request", "public_key and generate_key are mutually exclusive");
      const seed = crypto.getRandomValues(new Uint8Array(32));
      const pair = call<{ private_key: string; public_key: string }>("wg.keypair", { seed: btoa(String.fromCharCode(...seed)) });
      wgPrivateKey = pair.private_key;
      publicKey = pair.public_key;
    }
    const token = `ftd_${randomToken(32)}`;
    const tokenHash = await sha256Hex(token);

    let org: any;
    let owner: UserRow | null = null;
    let status = "active";
    let joinKey: any = null;
    let networkIds: string[] | null = null;

    if (method === "join_key") {
      if (kind !== "node") throw bad("join_key_nodes_only");
      joinKey = await one<any>(db, "SELECT * FROM join_keys WHERE key_hash = ?", await sha256Hex(str(body, "join_key", { required: true })!));
      if (!joinKey) throw new HttpError(401, "invalid_join_key");
      if (joinKey.expires_at && joinKey.expires_at < now()) throw new HttpError(401, "join_key_expired");
      if (joinKey.max_uses !== null && joinKey.used_count >= joinKey.max_uses) throw new HttpError(401, "join_key_exhausted");
      org = await one<any>(db, "SELECT * FROM organizations WHERE id = ?", joinKey.org_id);
      networkIds = json(joinKey.network_ids);
    } else if (method === "user_login" || method === "replace") {
      owner = await authenticate(str(body, "identifier", { required: true })!, str(body, "password", { required: true })!);
      const orgId = str(body, "org_id", { required: true })!;
      org = await one<any>(db, "SELECT * FROM organizations WHERE id = ?", orgId);
      if (!org) throw notFound("org_not_found");
      const role = await effectiveRole(org.id, owner);
      if (!role) throw forbidden("not_a_member");
      if (method === "user_login") {
        const privileged = NETWORK.includes(role);
        if (kind === "node" && !org.self_enroll && !privileged) throw forbidden("self_enroll_disabled");
        if (kind === "terminal") {
          const count = (await one<{ n: number }>(db, "SELECT COUNT(*) AS n FROM terminals WHERE org_id = ? AND user_id = ? AND (expires_at IS NULL OR expires_at > ?)", org.id, owner.id, now()))!.n;
          if (count >= org.max_terminals_per_user) throw forbidden("terminal_quota_exceeded");
        }
      }
    } else if (method === "pending") {
      if (kind !== "node") throw bad("pending_nodes_only");
      org = await one<any>(db, "SELECT * FROM organizations WHERE id = ?", str(body, "org_id", { required: true })!);
      if (!org) throw notFound("org_not_found");
      if (!org.allow_pending) throw forbidden("pending_disabled");
      status = "pending";
    } else {
      throw bad("invalid_method");
    }

    const keyDays = Number(org.device_key_days ?? 0);
    const keyExpiresAt = keyDays > 0 ? now() + keyDays * 86_400 : null;
    const ttl = Number(joinKey?.device_ttl ?? 0);
    const deviceExpiresAt = Number.isInteger(ttl) && ttl >= 1 && ttl <= MAX_DEVICE_TTL ? now() + ttl : null;

    if (method === "replace") {
      const deviceId = str(body, "device_id", { required: true })!;
      const table = kind === "node" ? "nodes" : "terminals";
      const target = await one<any>(db, `SELECT * FROM ${table} WHERE id = ? AND org_id = ?`, deviceId, org.id);
      if (!target) throw notFound("device_not_found");
      const ownerId = kind === "node" ? target.owner_user_id : target.user_id;
      const member = await effectiveRole(org.id, owner!);
      if (!member) throw forbidden("not_a_member");
      if (ownerId !== owner!.id && !NETWORK.includes(member as Role)) throw forbidden("not_device_owner");
      if (target.last_seen && target.last_seen > now() - ONLINE_WINDOW) throw new HttpError(409, "device_online");
      await exec(db, `UPDATE ${table} SET token_hash = ?, public_key = ?, last_seen = NULL, key_expires_at = ? WHERE id = ?`, tokenHash, publicKey, keyExpiresAt, deviceId);
      await bump(org.id);
      await audit(org.id, owner!.id, "device.replace", kind, deviceId);
      return c.json({ device_id: deviceId, kind, org_id: org.id, status: target.status, device_token: token, key_expires_at: keyExpiresAt });
    }

    const id = uuid();
    await sweepExpired();
    await enforceQuota(org.id, kind === "node" ? "nodes" : "terminals");
    if (kind === "node") {
      await exec(
        db,
        "INSERT INTO nodes (id, org_id, owner_user_id, name, token_hash, public_key, hardware_id, status, os, version, tags, key_expires_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        id, org.id, owner?.id ?? null, name, tokenHash, publicKey, str(body, "hardware_id") ?? "", status,
        str(body, "os") ?? "", str(body, "version") ?? "", joinKey?.tags ?? "[]", keyExpiresAt, deviceExpiresAt, now(),
      );
      if (joinKey) await exec(db, "UPDATE join_keys SET used_count = used_count + 1 WHERE id = ?", joinKey.id);
      for (const networkId of networkIds ?? []) {
        const network = await one<any>(db, "SELECT * FROM networks WHERE id = ? AND org_id = ?", networkId, org.id);
        if (network) await joinDevice("node", id, network);
      }
    } else {
      await exec(
        db,
        "INSERT INTO terminals (id, user_id, org_id, name, token_hash, public_key, protocol, status, key_expires_at, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        id, owner!.id, org.id, name, tokenHash, publicKey, "wireguard", status, keyExpiresAt, null, now(),
      );
      const requested: string[] | null = Array.isArray(body.network_ids) ? body.network_ids.map(String) : null;
      const networks = await many<any>(db, "SELECT * FROM networks WHERE org_id = ?", org.id);
      for (const network of networks) {
        if (requested && !requested.includes(network.id)) continue;
        await joinDevice("terminal", id, network);
      }
    }
    await bump(org.id);
    await audit(org.id, owner?.id ?? null, "device.enroll", kind, id, { method });
    if (status === "active") {
      background(c, emitWebhook(org.id, kind === "node" ? "node.enrolled" : "terminal.enrolled", { device_id: id, name, status }));
    }
    const issued: Record<string, unknown> = { device_id: id, kind, org_id: org.id, status, device_token: token, key_expires_at: keyExpiresAt, expires_at: deviceExpiresAt };
    if (wgPrivateKey) {
      issued.wg_private_key = wgPrivateKey;
      issued.wg_config = status === "active" ? await renderWgConfig({ id, org_id: org.id, node_id: null }, wgPrivateKey) : null;
    }
    return c.json(issued, 201);
  });

  api.post("/control/v2/networks/:id/join", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "node") throw forbidden("nodes_only");
    if (device.status !== "active") throw forbidden("device_not_active");
    const network = await getNetwork(device.org_id, c.req.param("id"));
    const body = await c.req.json().catch(() => ({}));
    return idempotent(c, kind, device.id, async () => {
      const ip = await joinDevice("node", device.id, network, str(body, "ip", { max: 64 }));
      await bump(device.org_id);
      await audit(device.org_id, null, "node.self_join", "node", device.id, { network: network.id, ip });
      return c.json({ ip }, 201);
    });
  });

  api.delete("/control/v2/networks/:id/leave", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "node") throw forbidden("nodes_only");
    const network = await getNetwork(device.org_id, c.req.param("id"));
    return idempotent(c, kind, device.id, async () => {
      const res = await exec(db, "DELETE FROM node_networks WHERE node_id = ? AND network_id = ?", device.id, network.id);
      if (!res.meta.changes) throw notFound("not_member");
      await bump(device.org_id);
      await audit(device.org_id, null, "node.self_leave", "node", device.id, { network: network.id });
      return c.json({ ok: true });
    });
  });

  /** Stable VLESS credential for a terminal; matches the Rust server's UUID v5. */
  async function vlessUuid(terminalId: string): Promise<string> {
    // Uuid::NAMESPACE_OID as 16 bytes.
    const namespace = "6ba7b8129dad11d180b400c04fd430c8";
    const name = new TextEncoder().encode(`fasttier:vless:${terminalId}`);
    const input = new Uint8Array(16 + name.length);
    for (let i = 0; i < 16; i++) input[i] = parseInt(namespace.slice(i * 2, i * 2 + 2), 16);
    input.set(name, 16);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", input)).slice(0, 16);
    digest[6] = (digest[6] & 0x0f) | 0x50;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  /** The host part of a reported public address (`tcp://203.0.113.5:11010`). */
  function hostOfPublicAddr(addr: string): string | null {
    const rest = addr.includes("://") ? addr.slice(addr.indexOf("://") + 3) : addr;
    const authority = rest.split("/")[0];
    if (authority.startsWith("[")) {
      const end = authority.indexOf("]");
      return end > 1 ? authority.slice(1, end) : null;
    }
    const host = authority.includes(":") ? authority.slice(0, authority.lastIndexOf(":")) : authority;
    return host || null;
  }

  /** Escape a VLESS link fragment the way both backends do, so links match. */
  function uriFragment(text: string): string {
    let out = "";
    for (const byte of new TextEncoder().encode(text)) {
      const char = String.fromCharCode(byte);
      out += /[A-Za-z0-9\-_.~]/.test(char) ? char : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    }
    return out;
  }

  api.post("/control/v2/vless-config", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "terminal") throw forbidden("terminals_only");
    if (device.status !== "active") throw forbidden("device_not_active");
    const nodeId = await scheduleTerminal(device);
    if (!nodeId) throw new HttpError(409, "no_node_available");
    const node = await one<any>(db, "SELECT id, name, public_addrs, vless_port FROM nodes WHERE id = ?", nodeId);
    if (!node || !Number.isInteger(node.vless_port)) throw new HttpError(409, "no_node_available");
    const host = (json(node.public_addrs, []) as string[]).map(String).map(hostOfPublicAddr).find((value): value is string => !!value);
    if (!host) throw new HttpError(409, "no_node_available");
    const serving = await many<any>(db, "SELECT n.id, n.name FROM node_networks x JOIN networks n ON n.id = x.network_id WHERE x.node_id = ? ORDER BY n.name", nodeId);
    const joined = await many<any>(db, "SELECT n.id, n.name FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name", device.id);
    const uuid = await vlessUuid(device.id);
    const links: any[] = [];
    for (const network of joined) {
      const index = serving.findIndex((candidate) => candidate.id === network.id);
      if (index < 0) continue;
      const port = node.vless_port + index;
      if (port < 1 || port > 65535) continue;
      links.push({
        network_id: network.id,
        network: network.name,
        node_id: node.id,
        host,
        port,
        uri: `vless://${uuid}@${host}:${port}?encryption=none&type=tcp#${uriFragment(network.name)}`,
      });
    }
    if (!links.length) throw new HttpError(409, "no_node_available");
    return c.json({ uuid, links });
  });

  // ------------------------------------------------------------- browser ssh
  const SSH_MAX_CHUNK = 16 * 1024;
  const SSH_MAX_SESSION_BYTES = 4 * 1024 * 1024;
  const SSH_READ_LIMIT = 200;

  const sshSessionView = (x: any) => ({
    id: x.id,
    org_id: x.org_id,
    device_id: x.device_id,
    device_name: x.device_name ?? null,
    user_id: x.user_id ?? null,
    user: x.user_display_name || x.user_email || x.user_username || null,
    target: x.target,
    mode: x.mode,
    title: x.title,
    status: x.status,
    exit_code: x.exit_code ?? null,
    output_bytes: x.output_bytes,
    input_bytes: x.input_bytes,
    created_at: x.created_at,
    opened_at: x.opened_at ?? null,
    closed_at: x.closed_at ?? null,
  });

  const SSH_SESSION_SELECT =
    "SELECT x.*, n.name AS device_name, u.display_name AS user_display_name, u.email AS user_email, u.username AS user_username " +
    "FROM ssh_sessions x LEFT JOIN nodes n ON n.id = x.device_id LEFT JOIN users u ON u.id = x.user_id ";

  async function findSshSession(orgId: string, id: string) {
    const row = await one<any>(db, `${SSH_SESSION_SELECT} WHERE x.id = ? AND x.org_id = ?`, id, orgId);
    if (!row) throw notFound("session_not_found");
    return row;
  }

  async function visibleSshSession(c: Context<{ Variables: Vars }>, orgId: string, id: string) {
    const { user, role } = await orgAccess(c, orgId);
    const session = await findSshSession(orgId, id);
    if (!NETWORK.includes(role) && (session.user_id !== user.id || !await one(db, 'SELECT id FROM authorized_local_ssh_sessions WHERE id=?', id))) throw notFound('session_not_found');
    return { session, manager: NETWORK.includes(role) };
  }

  async function findDeviceSshSession(deviceId: string, id: string) {
    const row = await one<any>(db, "SELECT * FROM ssh_sessions WHERE id = ? AND device_id = ? AND (mode='manager' OR status='closed' OR id IN (SELECT id FROM authorized_local_ssh_sessions))", id, deviceId);
    if (!row) throw notFound("session_not_found");
    return row;
  }

  /** `[user@]host[:port]`, host being a DNS name or IPv4 address. */
  function validSshTarget(target: string): boolean {
    if (!target || target.length > 200 || target.startsWith("-")) return false;
    const at = target.lastIndexOf("@");
    const user = at >= 0 ? target.slice(0, at) : null;
    const hostPort = at >= 0 ? target.slice(at + 1) : target;
    if (user !== null && (!user || user.length > 64 || !/^[A-Za-z0-9._-]+$/.test(user))) return false;
    let host = hostPort;
    const colon = hostPort.lastIndexOf(":");
    if (colon >= 0) {
      host = hostPort.slice(0, colon);
      const port = hostPort.slice(colon + 1);
      if (host.includes(":") || !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return false;
    }
    return !!host && host.length <= 253 && /^[A-Za-z0-9._-]+$/.test(host) && !host.startsWith(".") && !host.endsWith(".");
  }

  function sshChunk(body: any, required: boolean): { data: string; size: number } {
    const data = typeof body?.data === "string" ? body.data : "";
    let binary: string;
    try {
      binary = atob(data);
    } catch {
      throw bad("invalid_chunk");
    }
    if (required && !binary.length) throw bad("empty_chunk");
    if (binary.length > SSH_MAX_CHUNK) throw bad("chunk_too_large");
    return { data, size: binary.length };
  }

  async function appendSshChunk(session: any, direction: "output" | "input", data: string, size: number): Promise<number> {
    const used = session[`${direction}_bytes`];
    if (used + size > SSH_MAX_SESSION_BYTES) throw new HttpError(409, "session_too_large");
    const next = (await one<{ next: number }>(db, "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM ssh_chunks WHERE session_id = ? AND direction = ?", session.id, direction))!;
    const inserted = await exec(db, "INSERT INTO ssh_chunks (session_id, direction, seq, data, created_at) SELECT ?,?,?,?,? FROM ssh_sessions WHERE id=? AND status<>'closed' AND (mode='manager' OR (claimed=1 AND id IN (SELECT id FROM authorized_local_ssh_sessions)))", session.id, direction, next.next, data, now(), session.id);
    if (!inserted.meta.changes) throw new HttpError(409, 'session_closed');
    await exec(db, `UPDATE ssh_sessions SET ${direction}_bytes = ${direction}_bytes + ? WHERE id = ?`, size, session.id);
    return next.next;
  }

  api.post("/orgs/:org/ssh-sessions", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const local = body?.mode === 'member_local';
    const mode = local ? 'member_local' : 'manager';
    const { user, org } = await orgAccess(c, c.req.param("org"), local ? 'any' : NETWORK);
    const deviceId = str(body, "device_id", { required: true, max: 64 })!;
    if (local && Object.keys(body).some(k => k !== 'mode' && k !== 'device_id')) throw bad('invalid_local_ssh_request');
    if (local && !await one(db, 'SELECT 1 FROM member_local_ssh_grants WHERE org_id=? AND device_id=? AND user_id=?', org.id, deviceId, user.id)) throw forbidden('local_ssh_forbidden');
    if (body.mode !== undefined && body.mode !== mode) throw bad('invalid_ssh_mode');
    const target = local ? '127.0.0.1' : str(body, "target", { required: true, max: 200 })!;
    if (!validSshTarget(target)) throw bad("invalid_target");
    const title = str(body, "title", { max: 100 }) ?? "";
    const node = await one<any>(db, "SELECT * FROM nodes WHERE id = ? AND org_id = ?", deviceId, org.id);
    if (!node) throw notFound("node_not_found");
    if (node.status !== "active" || !node.last_seen || node.last_seen <= now() - ONLINE_WINDOW) throw new HttpError(409, "device_offline");
    if (local && node.local_ssh_ready !== 1) throw new HttpError(409, 'local_ssh_unavailable');
    const id = uuid();
    const inserted = await exec(
      db,
      "INSERT INTO ssh_sessions (id, org_id, device_id, user_id, target, title, status, created_at, mode) SELECT ?,?,?,?,?,?, 'pending', ?,? WHERE ?='manager' OR EXISTS (SELECT 1 FROM ready_local_ssh_grants WHERE org_id=? AND device_id=? AND user_id=?)",
      id, org.id, deviceId, user.id, target, title, now(), mode, mode, org.id, deviceId, user.id,
    );
    if (!inserted.meta.changes) throw forbidden('local_ssh_forbidden');
    await bump(org.id);
    await audit(org.id, user.id, "ssh.session.start", "ssh_session", id, { device_id: deviceId, target });
    return c.json(sshSessionView(await findSshSession(org.id, id)), 201);
  });

  api.get("/orgs/:org/ssh-sessions", async (c) => {
    const { org, role, user } = await orgAccess(c, c.req.param("org"));
    const rows = await many(db, `${SSH_SESSION_SELECT} WHERE x.org_id = ? AND (? OR (x.user_id=? AND x.id IN (SELECT id FROM authorized_local_ssh_sessions))) ORDER BY x.created_at DESC LIMIT 200`, org.id, Number(NETWORK.includes(role)), user.id);
    return c.json({ sessions: rows.map(sshSessionView) });
  });

  api.get("/orgs/:org/ssh-sessions/:id", async (c) => {
    const { session, manager } = await visibleSshSession(c, c.req.param("org"), c.req.param("id"));
    const cursor = (key: string) => Math.max(0, Math.floor(Number(c.req.query(key) ?? 0)) || 0);
    const streams: any[] = [];
    for (const [direction, key] of [["output", "after_output"], ["input", "after_input"]] as const) {
      streams.push(await many(db, "SELECT seq, data FROM ssh_chunks WHERE session_id = ? AND direction = ? AND seq > ? AND (? OR session_id IN (SELECT id FROM authorized_local_ssh_sessions)) ORDER BY seq LIMIT ?", session.id, direction, cursor(key), Number(manager), SSH_READ_LIMIT));
    }
    return c.json({ session: sshSessionView(session), output: streams[0], input: streams[1] });
  });

  api.post("/orgs/:org/ssh-sessions/:id/input", async (c) => {
    const { session } = await visibleSshSession(c, c.req.param("org"), c.req.param("id"));
    if (session.status !== "open") throw new HttpError(409, "session_not_open");
    const body = await c.req.json().catch(() => ({}));
    const { data, size } = sshChunk(body, true);
    return c.json({ seq: await appendSshChunk(session, "input", data, size) });
  });

  api.post("/orgs/:org/ssh-sessions/:id/close", async (c) => {
    const orgId = c.req.param('org');
    const { session } = await visibleSshSession(c, orgId, c.req.param('id'));
    const user = requireUser(c);
    if (session.status !== "closed") {
      await exec(db, "UPDATE ssh_sessions SET status = 'closed', closed_at = ? WHERE id = ?", now(), session.id);
      await audit(orgId, user.id, "ssh.session.close", "ssh_session", session.id, {});
    }
    return c.json(sshSessionView(await findSshSession(orgId, session.id)));
  });

  api.delete("/orgs/:org/ssh-sessions/:id", async (c) => {
    const { user, org } = await orgAccess(c, c.req.param("org"), NETWORK);
    const session = await findSshSession(org.id, c.req.param("id"));
    await exec(db, "DELETE FROM ssh_chunks WHERE session_id = ?", session.id);
    await exec(db, "DELETE FROM ssh_sessions WHERE id = ? AND org_id = ?", session.id, org.id);
    await bump(org.id);
    await audit(org.id, user.id, "ssh.session.delete", "ssh_session", session.id, {});
    return c.json({ ok: true });
  });

  api.post("/control/v2/ssh-sessions/:id/output", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "node") throw forbidden("nodes_only");
    const session = await findDeviceSshSession(device.id, c.req.param("id"));
    if (session.status === "closed") throw new HttpError(409, "session_closed");
    const body = await c.req.json().catch(() => ({}));
    if (session.mode === 'member_local' && !session.claimed) throw new HttpError(409, 'session_not_claimed');
    const { data, size } = sshChunk(body, false);
    const seq = data ? await appendSshChunk(session, "output", data, size) : null;
    const sets: string[] = [];
    const values: unknown[] = [];
    if (session.status === "pending") (sets.push("status = 'open'", "opened_at = ?"), values.push(now()));
    if (body.final === true) {
      sets.push("status = 'closed'", "closed_at = ?");
      values.push(now());
      if (Number.isInteger(body.exit_code)) (sets.push("exit_code = ?"), values.push(body.exit_code));
    }
    if (sets.length) await exec(db, `UPDATE ssh_sessions SET ${sets.join(", ")} WHERE id = ?`, ...values, session.id);
    const row = await findDeviceSshSession(device.id, session.id);
    return c.json({ ok: true, seq, status: row.status });
  });

  api.get("/control/v2/ssh-sessions/:id/input", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "node") throw forbidden("nodes_only");
    await exec(db, "UPDATE ssh_sessions SET claimed=1 WHERE id=? AND device_id=? AND claimed=0 AND status='pending' AND id IN (SELECT id FROM authorized_local_ssh_sessions)", c.req.param('id'), device.id);
    const session = await findDeviceSshSession(device.id, c.req.param("id"));
    const after = Math.max(0, Math.floor(Number(c.req.query("after") ?? 0)) || 0);
    const input = await many(db, "SELECT seq, data FROM ssh_chunks WHERE session_id = ? AND direction = 'input' AND seq > ? AND EXISTS (SELECT 1 FROM ssh_sessions s WHERE s.id = ssh_chunks.session_id AND s.status = 'open') ORDER BY seq LIMIT ?", session.id, after, SSH_READ_LIMIT);
    return c.json({ input, status: session.status });
  });

  /** A WireGuard client config for a terminal, or null while no suitable node can serve it. */
  async function renderWgConfig(terminal: any, privateKey: string): Promise<string | null> {
    const nodeId = await scheduleTerminal(terminal, "wireguard");
    if (!nodeId) return null;
    const node = await one<any>(db, "SELECT public_key, public_addrs, wg_port FROM nodes WHERE id = ?", nodeId);
    if (!node?.public_key) return null;
    const joined = await many<any>(db, "SELECT n.id, n.cidr, x.ip FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name", terminal.id);
    if (!joined.length) return null;
    const routes = await many<any>(
      db,
      `SELECT COALESCE(mapped_cidr, cidr) AS cidr FROM advertised_routes WHERE network_id IN (${joined.map(() => "?").join(",")}) ORDER BY created_at`,
      ...joined.map((n) => n.id),
    );
    const allowed = [...new Set([...joined.map((n) => n.cidr), ...routes.map((r) => r.cidr)])];
    const endpoints: string[] = json(node.public_addrs, []);
    return call<{ config: string }>("wg.config", {
      private_key: privateKey,
      addresses: joined.map((n) => `${n.ip}/32`),
      peer: { public_key: node.public_key, endpoint_addr: endpoints[0] ?? null, port: node.wg_port, allowed_ips: allowed, keepalive: 25 },
    }).config;
  }

  api.post("/control/v2/wg-config", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (kind !== "terminal") throw forbidden("terminals_only");
    if (device.status !== "active") throw forbidden("device_not_active");
    const body = await c.req.json().catch(() => ({}));
    const privateKey = str(body, "private_key", { required: true, max: 64 })!;
    if (call<{ public_key: string }>("wg.public_key", { private_key: privateKey }).public_key !== device.public_key) throw bad("key_mismatch");
    const config = await renderWgConfig(device, privateKey);
    if (!config) throw new HttpError(409, "no_node_available");
    return c.json({ config });
  });

  async function deviceAuth(c: Context<{ Variables: Vars }>) {
    const token = bearer(c);
    if (!token) throw new HttpError(401, "unauthorized");
    const hash = await sha256Hex(token);
    const node = await one<any>(db, "SELECT * FROM nodes WHERE token_hash = ?", hash);
    if (node) {
      if (node.key_expires_at && node.key_expires_at <= now()) throw new HttpError(401, "device_key_expired");
      if (node.expires_at && node.expires_at <= now()) {
        await exec(db, "DELETE FROM nodes WHERE id = ?", node.id);
        await bump(node.org_id);
        await audit(node.org_id, null, "device.expire", "node", node.id, { reason: "temporary" });
        throw new HttpError(401, "device_expired");
      }
      return { kind: "node" as const, device: node };
    }
    const terminal = await one<any>(db, "SELECT * FROM effective_terminals WHERE token_hash = ?", hash);
    if (terminal) {
      if (terminal.key_expires_at && terminal.key_expires_at <= now()) throw new HttpError(401, "device_key_expired");
      if (terminal.expires_at && terminal.expires_at <= now()) {
        await exec(db, "DELETE FROM terminals WHERE id = ?", terminal.id);
        await bump(terminal.org_id);
        await audit(terminal.org_id, null, "device.expire", "terminal", terminal.id, { reason: "temporary" });
        throw new HttpError(401, "device_expired");
      }
      return { kind: "terminal" as const, device: terminal };
    }
    throw new HttpError(401, "unauthorized");
  }

  async function scheduleTerminal(terminal: any, mode: "general" | "wireguard" = "general"): Promise<string | null> {
    const wgFilter = ` AND n.allow_terminal = 1 AND trim(n.public_key) <> ''
      AND EXISTS (SELECT 1 FROM terminal_networks WHERE terminal_id = ?)
      AND NOT EXISTS (SELECT 1 FROM terminal_networks t WHERE t.terminal_id = ?
        AND NOT EXISTS (SELECT 1 FROM node_networks m WHERE m.node_id = n.id AND m.network_id = t.network_id))`;
    const nodes = await many<any>(
      db,
      "SELECT n.*, (SELECT COUNT(*) FROM terminals t WHERE t.node_id = n.id) AS terminals FROM nodes n WHERE n.org_id = ? AND n.status = 'active' AND (n.expires_at IS NULL OR n.expires_at > ?)" + (mode === "wireguard" ? wgFilter : ""),
      terminal.org_id, now(), ...(mode === "wireguard" ? [terminal.id, terminal.id] : []),
    );
    if (terminal.node_id) {
      const current = nodes.find((n) => n.id === terminal.node_id);
      if (current && current.last_seen && current.last_seen > now() - ONLINE_WINDOW) return current.id;
    }
    const picked = call<string | null>("scheduler.pick", {
      strategy: { kind: "least_loaded" },
      nodes: nodes.map((n) => ({
        id: n.id,
        online: !!n.last_seen && n.last_seen > now() - ONLINE_WINDOW,
        allow_terminal: !!n.allow_terminal,
        load: n.load,
        terminals: n.id === terminal.node_id ? Math.max(0, n.terminals - 1) : n.terminals,
        max_terminals: n.max_terminals ?? undefined,
        lat: n.lat ?? undefined,
        lon: n.lon ?? undefined,
      })),
    });
    if (picked !== terminal.node_id) {
      await exec(db, "UPDATE terminals SET node_id = ? WHERE id = ?", picked, terminal.id);
      await bump(terminal.org_id);
    }
    return picked;
  }

  async function reconcileGateways(orgId: string) {
    await exec(db, "UPDATE subnet_gateway_choices SET chosen = chosen WHERE network_id IN (SELECT id FROM networks WHERE org_id = ?) AND chosen IS NOT (SELECT active_node_id FROM routes WHERE routes.id = subnet_gateway_choices.id)", orgId);
  }

  async function orgRevision(orgId: string): Promise<number> {
    return (await one<{ revision: number }>(db, "SELECT revision FROM organizations WHERE id = ?", orgId))?.revision ?? 0;
  }
  const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

  // Server-sent events: a cheap "something changed" signal. The client fetches
  // /control/v2/map when it sees a newer revision. The stream ends after
  // MAX_WAIT seconds so that proxies and Workers never hold it forever.
  api.get("/control/v2/events", async (c) => {
    const { kind, device } = await deviceAuth(c);
    if (device.status === "disabled") throw forbidden("device_disabled");
    await exec(db, `UPDATE ${kind === "node" ? "nodes" : "terminals"} SET last_seen = ? WHERE id = ?`, now(), device.id);
    return streamSSE(c, async (stream) => {
      let last = await orgRevision(device.org_id);
      await stream.writeSSE({ event: "hello", data: JSON.stringify({ revision: last }) });
      const deadline = Date.now() + MAX_WAIT * 1000;
      while (Date.now() < deadline && !stream.aborted) {
        await stream.sleep(WATCH_INTERVAL_MS);
        const revision = await orgRevision(device.org_id);
        if (revision !== last) {
          last = revision;
          await stream.writeSSE({ event: "revision", data: JSON.stringify({ revision }) });
        }
      }
      await stream.writeSSE({ event: "bye", data: JSON.stringify({ revision: last }) });
    });
  });

  api.get("/control/v2/map", async (c) => {
    const { kind, device } = await deviceAuth(c);
    const table = kind === "node" ? "nodes" : "terminals";
    await exec(db, `UPDATE ${table} SET last_seen = ? WHERE id = ?`, now(), device.id);
    if (device.status === "pending") return c.json({ status: "pending" });
    if (device.status === "disabled") throw forbidden("device_disabled");

    const since = Number(c.req.query("since") ?? 0);
    const wait = Math.min(MAX_WAIT, Math.max(0, Math.floor(Number(c.req.query("wait") ?? 0)) || 0));
    if (since && wait && since === (await orgRevision(device.org_id))) {
      // Long-poll: hold the request until the revision moves or the window closes.
      const deadline = Date.now() + wait * 1000;
      while (Date.now() < deadline && since === (await orgRevision(device.org_id))) await sleep(WATCH_INTERVAL_MS);
    }

    let nodeId: string | null = null;
    if (kind === "terminal") nodeId = await scheduleTerminal(device);
    await reconcileGateways(device.org_id);
    const org = (await one<any>(db, "SELECT revision FROM organizations WHERE id = ?", device.org_id))!;
    if (since && since === org.revision) return c.json({ changed: false, revision: org.revision });

    const joined = await many<any>(
      db,
      kind === "node"
        ? "SELECT n.*, x.ip FROM node_networks x JOIN networks n ON n.id = x.network_id WHERE x.node_id = ? ORDER BY n.name"
        : "SELECT n.*, x.ip FROM terminal_networks x JOIN networks n ON n.id = x.network_id WHERE x.terminal_id = ? ORDER BY n.name",
      device.id,
    );
    const networks = [];
    for (const [vlessIndex, network] of joined.entries()) {
      const acl = (await one<any>(db, "SELECT * FROM acl_policies WHERE network_id = ?", network.id))!;
      const routes = await many<any>(db, "SELECT id, generation, cidr, mapped_cidr, kind, via_node_id, backup_node_id FROM advertised_routes WHERE network_id = ?", network.id);
      const dns = await many(db, "SELECT name, type, value, ttl FROM dns_records WHERE network_id = ?", network.id);
      const entry: any = {
        id: network.id,
        name: network.name,
        cidr: network.cidr,
        ip: network.ip,
        discovery: !!network.discovery,
        routes,
        dns,
        acl: { default_action: acl.default_action, rules: json(acl.rules) },
      };
      if (kind === "node") {
        entry.network_name = network.network_name;
        entry.network_secret = network.network_secret;
        entry.peers = (
          await many<any>(
            db,
            "SELECT n.id, n.name, n.public_addrs, x.ip FROM node_networks x JOIN nodes n ON n.id = x.node_id WHERE x.network_id = ? AND n.id != ? AND n.status = 'active' AND (n.expires_at IS NULL OR n.expires_at > ?)",
            network.id, device.id, now(),
          )
        ).map((p) => ({ id: p.id, name: p.name, ip: p.ip, endpoints: json(p.public_addrs) }));
        entry.terminals = await many(
          db,
          "SELECT t.id, t.name, t.public_key, x.ip FROM terminal_networks x JOIN effective_terminals t ON t.id = x.terminal_id WHERE x.network_id = ? AND t.node_id = ? AND t.status = 'active' AND (t.expires_at IS NULL OR t.expires_at > ?)",
          network.id, device.id, now(),
        );
        // One portal per joined network, so each instance binds its own port:
        // the node's reported port plus the network's position by name.
        if (Number.isInteger(device.vless_port)) {
          const port = device.vless_port + vlessIndex;
          if (port >= 1 && port <= 65535) {
            const uuids = [];
            for (const terminal of entry.terminals) uuids.push(await vlessUuid(terminal.id));
            entry.vless = { port, uuids };
          }
        }
        entry.forwards = await many(
          db,
          "SELECT proto, public_port, target_ip, target_port FROM port_forwards WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at",
          network.id, device.id,
        );
        entry.plugins = (
          await many<any>(db, "SELECT id, kind, name, config FROM plugins WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at", network.id, device.id)
        ).map((r) => ({ id: r.id, kind: r.kind, name: r.name, config: json(r.config, {}) }));
        entry.jobs = (
          await many<any>(
            db,
            "SELECT j.id, j.action, p.kind, p.config FROM plugin_jobs j JOIN plugins p ON p.id = j.plugin_id WHERE p.node_id = ? AND p.network_id = ? AND j.status = 'pending' ORDER BY j.created_at",
            device.id, network.id,
          )
        ).map((r) => ({ id: r.id, action: r.action, kind: r.kind, config: json(r.config, {}) }));
        const apps: any[] = [];
        for (const r of await many<any>(
          db,
          "SELECT id, host, scheme, target_ip, target_port, require, roles, emails, email_domains FROM gateway_apps WHERE network_id = ? AND node_id = ? AND enabled = 1 ORDER BY created_at",
          network.id, device.id,
        )) {
          const grants = await many<any>(db, "SELECT email, expires_at FROM access_grants WHERE app_id = ? AND expires_at > ?", r.id, now());
          apps.push({ id: r.id, host: r.host, scheme: r.scheme, target_ip: r.target_ip, target_port: r.target_port, policy: appPolicy(r, grants) });
        }
        entry.apps = apps;
      }
      networks.push(entry);
    }
    const response: any = { changed: true, revision: org.revision, kind, device: { id: device.id, name: device.name, org_id: device.org_id }, networks, limit: await verdictFor(kind, device) };
    if (kind === "terminal") {
      const node = nodeId ? await one<any>(db, "SELECT id, name, public_key, public_addrs, wg_port FROM nodes WHERE id = ?", nodeId) : null;
      response.node = node ? { id: node.id, name: node.name, public_key: node.public_key, endpoints: json(node.public_addrs), wg_port: node.wg_port } : null;
      response.upgrade = null;
      response.ssh = [];
    } else {
      // A queued upgrade is resent until the node reports back, so a restart keeps staging it.
      response.upgrade =
        device.upgrade_version && device.upgrade_status === "pending"
          ? { version: device.upgrade_version, url: device.upgrade_url, sha256: device.upgrade_sha256 }
          : null;
      // Pending SSH sessions stay here until the node produces its first output.
      const requests = await many<any>(db, "SELECT id, target, title, mode FROM ssh_sessions WHERE device_id = ? AND status = 'pending' AND (mode='manager' OR (? AND id IN (SELECT id FROM authorized_local_ssh_sessions))) ORDER BY created_at", device.id, Number(c.req.query('local_ssh_ready') === 'true'));
      response.ssh = requests.map(r => r.mode === 'member_local' ? { id: r.id, mode: r.mode, title: r.title } : { id: r.id, target: r.target, title: r.title });
    }
    return c.json(response);
  });

  api.post("/control/v2/report", async (c) => {
    const { kind, device } = await deviceAuth(c);
    const body = await c.req.json().catch(() => ({}));
    const health = healthReport(body.health);
    const receipts = body.route_receipts;
    if (receipts !== undefined && (!Array.isArray(receipts) || receipts.length > 64 || receipts.some(r => !r || !["applied", "failed"].includes(r.status) || !Number.isSafeInteger(r.generation) || r.generation < 1 || typeof r.id !== "string" || !r.id || new TextEncoder().encode(r.id).length > 64))) throw bad("invalid_route_receipts");
    return idempotent(c, kind, device.id, async () => {
      if (kind === "node") {
        for (const receipt of receipts ?? []) {
          await exec(db, "UPDATE routes SET receipt_status = ?, receipt_generation = generation, receipt_at = ? WHERE id = ? AND generation = ? AND kind = 'subnet' AND enabled = 1 AND approved = 1 AND EXISTS (SELECT 1 FROM advertised_routes a JOIN nodes n ON n.id = a.via_node_id WHERE a.id = routes.id AND n.status = 'active' AND a.via_node_id = ?) AND (backup_node_id IS NULL OR active_node_id = (SELECT chosen FROM subnet_gateway_choices WHERE id = routes.id))", receipt.status, now(), receipt.id, receipt.generation, device.id);
        }
        const sets = ["last_seen = ?"];
        const values: unknown[] = [now()];
        sets.push('local_ssh_ready = ?');
        values.push(Number(body.local_ssh_ready === true));
        if (typeof body.load === "number" && body.load >= 0 && body.load <= 1) (sets.push("load = ?"), values.push(body.load));
        if (Array.isArray(body.public_addrs)) (sets.push("public_addrs = ?"), values.push(JSON.stringify(body.public_addrs.map(String))));
        if (typeof body.version === "string") (sets.push("version = ?"), values.push(body.version.slice(0, 64)));
        if (typeof body.os === "string") (sets.push("os = ?"), values.push(body.os.slice(0, 64)));
        if (typeof body.lat === "number") (sets.push("lat = ?"), values.push(body.lat));
        if (typeof body.lon === "number") (sets.push("lon = ?"), values.push(body.lon));
        let wgChanged = false;
        if (typeof body.public_key === "string" && body.public_key.length <= 256 && body.public_key !== device.public_key) (sets.push("public_key = ?"), values.push(body.public_key), (wgChanged = true));
        if (Number.isInteger(body.wg_port) && body.wg_port >= 1 && body.wg_port <= 65535 && body.wg_port !== device.wg_port) (sets.push("wg_port = ?"), values.push(body.wg_port), (wgChanged = true));
        let vlessChanged = false;
        if (Number.isInteger(body.vless_port) && body.vless_port >= 1 && body.vless_port <= 65535 && body.vless_port !== device.vless_port) (sets.push("vless_port = ?"), values.push(body.vless_port), (vlessChanged = true));
        if (health) (sets.push("health = ?"), sets.push("health_at = ?"), values.push(JSON.stringify(health), now()));
        let upgradeChanged = false;
        if (body.upgrade && typeof body.upgrade === "object") {
          const version = typeof body.upgrade.version === "string" ? body.upgrade.version : "";
          const status = typeof body.upgrade.status === "string" ? body.upgrade.status : "";
          // Only the build the platform queued may change its status; a stale report is ignored.
          if (["downloaded", "failed"].includes(status) && version === device.upgrade_version) {
            const detail = typeof body.upgrade.detail === "string" ? body.upgrade.detail.slice(0, 500) : "";
            sets.push("upgrade_status = ?", "upgrade_detail = ?", "upgrade_reported_at = ?");
            values.push(status, detail, now());
            upgradeChanged = true;
          }
        }
        const addrsChanged = Array.isArray(body.public_addrs) && JSON.stringify(body.public_addrs.map(String)) !== device.public_addrs;
        await exec(db, `UPDATE nodes SET ${sets.join(", ")} WHERE id = ?`, ...values, device.id);
        if (addrsChanged || wgChanged || vlessChanged || upgradeChanged) await bump(device.org_id);
      } else {
        const sets = ["last_seen = ?"];
        const values: unknown[] = [now()];
        if (health) (sets.push("health = ?"), sets.push("health_at = ?"), values.push(JSON.stringify(health), now()));
        await exec(db, `UPDATE terminals SET ${sets.join(", ")} WHERE id = ?`, ...values, device.id);
      }
      await creditUsage(kind, device, body);
      await reconcileGateways(device.org_id);
    const org = (await one<any>(db, "SELECT revision FROM organizations WHERE id = ?", device.org_id))!;
      return c.json({ ok: true, revision: org.revision, limit: await verdictFor(kind, device) });
    });
  });

  app.route("/api/platform/v1", api);
  return app;
}
