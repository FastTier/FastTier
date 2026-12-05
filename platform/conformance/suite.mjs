// Backend-agnostic HTTP conformance suite for the FastTier platform API.
//
//   node --test platform/conformance/suite.mjs        (BASE_URL=http://127.0.0.1:8787)
//
// It expects a freshly created, empty database: the first registered user
// becomes the super admin.
import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { after, before, describe, it } from "node:test";

const BASE = (process.env.BASE_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const P = `${BASE}/api/platform/v1`;

async function call(method, path, { token, body, headers } = {}) {
  const response = await fetch(`${P}${path}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: response.status, data };
}

const ok = async (method, path, opts, status = 200) => {
  const r = await call(method, path, opts);
  assert.equal(r.status, status, `${method} ${path} -> ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
};
const fails = async (method, path, opts, status, code) => {
  const r = await call(method, path, opts);
  assert.equal(r.status, status, `${method} ${path} -> ${r.status} ${JSON.stringify(r.data)}`);
  if (code) assert.equal(r.data?.error?.code, code);
};

const state = {};

describe("health and registration", () => {
  it("reports health", async () => {
    const data = await ok("GET", "/health");
    assert.equal(data.status, "ok");
    assert.ok(["worker", "rust"].includes(data.backend));
  });

  it("first user becomes super admin, second does not", async () => {
    const a = await ok("POST", "/auth/register", { body: { email: "Admin@Example.com", username: "admin", password: "correct-horse" } }, 201);
    assert.equal(a.user.is_super_admin, true);
    assert.equal(a.user.email, "admin@example.com");
    state.admin = a.token;
    state.adminId = a.user.id;
    const b = await ok("POST", "/auth/register", { body: { email: "bob@example.com", username: "bob", password: "battery-staple" } }, 201);
    assert.equal(b.user.is_super_admin, false);
    state.bob = b.token;
    state.bobId = b.user.id;
  });

  it("rejects duplicates and weak passwords", async () => {
    await fails("POST", "/auth/register", { body: { email: "bob@example.com", password: "battery-staple" } }, 409, "email_taken");
    await fails("POST", "/auth/register", { body: { username: "bob", password: "battery-staple" } }, 409, "username_taken");
    await fails("POST", "/auth/register", { body: { email: "x@example.com", password: "short" } }, 400, "weak_password");
    await fails("POST", "/auth/register", { body: { password: "long-enough-pass" } }, 400);
  });

  it("logs in with email or username and rejects bad credentials", async () => {
    await fails("POST", "/auth/login", { body: { identifier: "bob", password: "nope-nope-nope" } }, 401, "invalid_credentials");
    const viaEmail = await ok("POST", "/auth/login", { body: { identifier: "BOB@example.com", password: "battery-staple" } });
    assert.ok(viaEmail.token);
    const viaName = await ok("POST", "/auth/login", { body: { identifier: "bob", password: "battery-staple" } });
    assert.equal(viaName.user.id, state.bobId);
    await fails("GET", "/me", {}, 401, "unauthorized");
    const me = await ok("GET", "/me", { token: state.bob });
    assert.equal(me.user.username, "bob");
    assert.deepEqual(me.orgs, []);
  });

  it("invalidates the session on logout", async () => {
    const t = (await ok("POST", "/auth/login", { body: { identifier: "bob", password: "battery-staple" } })).token;
    await ok("POST", "/auth/logout", { token: t });
    await fails("GET", "/me", { token: t }, 401);
  });
});

describe("organizations, members and invitations", () => {
  it("creates an organization owned by the creator", async () => {
    const org = await ok("POST", "/orgs", { token: state.admin, body: { name: "Acme", slug: "acme" } }, 201);
    state.org = org.id;
    const audit = await ok('GET', `/orgs/${org.id}/audit`, { token: state.admin });
    assert.ok(audit.logs.some(log => log.action === 'org.create'));
    assert.equal(org.hidden, false);
    await fails("POST", "/orgs", { token: state.admin, body: { name: "Dup", slug: "acme" } }, 409, "slug_taken");
    await fails("POST", "/orgs", { token: state.admin, body: { name: "Bad", slug: "Not Valid" } }, 400, "invalid_slug");
    const hidden = await ok("POST", "/orgs", { token: state.admin, body: { name: "Secret", slug: "secret-lab", hidden: true } }, 201);
    state.hiddenOrg = hidden.id;
  });

  it("hides hidden organizations from discovery unless the slug matches exactly", async () => {
    const all = await ok("GET", "/orgs/discover");
    assert.deepEqual(all.orgs.map((o) => o.slug), ["acme"]);
    const exact = await ok("GET", "/orgs/discover?q=secret-lab");
    assert.deepEqual(exact.orgs.map((o) => o.slug), ["secret-lab"]);
    const partial = await ok("GET", "/orgs/discover?q=secret");
    assert.deepEqual(partial.orgs, []);
  });

  it("denies non-members", async () => {
    await fails("GET", `/orgs/${state.org}`, { token: state.bob }, 404, "org_not_found");
    await fails("GET", `/orgs/${state.org}`, {}, 401);
  });

  it("invites a user by code, enforces use limits, and manages roles", async () => {
    const invite = await ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "code", max_uses: 1 } }, 201);
    assert.ok(invite.code);
    const accepted = await ok("POST", "/invitations/accept", { token: state.bob, body: { code: invite.code } });
    assert.equal(accepted.role, "member");
    const carol = await ok("POST", "/auth/register", { body: { username: "carol", password: "carol-password" } }, 201);
    state.carol = carol.token;
    state.carolId = carol.user.id;
    await fails("POST", "/invitations/accept", { token: state.carol, body: { code: invite.code } }, 400, "invite_exhausted");
    await fails("POST", "/invitations/accept", { token: state.carol, body: { code: "nope" } }, 400, "invalid_invite");

    await fails("POST", `/orgs/${state.org}/invitations`, { token: state.bob, body: {} }, 403);
    await fails("PATCH", `/orgs/${state.org}`, { token: state.bob, body: { hidden: true } }, 403);

    await ok("PATCH", `/orgs/${state.org}/members/${state.bobId}`, { token: state.admin, body: { role: "network_admin" } });
    const members = await ok("GET", `/orgs/${state.org}/members`, { token: state.bob });
    assert.equal(members.members.find((m) => m.id === state.bobId).role, "network_admin");
    await fails("PATCH", `/orgs/${state.org}/members/${state.adminId}`, { token: state.admin, body: { role: "member" } }, 400, "last_owner");
    await fails("DELETE", `/orgs/${state.org}/members/${state.adminId}`, { token: state.admin }, 400, "last_owner");
    const bobMember = `/orgs/${state.org}/members/${state.bobId}`;
    const ownerMember = `/orgs/${state.org}/members/${state.adminId}`;
    await ok("PATCH", bobMember, { token: state.admin, body: { role: "admin" } });
    await fails("PATCH", bobMember, { token: state.bob, body: { role: "owner" } }, 403, "forbidden");
    await fails("PATCH", ownerMember, { token: state.bob, body: { role: "member" } }, 403, "forbidden");
    await fails("DELETE", ownerMember, { token: state.bob }, 403, "forbidden");
    await ok("PATCH", bobMember, { token: state.admin, body: { role: "owner" } });
    await ok("PATCH", bobMember, { token: state.admin, body: { role: "network_admin" } });
  });

  it("suspends membership for existing sessions and API tokens in one organization", async () => {
    const roster = `/orgs/${state.org}/members`;
    const member = `${roster}/${state.bobId}`;
    await ok("POST", `/orgs/${state.hiddenOrg}/members`, { token: state.admin, body: { email: "bob@example.com" } }, 201);
    const pat = await ok("POST", "/auth/tokens", { token: state.bob, body: { name: "membership-check" } }, 201);
    await fails("PATCH", `${roster}/${state.adminId}`, { token: state.admin, body: { status: "suspended" } }, 400, "last_owner");
    await ok("PATCH", member, { token: state.admin, body: { status: "suspended" } });
    assert.equal((await ok("GET", roster, { token: state.admin })).members.find(m => m.id === state.bobId).status, "suspended");
    for (const token of [state.bob, pat.token]) {
      await fails("GET", roster, { token }, 404, "org_not_found");
      assert.deepEqual((await ok("GET", "/me", { token })).orgs.map(o => o.id), [state.hiddenOrg]);
      await ok("GET", `/orgs/${state.hiddenOrg}`, { token });
    }
    await ok("PATCH", member, { token: state.admin, body: { status: "active" } });
    await ok("GET", roster, { token: pat.token });
    await ok("DELETE", `/auth/tokens/${pat.id}`, { token: state.bob });
    await ok("DELETE", `/orgs/${state.hiddenOrg}/members/${state.bobId}`, { token: state.admin });
  });

  it("registration can require an invitation", async () => {
    const invite = await ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "link", max_uses: 5 } }, 201);
    assert.match(invite.link, /^\/#\/p\/join\//);
    const joined = await ok("POST", "/auth/register", { body: { username: "dave", password: "dave-password-1", invite_code: invite.code } }, 201);
    const me = await ok("GET", "/me", { token: joined.token });
    assert.deepEqual(me.orgs.map((o) => o.slug), ["acme"]);
    await fails("POST", "/auth/register", { body: { username: "erin", password: "erin-password-1", invite_code: "bogus" } }, 400, "invalid_invite");
  });

  it("mails an email invitation with a deep link", async () => {
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "public_url", value: "https://fasttier.example.com" } });
    await fails("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "email", target: "not-an-email" } }, 400, "invalid_email");
    const invite = await ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "email", target: "invitee@example.com" } }, 201);
    assert.match(invite.link, /^\/#\/p\/join\//);

    const messages = (await ok("GET", "/admin/mail", { token: state.admin })).messages;
    const mail = messages.find((message) => message.to === "invitee@example.com");
    assert.ok(mail, JSON.stringify(messages.map((message) => message.to)));
    assert.match(mail.subject, /Acme/);
    assert.ok(mail.body.includes(`https://fasttier.example.com/#/p/join/${invite.code}`), mail.body);
  });
});

describe("adding members by email", () => {
  const base = () => `/orgs/${state.org}/members`;
  const members = async () => (await ok("GET", base(), { token: state.admin })).members;

  it("requires a manager and validates the request", async () => {
    await fails("POST", base(), { token: state.admin, body: { email: "not-an-email" } }, 400, "invalid_email");
    await fails("POST", base(), { token: state.admin, body: { email: "x@example.com", role: "owner" } }, 400, "invalid_role");
    await fails("POST", base(), { token: state.admin, body: { email: "x@example.com", role: "wizard" } }, 400, "invalid_role");
    await fails("POST", base(), { token: state.bob, body: { email: "x@example.com" } }, 403);
    await fails("POST", base(), { token: state.carol, body: { email: "x@example.com" } }, 404);
  });

  it("creates a password-less account for an unknown address", async () => {
    const member = await ok("POST", base(), { token: state.admin, body: { email: "Directory.User@Example.com", display_name: "Directory User", role: "auditor" } }, 201);
    assert.deepEqual([member.email, member.display_name, member.role, member.username], ["directory.user@example.com", "Directory User", "auditor", null]);
    assert.ok((await members()).some((row) => row.id === member.id));
    // Until a password is recovered the account cannot sign in.
    await fails("POST", "/auth/login", { body: { identifier: "directory.user@example.com", password: "anything-123" } }, 401, "invalid_credentials");
  });

  it("adds an existing account and rejects a duplicate membership", async () => {
    const outsider = await ok("POST", "/auth/register", { body: { email: "outsider@example.com", username: "outsider", password: "outsider-pass-1" } }, 201);
    const member = await ok("POST", base(), { token: state.admin, body: { email: "Outsider@Example.com", role: "billing_admin" } }, 201);
    assert.deepEqual([member.id, member.username, member.role], [outsider.user.id, "outsider", "billing_admin"]);
    await fails("POST", base(), { token: state.admin, body: { email: "outsider@example.com" } }, 409, "already_member");
  });
});

describe("two-factor authentication (TOTP)", () => {
  const base32 = (text) => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0;
    let value = 0;
    const out = [];
    for (const character of text.replace(/=+$/, "")) {
      value = (value << 5) | alphabet.indexOf(character.toUpperCase());
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push((value >>> bits) & 0xff);
      }
    }
    return Buffer.from(out);
  };
  // RFC 6238: HMAC-SHA1 over the step counter, dynamic truncation, six digits.
  const code = (secret, at = Math.floor(Date.now() / 1000)) => {
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(Math.floor(at / 30)));
    const digest = createHmac("sha1", base32(secret)).update(message).digest();
    const offset = digest[19] & 0x0f;
    const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
    return String(binary % 1_000_000).padStart(6, "0");
  };

  it("enrols, requires a code at login and can be turned off again", async () => {
    const erin = await ok("POST", "/auth/register", { body: { email: "erin@example.com", username: "erin", password: "correct-horse" } }, 201);
    const token = erin.token;
    assert.equal((await ok("GET", "/me", { token })).user.totp_enabled, false);
    await fails("POST", "/auth/totp/enable", { token, body: { code: "123456" } }, 400, "totp_not_started");

    const setup = await ok("POST", "/auth/totp/setup", { token });
    assert.equal(typeof setup.secret, "string");
    assert.equal(base32(setup.secret).length, 20);
    assert.ok(setup.otpauth_url.startsWith("otpauth://totp/FastTier%3Aerin%40example.com?"), setup.otpauth_url);
    assert.ok(setup.otpauth_url.includes(`secret=${setup.secret}`));
    assert.ok(setup.otpauth_url.includes("issuer=FastTier"));

    await fails("POST", "/auth/totp/enable", { token, body: { code: "000000" } }, 401, "invalid_totp");
    await ok("POST", "/auth/totp/enable", { token, body: { code: code(setup.secret) } });
    assert.equal((await ok("GET", "/me", { token })).user.totp_enabled, true);
    await fails("POST", "/auth/totp/setup", { token }, 409, "totp_already_enabled");

    await fails("POST", "/auth/login", { body: { identifier: "erin", password: "correct-horse" } }, 401, "totp_required");
    await fails("POST", "/auth/login", { body: { identifier: "erin", password: "correct-horse", totp: "000000" } }, 401, "invalid_totp");
    const signed = await ok("POST", "/auth/login", { body: { identifier: "erin", password: "correct-horse", totp: code(setup.secret) } });
    assert.equal(signed.user.totp_enabled, true);

    await fails("POST", "/auth/totp/disable", { token, body: { password: "wrong-password" } }, 401);
    await ok("POST", "/auth/totp/disable", { token, body: { password: "correct-horse" } });
    await ok("POST", "/auth/login", { body: { identifier: "erin", password: "correct-horse" } });
  });
});

describe("personal API tokens", () => {
  it("authenticates like a session until it is removed", async () => {
    await fails("POST", "/auth/tokens", { body: { name: "nobody" } }, 401);
    const created = await ok("POST", "/auth/tokens", { token: state.bob, body: { name: "cli" } }, 201);
    assert.ok(created.token.startsWith("fta_"), created.token);
    assert.equal(created.token.slice(0, 12), created.prefix);
    await fails("POST", "/auth/tokens", { token: state.bob, body: { name: "bad", expires_in: 0 } }, 400);
    await fails("POST", "/auth/tokens", { token: state.bob, body: { name: "bad", expires_in: 4000 } }, 400);

    const listed = await ok("GET", "/auth/tokens", { token: state.bob });
    assert.deepEqual(listed.tokens.map((t) => [t.name, t.prefix, t.last_used_at]), [["cli", created.prefix, null]]);

    const me = await ok("GET", "/me", { token: created.token });
    assert.equal(me.user.id, state.bobId);
    assert.notEqual((await ok("GET", "/auth/tokens", { token: state.bob })).tokens[0].last_used_at, null);

    // Only the owner may remove a token.
    await fails("DELETE", `/auth/tokens/${created.id}`, { token: state.admin }, 404);
    await ok("DELETE", `/auth/tokens/${created.id}`, { token: state.bob });
    await fails("GET", "/me", { token: created.token }, 401);
    await fails("DELETE", `/auth/tokens/${created.id}`, { token: state.bob }, 404);
  });
});

describe("password recovery", () => {
  const email = "recover@example.com";

  it("mails a code without revealing whether the address exists", async () => {
    await fails("POST", "/auth/password/forgot", { body: { email: "not-an-email" } }, 400, "invalid_email");
    await fails("POST", "/auth/password/forgot", { body: { email: "two@@example.com" } }, 400, "invalid_email");
    await fails("POST", "/auth/password/forgot", { body: { email: "dots@example..com" } }, 400, "invalid_email");
    await fails("POST", "/auth/password/forgot", { body: { email: "spaces@example .com" } }, 400, "invalid_email");
    await ok("POST", "/auth/password/forgot", { body: { email: "nobody@example.com" } });
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "mail_provider", value: "pigeon" } }, 400, "invalid_request");

    const user = await ok("POST", "/auth/register", { body: { email, password: "old-password-1" } }, 201);
    await fails("GET", "/admin/mail", { token: user.token }, 403, "forbidden");
    await ok("POST", "/auth/password/forgot", { body: { email: email.toUpperCase() } });

    const messages = (await ok("GET", "/admin/mail", { token: state.admin })).messages;
    const mail = messages.find((item) => item.to === email);
    assert.ok(mail, JSON.stringify(messages.map((item) => item.to)));
    assert.equal(mail.provider, "capture");
    const code = mail.body.match(/\b\d{6}\b/)?.[0];
    assert.ok(code, mail.body);
    state.recovery = { email, code, token: user.token };
  });

  it("resets the password once and signs the old session out", async () => {
    const { email, code, token } = state.recovery;
    const wrong = code === "000000" ? "111111" : "000000";
    await fails("POST", "/auth/password/reset", { body: { email, code: wrong, password: "new-password-1" } }, 400, "invalid_code");
    await fails("POST", "/auth/password/reset", { body: { email, code, password: "short" } }, 400, "weak_password");
    await ok("POST", "/auth/password/reset", { body: { email, code, password: "new-password-1" } });
    await fails("POST", "/auth/login", { body: { identifier: email, password: "old-password-1" } }, 401, "invalid_credentials");
    const fresh = await ok("POST", "/auth/login", { body: { identifier: email, password: "new-password-1" } });
    assert.ok(fresh.token);
    await fails("GET", "/me", { token }, 401);
    await fails("POST", "/auth/password/reset", { body: { email, code, password: "another-password-1" } }, 400, "invalid_code");
  });
});

describe("single sign-on (OpenID Connect)", () => {
  let idp;
  let idpBase;
  let privateKey;
  let identity;
  const codes = new Map();

  before(async () => {
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    privateKey = pair.privateKey;
    const jwk = pair.publicKey.export({ format: "jwk" });
    idp = createServer(async (request, response) => {
      const url = new URL(request.url, "http://127.0.0.1");
      const send = (status, data, headers = {}) => {
        response.writeHead(status, { "content-type": "application/json", ...headers });
        response.end(JSON.stringify(data));
      };
      if (url.pathname === "/.well-known/openid-configuration") {
        return send(200, {
          issuer: idpBase,
          authorization_endpoint: `${idpBase}/authorize`,
          token_endpoint: `${idpBase}/token`,
          jwks_uri: `${idpBase}/jwks`,
        });
      }
      if (url.pathname === "/jwks") {
        return send(200, { keys: [{ ...jwk, kid: "test-key", alg: "RS256", use: "sig" }] });
      }
      if (url.pathname === "/authorize") {
        const code = randomBytes(8).toString("hex");
        codes.set(code, {
          nonce: url.searchParams.get("nonce"),
          challenge: url.searchParams.get("code_challenge"),
          identity,
        });
        const location = `${url.searchParams.get("redirect_uri")}?code=${code}&state=${url.searchParams.get("state")}`;
        return send(302, {}, { location });
      }
      if (url.pathname === "/token") {
        let body = "";
        for await (const chunk of request) body += chunk;
        const params = new URLSearchParams(body);
        const entry = codes.get(params.get("code"));
        codes.delete(params.get("code"));
        if (!entry || entry.identity.verified === false) return send(400, { error: "invalid_grant" });
        const challenge = createHash("sha256").update(params.get("code_verifier") ?? "").digest("base64url");
        if (challenge !== entry.challenge) return send(400, { error: "invalid_grant" });
        const seconds = Math.floor(Date.now() / 1000);
        const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "test-key" })).toString("base64url");
        const payload = Buffer.from(JSON.stringify({
          iss: idpBase,
          aud: "fasttier-test",
          sub: entry.identity.sub,
          email: entry.identity.email,
          email_verified: true,
          nonce: entry.nonce,
          iat: seconds,
          exp: seconds + 300,
        })).toString("base64url");
        const signature = sign("sha256", Buffer.from(`${header}.${payload}`), privateKey).toString("base64url");
        return send(200, { access_token: "test-access-token", token_type: "Bearer", id_token: `${header}.${payload}.${signature}` });
      }
      send(404, { error: "not_found" });
    });
    await new Promise((resolve) => idp.listen(0, "127.0.0.1", resolve));
    idpBase = `http://127.0.0.1:${idp.address().port}`;
    for (const [key, value] of [
      ["oidc_issuer", idpBase],
      ["oidc_client_id", "fasttier-test"],
      ["oidc_client_secret", "test-secret"],
      ["public_url", BASE],
    ]) {
      await ok("PUT", "/admin/settings", { token: state.admin, body: { key, value } });
    }
  });

  after(() => idp?.close());

  /** Runs the authorisation step and returns the callback URL the IdP chose. */
  const begin = async (email, sub, redirect = "/p") => {
    identity = { email, sub };
    const start = await ok("POST", "/auth/oidc/start", { body: { redirect } });
    assert.match(start.url, new RegExp(`^${idpBase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/authorize\\?`));
    const authorize = await fetch(start.url, { redirect: "manual" });
    assert.equal(authorize.status, 302);
    return authorize.headers.get("location");
  };

  const ticketOf = async (callback) => {
    const response = await fetch(callback, { redirect: "manual" });
    assert.equal(response.status, 303, `callback -> ${response.status}`);
    const location = response.headers.get("location");
    const hash = location.includes("#") ? location.slice(location.indexOf("#") + 1) : location;
    const ticket = new URL(hash, "http://ticket.invalid").searchParams.get("ticket");
    assert.ok(ticket, location);
    assert.ok(location.includes("/#/p/oidc?ticket="), location);
    return ticket;
  };

  it("signs in a new user with PKCE and a one-time ticket", async () => {
    const meta = await ok("GET", "/auth/oidc/meta");
    assert.equal(meta.enabled, true);
    const ticket = await ticketOf(await begin("sso@example.com", "sso-1", "/p/networks"));
    const exchanged = await ok("POST", "/auth/oidc/exchange", { body: { ticket } });
    assert.equal(exchanged.user.email, "sso@example.com");
    assert.equal(exchanged.redirect, "/p/networks");
    await ok("GET", "/me", { token: exchanged.token });
    await fails("POST", "/auth/oidc/exchange", { body: { ticket } }, 400, "invalid_ticket");
  });

  it("links an existing account by email and refuses another subject", async () => {
    const bob = await ok("POST", "/auth/login", { body: { identifier: "bob@example.com", password: "battery-staple" } });
    const ticket = await ticketOf(await begin("bob@example.com", "sso-bob"));
    const exchanged = await ok("POST", "/auth/oidc/exchange", { body: { ticket } });
    assert.equal(exchanged.user.id, bob.user.id);
    const conflict = await fetch(await begin("bob@example.com", "sso-other"), { redirect: "manual" });
    assert.equal(conflict.status, 400);
    assert.equal((await conflict.json()).error.code, "oidc_conflict");
  });

  it("rejects unverified addresses and unknown states", async () => {
    identity = { email: "unverified@example.com", sub: "sso-unverified", verified: false };
    const start = await ok("POST", "/auth/oidc/start", { body: {} });
    const authorize = await fetch(start.url, { redirect: "manual" });
    const callback = await fetch(authorize.headers.get("location"), { redirect: "manual" });
    assert.equal(callback.status, 400);
    await fails("GET", "/auth/oidc/callback?code=x&state=unknown", {}, 400, "invalid_state");
    await fails("POST", "/auth/oidc/exchange", { body: { ticket: "nope" } }, 400, "invalid_ticket");
  });
});

describe("SMS delivery", () => {
  const received = [];
  let server;
  let endpoint;

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        received.push({ authorization: request.headers.authorization, body });
        response.writeHead(204).end();
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    endpoint = `http://127.0.0.1:${server.address().port}/sms`;
  });

  after(() => server.close());

  const setting = (key, value) => ok("PUT", "/admin/settings", { token: state.admin, body: { key, value } });
  const invite = (target) => ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "phone", target } }, 201);

  it("validates phone invitations and keeps capture messages in the outbox", async () => {
    await setting("public_url", "https://fasttier.example.com");
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "sms_provider", value: "carrier-pigeon" } }, 400, "invalid_request");
    await fails("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "phone", target: "not-a-phone" } }, 400, "invalid_phone");
    await fails("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "phone", target: "+86 138 0013 8000" } }, 400, "invalid_phone");

    const created = await invite("+8613800138000");
    await fails("GET", "/admin/sms", { token: state.bob }, 403, "forbidden");
    const messages = (await ok("GET", "/admin/sms", { token: state.admin })).messages;
    const message = messages.find((item) => item.to === "+8613800138000");
    assert.ok(message, JSON.stringify(messages.map((item) => item.to)));
    assert.equal(message.provider, "capture");
    assert.ok(message.body.includes(`https://fasttier.example.com/#/p/join/${created.code}`), message.body);
  });

  it("posts the message to a configured gateway", async () => {
    for (const [key, value] of [["sms_provider", "webhook"], ["sms_webhook_url", endpoint], ["sms_webhook_token", "sms-secret"]]) {
      await setting(key, value);
    }
    const created = await invite("+8613900139000");
    assert.equal(received.length, 1);
    assert.equal(received[0].authorization, "Bearer sms-secret");
    const payload = JSON.parse(received[0].body);
    assert.equal(payload.to, "+8613900139000");
    assert.ok(payload.text.includes(created.code), payload.text);

    const messages = (await ok("GET", "/admin/sms", { token: state.admin })).messages;
    const message = messages.find((item) => item.to === "+8613900139000");
    assert.deepEqual([message.provider, message.error], ["webhook", ""]);
  });
});

describe("captcha", () => {
  let server;
  let verifyUrl;

  const setting = (key, value) => ok("PUT", "/admin/settings", { token: state.admin, body: { key, value } });

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        const params = new URLSearchParams(body);
        const success = params.get("secret") === "captcha-secret" && params.get("response") === "good-token";
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ success }));
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    verifyUrl = `http://127.0.0.1:${server.address().port}/siteverify`;
    for (const [key, value] of [
      ["captcha_provider", "turnstile"],
      ["turnstile_site_key", "site-key"],
      ["turnstile_secret", "captcha-secret"],
      ["turnstile_verify_url", verifyUrl],
    ]) {
      await setting(key, value);
    }
  });

  after(async () => {
    await setting("captcha_provider", "off");
    server.close();
  });

  it("requires a token the provider accepts for registration and sign-in", async () => {
    const meta = await ok("GET", "/auth/captcha");
    assert.deepEqual([meta.enabled, meta.site_key], [true, "site-key"]);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "captcha_provider", value: "recaptcha" } }, 400, "invalid_request");
    await fails("POST", "/auth/register", { body: { email: "captcha@example.com", password: "captcha-pass-1" } }, 400, "invalid_captcha");
    await fails("POST", "/auth/register", { body: { email: "captcha@example.com", password: "captcha-pass-1", captcha_token: "forged" } }, 400, "invalid_captcha");
    const created = await ok("POST", "/auth/register", { body: { email: "captcha@example.com", password: "captcha-pass-1", captcha_token: "good-token" } }, 201);
    await fails("POST", "/auth/login", { body: { identifier: "captcha@example.com", password: "captcha-pass-1" } }, 400, "invalid_captcha");
    const signed = await ok("POST", "/auth/login", { body: { identifier: "captcha@example.com", password: "captcha-pass-1", captcha_token: "good-token" } });
    assert.equal(signed.user.id, created.user.id);
  });
});

describe("passkeys (WebAuthn)", () => {
  const host = new URL(BASE).hostname;
  const origin = new URL(BASE).origin;
  const setting = (key, value) => ok("PUT", "/admin/settings", { token: state.admin, body: { key, value } });
  let authenticator;
  let passkeyId;

  const b64u = (data) => Buffer.from(data).toString("base64url");
  const u16 = (value) => { const out = Buffer.alloc(2); out.writeUInt16BE(value); return out; };
  const u32 = (value) => { const out = Buffer.alloc(4); out.writeUInt32BE(value); return out; };
  const cborHead = (major, length) => {
    const head = major << 5;
    if (length < 24) return Buffer.from([head | length]);
    if (length < 256) return Buffer.from([head | 24, length]);
    if (length < 65536) { const out = Buffer.alloc(3); out[0] = head | 25; out.writeUInt16BE(length, 1); return out; }
    const out = Buffer.alloc(5); out[0] = head | 26; out.writeUInt32BE(length, 1); return out;
  };
  /** Minimal CBOR encoder: integers, bytes, text, arrays, maps and plain objects. */
  const cbor = (value) => {
    if (typeof value === "number") return cborHead(value >= 0 ? 0 : 1, value >= 0 ? value : -1 - value);
    if (typeof value === "string") { const bytes = Buffer.from(value); return Buffer.concat([cborHead(3, bytes.length), bytes]); }
    if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
      const bytes = Buffer.from(value);
      return Buffer.concat([cborHead(2, bytes.length), bytes]);
    }
    if (Array.isArray(value)) return Buffer.concat([cborHead(4, value.length), ...value.map(cbor)]);
    if (value instanceof Map) {
      return Buffer.concat([cborHead(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)])]);
    }
    const entries = Object.entries(value);
    return Buffer.concat([cborHead(5, entries.length), ...entries.flatMap(([key, item]) => [cbor(key), cbor(item)])]);
  };

  /** A software authenticator: ES256 credential, `none` attestation, DER signatures. */
  const newAuthenticator = () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = pair.publicKey.export({ format: "jwk" });
    const credentialId = randomBytes(16);
    const cose = cbor(new Map([
      [1, 2], [3, -7], [-1, 1],
      [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")],
    ]));
    const rpIdHash = createHash("sha256").update(host).digest();
    let counter = 0;
    return {
      id: b64u(credentialId),
      get count() { return counter; },
      registration(challenge, clientOrigin = origin, flags = 0x45) {
        const authData = Buffer.concat([
          rpIdHash, Buffer.from([flags]), u32(counter), Buffer.alloc(16), u16(credentialId.length), credentialId, cose,
        ]);
        const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin: clientOrigin, crossOrigin: false }));
        return {
          id: b64u(credentialId),
          client_data_json: b64u(clientDataJSON),
          attestation_object: b64u(cbor({ fmt: "none", attStmt: {}, authData })),
        };
      },
      assertion(challenge, clientOrigin = origin, options = {}) {
        const count = options.counter ?? ++counter;
        counter = Math.max(counter, count);
        const authData = Buffer.concat([rpIdHash, Buffer.from([options.flags ?? 0x05]), u32(count)]);
        const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: clientOrigin, crossOrigin: false }));
        const signature = sign("sha256", Buffer.concat([authData, createHash("sha256").update(clientDataJSON).digest()]), pair.privateKey);
        return {
          id: b64u(credentialId),
          client_data_json: b64u(clientDataJSON),
          authenticator_data: b64u(authData),
          signature: b64u(signature),
        };
      },
    };
  };

  it("refuses to register before a relying party is configured", async () => {
    assert.equal((await ok("GET", "/auth/passkeys/meta")).enabled, false);
    await fails("POST", "/auth/passkeys/options/register", { token: state.bob }, 400, "passkey_unavailable");
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "passkey_origin", value: "not-a-url" } }, 400, "invalid_request");
    for (const [key, value] of [["passkey_rp_id", host], ["passkey_rp_name", "FastTier test"], ["passkey_origin", origin]]) {
      await setting(key, value);
    }
    const meta = await ok("GET", "/auth/passkeys/meta");
    assert.deepEqual([meta.enabled, meta.rp_id, meta.rp_name], [true, host, "FastTier test"]);
    await fails("POST", "/auth/passkeys/options/register", {}, 401);
  });

  it("registers a credential once and rejects replays and duplicates", async () => {
    authenticator = newAuthenticator();
    const first = await ok("POST", "/auth/passkeys/options/register", { token: state.bob });
    assert.equal(first.rp.id, host);
    assert.deepEqual(first.exclude, []);
    const wrongOrigin = authenticator.registration(first.challenge, "https://evil.example");
    await fails("POST", "/auth/passkeys/register", { token: state.bob, body: { challenge_id: first.challenge_id, ...wrongOrigin } }, 400, "invalid_origin");
    await fails("POST", "/auth/passkeys/register", {
      token: state.bob, body: { challenge_id: first.challenge_id, ...authenticator.registration(first.challenge) },
    }, 400, "invalid_challenge");

    const second = await ok("POST", "/auth/passkeys/options/register", { token: state.bob });
    const stored = await ok("POST", "/auth/passkeys/register", {
      token: state.bob,
      body: { challenge_id: second.challenge_id, ...authenticator.registration(second.challenge), name: "Test key" },
    }, 201);
    assert.equal(stored.passkey.name, "Test key");
    assert.equal(stored.passkey.sign_count, 0);
    passkeyId = stored.passkey.id;

    const third = await ok("POST", "/auth/passkeys/options/register", { token: state.bob });
    assert.deepEqual(third.exclude.map((key) => key.id), [authenticator.id]);
    await fails("POST", "/auth/passkeys/register", {
      token: state.bob, body: { challenge_id: third.challenge_id, ...authenticator.registration(third.challenge) },
    }, 409, "credential_taken");
  });

  it("lists credentials per account", async () => {
    const listed = await ok("GET", "/auth/passkeys", { token: state.bob });
    assert.deepEqual(listed.passkeys.map((key) => [key.id, key.name, key.sign_count]), [[passkeyId, "Test key", 0]]);
    assert.deepEqual((await ok("GET", "/auth/passkeys", { token: state.admin })).passkeys, []);
  });

  it("signs in without a password, including a discoverable credential", async () => {
    const options = await ok("POST", "/auth/passkeys/options/authenticate", { body: { identifier: "bob@example.com" } });
    assert.equal(options.rp_id, host);
    assert.deepEqual(options.allow.map((key) => key.id), [authenticator.id]);
    const signed = await ok("POST", "/auth/passkeys/authenticate", {
      body: { challenge_id: options.challenge_id, ...authenticator.assertion(options.challenge) },
    });
    assert.equal(signed.user.id, state.bobId);
    await ok("GET", "/me", { token: signed.token });

    const discoverable = await ok("POST", "/auth/passkeys/options/authenticate", {});
    assert.deepEqual(discoverable.allow, [], "an unknown account reveals no credentials");
    const second = await ok("POST", "/auth/passkeys/authenticate", {
      body: { challenge_id: discoverable.challenge_id, ...authenticator.assertion(discoverable.challenge) },
    });
    assert.equal(second.user.id, state.bobId);
  });

  it("rejects forged signatures, reused challenges and stale counters", async () => {
    const options = await ok("POST", "/auth/passkeys/options/authenticate", { body: { identifier: "bob@example.com" } });
    const assertion = authenticator.assertion(options.challenge);
    const raw = Buffer.from(assertion.signature, "base64url");
    const forged = { ...assertion, signature: b64u(Buffer.concat([raw.subarray(0, 8), Buffer.alloc(Math.max(1, raw.length - 8))])) };
    await fails("POST", "/auth/passkeys/authenticate", { body: { challenge_id: options.challenge_id, ...forged } }, 401, "invalid_assertion");

    const replay = await ok("POST", "/auth/passkeys/options/authenticate", { body: { identifier: "bob@example.com" } });
    const used = authenticator.assertion(replay.challenge);
    await ok("POST", "/auth/passkeys/authenticate", { body: { challenge_id: replay.challenge_id, ...used } });
    await fails("POST", "/auth/passkeys/authenticate", { body: { challenge_id: replay.challenge_id, ...used } }, 400, "invalid_challenge");

    const stale = await ok("POST", "/auth/passkeys/options/authenticate", { body: { identifier: "bob@example.com" } });
    const repeated = authenticator.assertion(stale.challenge, origin, { counter: authenticator.count });
    await fails("POST", "/auth/passkeys/authenticate", { body: { challenge_id: stale.challenge_id, ...repeated } }, 401, "invalid_assertion");
  });

  it("removes a credential and refuses it afterwards", async () => {
    await fails("DELETE", `/auth/passkeys/${passkeyId}`, { token: state.admin }, 404, "passkey_not_found");
    await ok("DELETE", `/auth/passkeys/${passkeyId}`, { token: state.bob });
    assert.deepEqual((await ok("GET", "/auth/passkeys", { token: state.bob })).passkeys, []);
    const options = await ok("POST", "/auth/passkeys/options/authenticate", { body: { identifier: "bob@example.com" } });
    assert.deepEqual(options.allow, []);
    await fails("POST", "/auth/passkeys/authenticate", {
      body: { challenge_id: options.challenge_id, ...authenticator.assertion(options.challenge) },
    }, 401, "invalid_assertion");
  });
});

describe("networks, ACL, routes and DNS", () => {
  it("creates networks and rejects overlapping ranges", async () => {
    const n = await ok("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "office", cidr: "10.144.0.0/24" } }, 201);
    state.net = n.id;
    assert.equal(n.topology, "mesh");
    await fails("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "other", cidr: "10.144.0.128/25" } }, 400, "cidr_overlap");
    await fails("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "office", cidr: "10.145.0.0/24" } }, 409, "name_taken");
    await fails("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "bad", cidr: "nonsense" } }, 400);
    await fails("POST", `/orgs/${state.org}/networks`, { token: state.carol, body: { name: "x", cidr: "10.9.0.0/24" } }, 404);
    const list = await ok("GET", `/orgs/${state.org}/networks`, { token: state.bob });
    assert.equal(list.networks.length, 1);
  });

  it("stores ACL policies and evaluates tests through the shared domain logic", async () => {
    const rules = [
      { id: "ssh", action: "deny", priority: 5, sources: [{ kind: "group", name: "guest" }], destinations: [{ kind: "any" }], ports: [{ from: 22, to: 22 }] },
    ];
    await ok("PUT", `/orgs/${state.org}/networks/${state.net}/acl`, { token: state.bob, body: { default_action: "allow", rules } });
    await fails("PUT", `/orgs/${state.org}/networks/${state.net}/acl`, { token: state.bob, body: { default_action: "allow", rules: [{ nonsense: true }] } }, 400);
    const acl = await ok("GET", `/orgs/${state.org}/networks/${state.net}/acl`, { token: state.bob });
    assert.equal(acl.rules[0].id, "ssh");
    const denied = await ok("POST", `/orgs/${state.org}/networks/${state.net}/acl/test`, {
      token: state.bob,
      body: { subject: { groups: ["guest"] }, target: { ip: "10.144.0.2", port: 22, protocol: "tcp" } },
    });
    assert.deepEqual(denied, { action: "deny", rule_id: "ssh" });
    const allowed = await ok("POST", `/orgs/${state.org}/networks/${state.net}/acl/test`, {
      token: state.bob,
      body: { subject: { groups: ["staff"] }, target: { ip: "10.144.0.2", port: 22, protocol: "tcp" } },
    });
    assert.deepEqual(allowed, { action: "allow", rule_id: null });
  });

  it("manages DNS records", async () => {
    const created = await ok("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "nas", type: "a", value: "10.144.0.9" } }, 201);
    await fails("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "nas", type: "A", value: "10.144.0.9" } }, 409, "record_exists");
    await fails("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "bad", type: "A", value: "not-an-ip" } }, 400);
    await fails("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "x", type: "PTR", value: "a" } }, 400, "invalid_dns_type");
    const list = await ok("GET", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob });
    assert.deepEqual(list.records.map((r) => [r.name, r.type, r.value]), [["nas", "A", "10.144.0.9"]]);
    await ok("DELETE", `/orgs/${state.org}/networks/${state.net}/dns/${created.id}`, { token: state.bob });
  });
});

describe("nodes: join keys, map, routes", () => {
  it("enrolls nodes with a join key and assigns sequential addresses", async () => {
    const key = await ok("POST", `/orgs/${state.org}/join-keys`, { token: state.bob, body: { label: "dc", network_ids: [state.net], max_uses: 2 } }, 201);
    state.joinKey = key.key;
    const a = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key.key, name: "node-a", public_key: "PUB-A", os: "linux" } }, 201);
    const b = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key.key, name: "node-b" } }, 201);
    assert.equal(a.status, "active");
    state.nodeA = a;
    state.nodeB = b;
    await fails("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key.key, name: "node-c" } }, 401, "join_key_exhausted");
    await fails("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: "ftk_wrong", name: "x" } }, 401, "invalid_join_key");

    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(map.kind, "node");
    assert.equal(map.networks.length, 1);
    assert.equal(map.networks[0].ip, "10.144.0.1");
    assert.ok(map.networks[0].network_name.startsWith("ft-"));
    assert.deepEqual(map.networks[0].peers.map((p) => [p.name, p.ip]), [["node-b", "10.144.0.2"]]);
    state.revision = map.revision;
  });

  it("grants scoped, revocable node visibility through organisation member groups", async () => {
    const path = `/orgs/${state.org}/member-groups`;
    const nodes = `/orgs/${state.org}/nodes`;
    const reader = await ok('POST','/auth/login',{body:{identifier:'dave',password:'dave-password-1'}});
    const token = state.admin;
    const member = {token:reader.token};
    await fails('POST',path,{token:state.bob,body:{name:'Support'}},403,'forbidden');
    await fails('POST',path,{...member,body:{name:'Support'}},403,'forbidden');
    const group = await ok('POST',path,{token,body:{name:'Support'}},201);
    const link = `${path}/${group.id}`;
    const visible = async () => (await ok('GET',nodes,member)).nodes.map(n => n.id);
    await fails('GET',path,member,403,'forbidden');
    await fails('PUT',`${link}/members/${reader.user.id}`,member,403,'forbidden');
    await fails('PUT',`${link}/devices/missing`,{token},404,'target_not_found');
    await fails('GET',path,{token:state.carol},404,'org_not_found');
    assert.ok(!(await visible()).includes(state.nodeA.device_id));
    await ok('PUT',`${link}/members/${reader.user.id}`,{token});
    await ok('PUT',`${link}/devices/${state.nodeA.device_id}`,{token});
    assert.ok((await visible()).includes(state.nodeA.device_id));
    assert.ok(!(await visible()).includes(state.nodeB.device_id));
    await fails('PATCH',`${nodes}/${state.nodeA.device_id}`,{...member,body:{name:'changed'}},403,'forbidden');
    await ok('DELETE',link,{token});
    assert.ok(!(await visible()).includes(state.nodeA.device_id));
  });

  it("registers LAN inventory with organisation and gateway scope", async () => {
    const path = `/orgs/${state.org}/lan-assets`;
    const body = { name: "Printer", address: "192.168.88.10", network_id: state.net, gateway_id: state.nodeA.device_id, mac: "02:AA:BB:CC:00:01" };
    const token = state.bob;
    await fails("POST", path, { token, body: { ...body, gateway_id: "missing" } }, 400, "invalid_gateway");
    await fails("POST", path, { token, body: { ...body, address: "bad" } }, 400, "invalid_address");
    await fails("POST", path, { token, body: { ...body, mac: "bad" } }, 400, "invalid_mac");
    await fails("GET", path, { token: state.carol }, 404, "org_not_found");
    await fails("POST", path, { token: state.carol, body }, 404, "org_not_found");
    const reader = await ok("POST", "/auth/login", { body: { identifier: "dave", password: "dave-password-1" } });
    await fails("POST", path, { token: reader.token, body }, 403, "forbidden");
    const asset = await ok("POST", path, { token, body }, 201);
    assert.equal(asset.mac, "02:aa:bb:cc:00:01");
    assert.deepEqual((await ok("GET", path, { token })).assets, [asset]);
    await fails("POST", path, { token, body }, 409, "address_taken");
    assert.deepEqual((await ok("GET", path, { token: reader.token })).assets, [asset]);
    await fails("DELETE", `${path}/${asset.id}`, { token: reader.token }, 403, "forbidden");
    await fails("DELETE", `${path}/${asset.id}`, { token: state.carol }, 404, "org_not_found");
    await ok("DELETE", `${path}/${asset.id}`, { token });
    assert.deepEqual((await ok("GET", path, { token })).assets, []);
  });

  it("returns changed=false when the revision is current and bumps on change", async () => {
    const same = await ok("GET", `/control/v2/map?since=${state.revision}`, { token: state.nodeA.device_token });
    assert.deepEqual(same, { changed: false, revision: state.revision });
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "git", type: "A", value: "10.144.0.2" } }, 201);
    const next = await ok("GET", `/control/v2/map?since=${state.revision}`, { token: state.nodeA.device_token });
    assert.equal(next.changed, true);
    assert.ok(next.revision > state.revision);
    assert.deepEqual(next.networks[0].dns.map((d) => d.name), ["git"]);
    state.revision = next.revision;
  });

  it("long-poll returns immediately on change and unchanged after the wait window", async () => {
    const t0 = Date.now();
    const idle = await ok("GET", `/control/v2/map?since=${state.revision}&wait=1`, { token: state.nodeA.device_token });
    assert.deepEqual(idle, { changed: false, revision: state.revision });
    assert.ok(Date.now() - t0 >= 900, "held for the wait window");

    const pending = call("GET", `/control/v2/map?since=${state.revision}&wait=15`, { token: state.nodeA.device_token });
    await new Promise((r) => setTimeout(r, 600));
    const started = Date.now();
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "wiki", type: "A", value: "10.144.0.2" } }, 201);
    const woken = await pending;
    assert.equal(woken.status, 200);
    assert.equal(woken.data.changed, true);
    assert.ok(Date.now() - started < 5000, "woke up promptly");
    assert.ok(woken.data.networks[0].dns.some((d) => d.name === "wiki"));
    state.revision = woken.data.revision;
  });

  it("streams revision changes over server-sent events", async () => {
    const controller = new AbortController();
    const response = await fetch(`${P}/control/v2/events`, {
      headers: { authorization: `Bearer ${state.nodeA.device_token}` },
      signal: controller.signal,
    });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type") ?? "", /text\/event-stream/);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    const next = async (name) => {
      for (;;) {
        const match = buffer.match(/event: ?(\w+)\r?\ndata: ?(.*)\r?\n\r?\n/);
        if (match) {
          buffer = buffer.slice(match.index + match[0].length);
          if (match[1] === name) return JSON.parse(match[2]);
          continue;
        }
        const chunk = await reader.read();
        assert.ok(!chunk.done, `stream ended before "${name}"`);
        buffer += decoder.decode(chunk.value, { stream: true });
      }
    };
    const hello = await next("hello");
    assert.equal(hello.revision, state.revision);
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/dns`, { token: state.bob, body: { name: "sse", type: "A", value: "10.144.0.2" } }, 201);
    const changed = await Promise.race([next("revision"), new Promise((_, reject) => setTimeout(() => reject(new Error("no revision event")), 8000))]);
    assert.ok(changed.revision > state.revision);
    state.revision = changed.revision;
    controller.abort();
    await fails("GET", "/control/v2/events", {}, 401);
  });

  it("rejects unknown device tokens", async () => {
    await fails("GET", "/control/v2/map", { token: "ftd_bogus" }, 401);
    await fails("GET", "/control/v2/map", {}, 401);
  });

  for (const kind of ["subnet", "static"]) it(`requires ${kind} gateways to belong to the network`, async () => {
    const network = await ok("POST", `/orgs/${state.org}/networks`, {
      token: state.bob, body: { name: "Route membership", cidr: "10.218.40.0/24" },
    }, 201);
    const base = `/orgs/${state.org}/networks/${network.id}`;
    await fails("POST", `${base}/routes`, {
      token: state.bob,
      body: { kind, cidr: "192.168.52.0/24", via_node_id: state.nodeA.device_id, approved: true },
    }, 400, "node_not_in_network");
    for (const node of [state.nodeA, state.nodeB]) {
      await ok("POST", `/orgs/${state.org}/nodes/${node.device_id}/networks`, {
        token: state.bob, body: { network_id: network.id },
      }, 201);
    }
    const route = await ok("POST", `${base}/routes`, {
      token: state.bob, body: { kind, cidr: "192.168.52.0/24", via_node_id: state.nodeA.device_id, approved: true },
    }, 201);
    const received = async () => (await ok("GET", "/control/v2/map", { token: state.nodeB.device_token }))
      .networks.find((entry) => entry.id === network.id).routes;
    assert.equal((await received()).length, 1);
    const routePath = `${base}/routes/${route.id}`;
    await fails("PATCH", routePath, { token: state.bob, body: { enabled: "false" } }, 400, "invalid_request");
    await ok("PATCH", routePath, { token: state.bob, body: { enabled: false } });
    assert.deepEqual(await received(), []);
    await ok("PATCH", routePath, { token: state.bob, body: { enabled: true } });
    assert.equal((await received()).length, 1);
    await ok("DELETE", `/control/v2/networks/${network.id}/leave`, { token: state.nodeA.device_token });
    assert.deepEqual(await received(), []);
    await fails("POST", `${base}/routes/${route.id}/approve`, { token: state.bob }, 400, "node_not_in_network");
    await ok("DELETE", base, { token: state.bob });
  });

  it("requires approval before advertised subnets reach the map", async () => {
    const route = await ok("POST", `/orgs/${state.org}/networks/${state.net}/routes`, {
      token: state.bob,
      body: { cidr: "192.168.50.0/24", via_node_id: state.nodeA.device_id, backup_node_id: state.nodeB.device_id },
    }, 201);
    await fails("POST", `/orgs/${state.org}/networks/${state.net}/routes`, { token: state.bob, body: { cidr: "10.144.0.0/25", via_node_id: state.nodeA.device_id } }, 400, "route_overlaps_network");
    const before = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(before.networks[0].routes, []);
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/routes/${route.id}/approve`, { token: state.bob });
    const after = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(after.networks[0].routes.map((r) => [r.cidr, r.via_node_id]), [["192.168.50.0/24", state.nodeA.device_id]]);
  });

  it("remaps an overlapping subnet onto a translated range", async () => {
    const base = `/orgs/${state.org}/networks/${state.net}/routes`;
    await fails("POST", base, { token: state.bob, body: { cidr: "192.168.60.0/24", mapped_cidr: "10.201.60.0/25", via_node_id: state.nodeA.device_id } }, 400, "invalid_mapped_cidr");
    await fails("POST", base, { token: state.bob, body: { cidr: "192.168.60.0/24", mapped_cidr: "10.144.0.0/24", via_node_id: state.nodeA.device_id } }, 400, "mapped_cidr_overlaps");
    await fails("POST", base, { token: state.bob, body: { kind: "exit", mapped_cidr: "10.201.60.0/24", via_node_id: state.nodeA.device_id } }, 400, "invalid_mapped_cidr");

    const route = await ok("POST", base, { token: state.bob, body: { cidr: "192.168.60.5/24", mapped_cidr: "10.201.60.5/24", via_node_id: state.nodeA.device_id } }, 201);
    assert.equal(route.mapped_cidr, "10.201.60.0/24", "host bits in the mapped range are cleared");
    await ok("PATCH", `${base}/${route.id}`, { token: state.bob, body: { enabled: false } });
    await fails("POST", base, { token: state.bob, body: { cidr: "192.168.61.0/24", mapped_cidr: "10.201.60.0/24", via_node_id: state.nodeA.device_id } }, 400, "mapped_cidr_overlaps");
    await ok("PATCH", `${base}/${route.id}`, { token: state.bob, body: { enabled: true } });

    const listed = (await ok("GET", base, { token: state.bob })).routes.find((row) => row.id === route.id);
    assert.deepEqual([listed.cidr, listed.mapped_cidr], ["192.168.60.5/24", "10.201.60.0/24"]);

    const before = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.equal(before.networks[0].routes.some((row) => row.cidr === "192.168.60.5/24"), false, "a pending route stays out of the map");
    await ok("POST", `${base}/${route.id}/approve`, { token: state.bob });
    const after = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    const desired = after.networks[0].routes.find((row) => row.id === route.id);
    assert.equal(desired?.mapped_cidr, "10.201.60.0/24");
    const receipt = (node, generation, status) => ok("POST", "/control/v2/report", { token: node.device_token, body: { route_receipts: [{ id: route.id, generation, status }] } });
    const current = async () => (await ok("GET", base, { token: state.bob })).routes.find(row => row.id === route.id);
    await receipt(state.nodeB, desired.generation, "applied");
    assert.equal((await current()).receipt_status, null);
    await receipt(state.nodeA, desired.generation, "failed");
    assert.equal((await current()).receipt_status, "failed");
    await receipt(state.nodeA, desired.generation, "applied");
    assert.equal((await current()).receipt_status, "applied");
    await ok("PATCH", `${base}/${route.id}`, { token: state.bob, body: { enabled: false } });
    await ok("PATCH", `${base}/${route.id}`, { token: state.bob, body: { enabled: true } });
    await receipt(state.nodeA, desired.generation, "failed");
    const stale = await current();
    assert.equal(stale.receipt_generation, desired.generation);
    assert.ok(stale.generation > stale.receipt_generation);
    assert.equal(stale.receipt_status, "applied");
  });

  it("accepts reports and marks the node online", async () => {
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { load: 0.1, public_addrs: ["udp://203.0.113.5:11010"], version: "2.7.1" } });
    await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body: { load: 0.7, public_addrs: ["udp://203.0.113.6:11010"] } });
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    assert.ok(nodes.nodes.every((n) => n.online));
    assert.deepEqual(nodes.nodes.find((n) => n.name === "node-a").public_addrs, ["udp://203.0.113.5:11010"]);
  });
});

describe("terminals", () => {
  it("enrolls via user login, joins networks and is scheduled to the least loaded online node", async () => {
    await fails("POST", "/control/v2/enroll", { body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "erin", password: "x" } }, 401, "invalid_credentials");
    await fails("POST", "/control/v2/enroll", { body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "carol", password: "carol-password" } }, 403, "not_a_member");
    const t = await ok("POST", "/control/v2/enroll", {
      body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "bob", password: "battery-staple", name: "bob-phone", public_key: "WG-BOB" },
    }, 201);
    state.terminal = t;
    const map = await ok("GET", "/control/v2/map", { token: t.device_token });
    assert.equal(map.kind, "terminal");
    assert.equal(map.node.id, state.nodeA.device_id, "node-a has the lower load");
    assert.equal(map.networks[0].ip, "10.144.0.3");
    const nodeMap = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(nodeMap.networks[0].terminals.map((x) => [x.name, x.public_key, x.ip]), [["bob-phone", "WG-BOB", "10.144.0.3"]]);
    const other = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(other.networks[0].terminals, []);
  });

  it("withholds terminal credentials and removes peers while their membership is suspended", async () => {
    const member = `/orgs/${state.org}/members/${state.bobId}`;
    await ok("PATCH", member, { token: state.admin, body: { status: "suspended" } });
    for (const path of ["wg-config", "vless-config"]) {
      await fails("POST", `/control/v2/${path}`, { token: state.terminal.device_token }, 401);
    }
    await fails("POST", "/control/v2/enroll", { body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "bob", password: "battery-staple" } }, 403, "not_a_member");
    const nodeMap = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(nodeMap.networks[0].terminals, []);
    await ok("PATCH", member, { token: state.admin, body: { status: "active" } });
    await ok("GET", "/control/v2/map", { token: state.terminal.device_token });
  });

  it("enforces the per-user terminal quota", async () => {
    await ok("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { max_terminals_per_user: 1 } });
    await fails("POST", "/control/v2/enroll", {
      body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "bob", password: "battery-staple", name: "bob-laptop" },
    }, 403, "terminal_quota_exceeded");
  });

  it("lets owners list their terminals and admins disable them", async () => {
    const mine = await ok("GET", `/orgs/${state.org}/terminals`, { token: state.bob });
    assert.equal(mine.terminals.length, 1);
    await ok("PATCH", `/orgs/${state.org}/terminals/${state.terminal.device_id}`, { token: state.bob, body: { status: "disabled" } });
    await fails("GET", "/control/v2/map", { token: state.terminal.device_token }, 403, "device_disabled");
  });
});

describe("wireguard terminals", () => {
  const ALICE_PUBLIC = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
  const keyLine = (config, name) => config.split("\n").find((l) => l.startsWith(`${name} = `))?.slice(name.length + 3);

  it("only lets terminals ask the server to generate a key", async () => {
    const login = { method: "user_login", org_id: state.org, identifier: "bob", password: "battery-staple" };
    await fails("POST", "/control/v2/enroll", { body: { kind: "node", ...login, generate_key: true } }, 400, "generate_key_terminals_only");
    await fails("POST", "/control/v2/enroll", { body: { kind: "terminal", ...login, generate_key: true, public_key: "WG-BOB" } }, 400, "invalid_request");
  });

  it("generates a keypair and a ready-to-use client config", async () => {
    await ok("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { max_terminals_per_user: 3 } });
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { load: 0.9, public_key: ALICE_PUBLIC, wg_port: 51999, public_addrs: ["udp://203.0.113.5:11010"] } });
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    assert.equal(nodes.nodes.find((n) => n.name === "node-a").wg_port, 51999);

    const t = await ok("POST", "/control/v2/enroll", {
      body: { kind: "terminal", method: "user_login", org_id: state.org, identifier: "bob", password: "battery-staple", name: "bob-wg", generate_key: true },
    }, 201);
    state.wg = t;
    assert.match(t.wg_private_key, /^[A-Za-z0-9+/]{43}=$/);
    const config = t.wg_config;
    assert.ok(config.startsWith("[Interface]\n"), config);
    assert.equal(keyLine(config, "PrivateKey"), t.wg_private_key);
    assert.match(keyLine(config, "Address"), /^10\.144\.0\.\d+\/32$/);
    assert.equal(keyLine(config, "PublicKey"), ALICE_PUBLIC);
    assert.equal(keyLine(config, "Endpoint"), "203.0.113.5:51999");
    assert.equal(keyLine(config, "PersistentKeepalive"), "25");
    const allowedIps = keyLine(config, "AllowedIPs").split(", ");
    assert.ok(allowedIps.includes("192.168.50.0/24"));
    assert.ok(allowedIps.includes("10.201.60.0/24"));
    assert.ok(!allowedIps.some((cidr) => cidr.startsWith("192.168.60.")), "mapped routes install only their translated range");

    const map = await ok("GET", "/control/v2/map", { token: t.device_token });
    assert.equal(map.node.wg_port, 51999);
    const nodeMap = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const mine = nodeMap.networks[0].terminals.find((x) => x.name === "bob-wg");
    assert.match(mine.public_key, /^[A-Za-z0-9+/]{43}=$/);
  });

  it("re-renders the config for the matching private key only", async () => {
    const again = await ok("POST", "/control/v2/wg-config", { token: state.wg.device_token, body: { private_key: state.wg.wg_private_key } });
    assert.equal(again.config, state.wg.wg_config);
    await fails("POST", "/control/v2/wg-config", { token: state.wg.device_token, body: { private_key: "d0DFdQbiNCTe9ioMNx88ozOr6LBJ0F8vkQ/+iRFw4Vg=" } }, 400, "key_mismatch");
    await fails("POST", "/control/v2/wg-config", { token: state.nodeA.device_token, body: { private_key: state.wg.wg_private_key } }, 403, "terminals_only");
    await fails("POST", "/control/v2/wg-config", { body: { private_key: state.wg.wg_private_key } }, 401);
  });

  it("rechecks the assigned gateway's terminal policy and network membership", async () => {
    const node = `/orgs/${state.org}/nodes/${state.nodeA.device_id}`;
    const request = { token: state.wg.device_token, body: { private_key: state.wg.wg_private_key } };
    const config = () => ok("POST", "/control/v2/wg-config", request);
    const unavailable = () => fails("POST", "/control/v2/wg-config", request, 409, "no_node_available");
    await ok("PATCH", node, { token: state.admin, body: { allow_terminal: false } });
    try {
      await unavailable(); // node B is online and a member, but has no key
    } finally {
      await ok("PATCH", node, { token: state.admin, body: { allow_terminal: true } });
    }
    assert.equal(keyLine((await config()).config, "PublicKey"), ALICE_PUBLIC);
    await ok("DELETE", `/control/v2/networks/${state.net}/leave`, { token: state.nodeA.device_token });
    try {
      await unavailable();
    } finally {
      await ok("POST", `/control/v2/networks/${state.net}/join`, { token: state.nodeA.device_token, body: { ip: "10.144.0.1" } }, 201);
    }
    assert.equal(keyLine((await config()).config, "PublicKey"), ALICE_PUBLIC);
  });

  it("follows the node when its WireGuard port changes", async () => {
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { wg_port: 52000 } });
    const again = await ok("POST", "/control/v2/wg-config", { token: state.wg.device_token, body: { private_key: state.wg.wg_private_key } });
    assert.equal(keyLine(again.config, "Endpoint"), "203.0.113.5:52000");
  });

  it("lets an administrator set the WireGuard port and rejects bad ports", async () => {
    await fails("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { wg_port: 0 } }, 400);
    await fails("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { wg_port: 70000 } }, 400);
    const node = await ok("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { wg_port: 52100 } });
    assert.equal(node.wg_port, 52100);
    const again = await ok("POST", "/control/v2/wg-config", { token: state.wg.device_token, body: { private_key: state.wg.wg_private_key } });
    assert.equal(keyLine(again.config, "Endpoint"), "203.0.113.5:52100");
  });
});

describe("vless terminals", () => {
  // Independent reference implementation of the UUID v5 both backends must produce.
  const uuidV5 = (name) => {
    const namespace = Buffer.from("6ba7b8129dad11d180b400c04fd430c8", "hex");
    const digest = createHash("sha1").update(Buffer.concat([namespace, Buffer.from(name)])).digest();
    const bytes = Buffer.from(digest.subarray(0, 16));
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString("hex");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  };
  const credential = () => uuidV5(`fasttier:vless:${state.wg.device_id}`);

  it("publishes the portal and its credentials to the serving node", async () => {
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { vless_port: 12100 } });
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    assert.equal(nodes.nodes.find((n) => n.id === state.nodeA.device_id).vless_port, 12100);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const office = map.networks.find((n) => n.name === "office");
    assert.equal(office.vless.port, 12100);
    assert.ok(office.vless.uuids.includes(credential()), "the node is told which terminals may use the portal");
    assert.equal(new Set(office.vless.uuids).size, office.vless.uuids.length, "each terminal appears once");
  });

  it("hands the terminal a link matching the node's portal", async () => {
    const config = await ok("POST", "/control/v2/vless-config", { token: state.wg.device_token });
    assert.equal(config.uuid, credential());
    const office = config.links.find((entry) => entry.network === "office");
    assert.deepEqual([office.host, office.port], ["203.0.113.5", 12100]);
    assert.equal(office.uri, `vless://${credential()}@203.0.113.5:12100?encryption=none&type=tcp#office`);
    await fails("POST", "/control/v2/vless-config", { token: state.nodeA.device_token }, 403, "terminals_only");
    await fails("POST", "/control/v2/vless-config", {}, 401);
  });

  it("orders portal ports by network name", async () => {
    const extra = await ok("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "zulu", cidr: "10.144.9.0/24" } }, 201);
    try {
      await ok("POST", `/control/v2/networks/${extra.id}/join`, { token: state.nodeA.device_token, body: {} }, 201);
      const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
      const ports = Object.fromEntries(map.networks.map((n) => [n.name, n.vless?.port]));
      assert.equal(ports.office, 12100);
      assert.equal(ports.zulu, 12101);
    } finally {
      await ok("DELETE", `/control/v2/networks/${extra.id}/leave`, { token: state.nodeA.device_token });
      await ok("DELETE", `/orgs/${state.org}/networks/${extra.id}`, { token: state.bob });
    }
  });

  it("follows an administrator's port and shuts the portal down when cleared", async () => {
    await fails("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { vless_port: 0 } }, 400);
    await fails("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { vless_port: 70000 } }, 400);
    const node = await ok("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { vless_port: 12200 } });
    assert.equal(node.vless_port, 12200);
    const moved = await ok("POST", "/control/v2/vless-config", { token: state.wg.device_token });
    assert.equal(moved.links.find((entry) => entry.network === "office").port, 12200);
    const cleared = await ok("PATCH", `/orgs/${state.org}/nodes/${state.nodeA.device_id}`, { token: state.admin, body: { vless_port: null } });
    assert.equal(cleared.vless_port, null);
    await fails("POST", "/control/v2/vless-config", { token: state.wg.device_token }, 409, "no_node_available");
  });
});

describe("browser ssh", () => {
  const enc = (text) => Buffer.from(text).toString("base64");
  const base = () => `/orgs/${state.org}/ssh-sessions`;

  it("rejects malformed sessions and non-nodes", async () => {
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: {} });
    await fails("POST", base(), { token: state.bob, body: { device_id: state.nodeA.device_id, target: "-oProxyCommand=x" } }, 400, "invalid_target");
    await fails("POST", base(), { token: state.bob, body: { device_id: state.nodeA.device_id, target: "root@host:0" } }, 400, "invalid_target");
    await fails("POST", base(), { token: state.bob, body: { device_id: "nope", target: "root@host" } }, 404, "node_not_found");
    await fails("POST", base(), { token: state.carol, body: { device_id: state.nodeA.device_id, target: "root@host" } }, 404, "org_not_found");
    await fails("POST", base(), { token: state.nodeA.device_token, body: { device_id: state.nodeA.device_id, target: "root@host" } }, 401);
    await fails("GET", base(), {}, 401);
  });

  it("binds member SSH sessions to the grantee and closes them on last-grant revocation", async () => {
    const reader = await ok('POST', '/auth/login', { body: { identifier: 'dave', password: 'dave-password-1' } });
    const member = { token: reader.token };
    const manager = { token: state.admin };
    const node = { token: state.nodeA.device_token };
    const device_id = state.nodeA.device_id;
    const body = { mode: 'member_local', device_id };
    const groups = `/orgs/${state.org}/member-groups`;
    const start = () => ok('POST', base(), { ...member, body }, 201);
    const group = await ok('POST', groups, { ...manager, body: { name: 'Local SSH operators' } }, 201);
    const binding = `${groups}/${group.id}`;
    await ok('PUT', `${binding}/members/${reader.user.id}`, manager);
    await ok('PUT', `${binding}/devices/${device_id}`, manager);
    await fails('POST', base(), { ...member, body }, 403);
    await ok('PUT', `${binding}/local-ssh/${device_id}`, manager);
    await fails('POST', base(), { ...member, body }, 409, 'local_ssh_unavailable');
    await ok('POST', '/control/v2/report', { ...node, body: { local_ssh_ready: true } });
    await fails('POST', base(), { ...member, body: { ...body, target: 'other-host' } }, 400);
    await fails('POST', base(), { ...member, body: { ...body, device_id: state.nodeB.device_id } }, 403);
    const active = await start();
    const queued = await start();
    assert.equal(active.user_id, reader.user.id);
    assert.equal(active.device_id, device_id);
    assert.equal(active.mode, 'member_local');
    assert.ok(!(await ok('GET', '/control/v2/map', node)).ssh.some(s => s.id === active.id));
    const work = (await ok('GET', '/control/v2/map?local_ssh_ready=true', node)).ssh.find(s => s.id === active.id);
    assert.equal(work?.mode, 'member_local');
    assert.equal(work.target, undefined);
    const ctl = `/control/v2/ssh-sessions/${active.id}`;
    await fails('POST', `${ctl}/output`, { ...node, body: { data: enc('early') } }, 409);
    await ok('GET', `${ctl}/input`, node);
    await ok('POST', `${ctl}/output`, { ...node, body: { data: enc('hello') } });
    await ok('POST', `${base()}/${active.id}/input`, { ...member, body: { data: enc('hello') } });
    assert.equal((await ok('GET', `${ctl}/input`, node)).input.length, 1);
    await ok('DELETE', `${binding}/local-ssh/${device_id}`, manager);
    for (const s of [active, queued]) {
      assert.deepEqual(await ok('GET', `/control/v2/ssh-sessions/${s.id}/input`, node), { status: 'closed', input: [] });
      await fails('GET', `${base()}/${s.id}`, member, 404);
    }
    await ok('PUT', `${binding}/local-ssh/${device_id}`, manager);
    assert.ok(!(await ok('GET', '/control/v2/map?local_ssh_ready=true', node)).ssh.some(s => [active.id, queued.id].includes(s.id)));
    await ok('DELETE', binding, manager);
    await ok('POST', '/control/v2/report', { ...node, body: { local_ssh_ready: false } });
  });

  it("queues a session for one node and lists it", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: { device_id: state.nodeA.device_id, target: "root@10.126.0.5:2222", title: "Patch host" } }, 201);
    state.ssh = created;
    assert.equal(created.status, "pending");
    assert.equal(created.device_name, "node-a");
    assert.equal(created.title, "Patch host");
    assert.equal(created.user, "bob");
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(map.ssh.map((s) => [s.id, s.target, s.title]), [[created.id, "root@10.126.0.5:2222", "Patch host"]]);
    const other = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(other.ssh, []);
    const list = await ok("GET", base(), { token: state.bob });
    assert.equal(list.sessions.find((s) => s.id === created.id).status, "pending");
  });

  it("records output, relays input and honours cursors", async () => {
    const id = state.ssh.id;
    const posted = await ok("POST", `/control/v2/ssh-sessions/${id}/output`, { token: state.nodeA.device_token, body: { data: enc("Welcome to node-a\n") } });
    assert.equal(posted.status, "open");
    assert.equal(posted.seq, 1);
    await fails("POST", `/control/v2/ssh-sessions/${id}/output`, { token: state.terminal.device_token, body: { data: enc("x") } }, 403, "nodes_only");
    const detail = await ok("GET", `${base()}/${id}`, { token: state.bob });
    assert.equal(detail.session.status, "open");
    assert.deepEqual(detail.output, [{ seq: 1, data: enc("Welcome to node-a\n") }]);
    assert.deepEqual(detail.input, []);
    await ok("POST", `${base()}/${id}/input`, { token: state.bob, body: { data: enc("uptime\n") } });
    const after = await ok("GET", `${base()}/${id}?after_output=1&after_input=0`, { token: state.bob });
    assert.deepEqual(after.output, []);
    assert.deepEqual(after.input, [{ seq: 1, data: enc("uptime\n") }]);
    const polled = await ok("GET", `/control/v2/ssh-sessions/${id}/input?after=0`, { token: state.nodeA.device_token });
    assert.deepEqual(polled.input, [{ seq: 1, data: enc("uptime\n") }]);
    assert.equal(polled.status, "open");
    const drained = await ok("GET", `/control/v2/ssh-sessions/${id}/input?after=1`, { token: state.nodeA.device_token });
    assert.deepEqual(drained.input, []);
    await fails("POST", `${base()}/${id}/input`, { token: state.bob, body: {} }, 400, "empty_chunk");
  });

  it("closes with an exit code and refuses further traffic", async () => {
    const id = state.ssh.id;
    const done = await ok("POST", `/control/v2/ssh-sessions/${id}/output`, { token: state.nodeA.device_token, body: { data: enc("bye\n"), final: true, exit_code: 0 } });
    assert.equal(done.status, "closed");
    assert.deepEqual(await ok("GET", `/control/v2/ssh-sessions/${id}/input?after=0`, { token: state.nodeA.device_token }), { status: "closed", input: [] });
    const detail = await ok("GET", `${base()}/${id}`, { token: state.bob });
    assert.equal(detail.session.exit_code, 0);
    assert.ok(detail.session.closed_at > 0);
    assert.equal(detail.output.length, 2);
    await fails("POST", `${base()}/${id}/input`, { token: state.bob, body: { data: enc("x") } }, 409, "session_not_open");
    await fails("POST", `/control/v2/ssh-sessions/${id}/output`, { token: state.nodeA.device_token, body: { data: enc("x") } }, 409, "session_closed");
    const closed = await ok("POST", `${base()}/${id}/close`, { token: state.bob });
    assert.equal(closed.status, "closed");
  });

  it("caps chunk sizes and deletes recordings", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: { device_id: state.nodeA.device_id, target: "root@10.126.0.5" } }, 201);
    const huge = Buffer.alloc(20 * 1024, 0x61).toString("base64");
    await fails("POST", `/control/v2/ssh-sessions/${created.id}/output`, { token: state.nodeA.device_token, body: { data: huge } }, 400, "chunk_too_large");
    await ok("DELETE", `${base()}/${created.id}`, { token: state.bob });
    await fails("GET", `${base()}/${created.id}`, { token: state.bob }, 404, "session_not_found");
  });
});

describe("remote upgrade", () => {
  const base = () => `/orgs/${state.org}/nodes/${state.nodeA.device_id}/upgrade`;
  const binary = { version: "3.1.0", url: "https://downloads.example.com/easytier-3.1.0.exe", sha256: "a".repeat(64) };
  const seen = async () => (await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob })).nodes.find((n) => n.id === state.nodeA.device_id);

  it("rejects a malformed queue request", async () => {
    await fails("PUT", base(), { token: state.bob, body: { ...binary, url: "ftp://downloads.example.com/app.exe" } }, 400, "invalid_download_url");
    await fails("PUT", base(), { token: state.bob, body: { ...binary, sha256: "abc123" } }, 400, "invalid_sha256");
    await fails("PUT", base(), { token: state.bob, body: { ...binary, version: "3.1 0" } }, 400, "invalid_version");
    await fails("PUT", base(), { token: state.bob, body: { url: binary.url, sha256: binary.sha256 } }, 400);
    await fails("PUT", base(), { token: state.carol, body: binary }, 404);
    await fails("PUT", `/orgs/${state.org}/nodes/nope/upgrade`, { token: state.bob, body: binary }, 404, "node_not_found");
    await fails("DELETE", base(), { token: state.bob }, 404, "upgrade_not_found");
  });

  it("queues a build for one node and delivers it on the map", async () => {
    const queued = await ok("PUT", base(), { token: state.bob, body: binary });
    assert.equal(queued.upgrade.version, binary.version);
    assert.equal(queued.upgrade.url, binary.url);
    assert.equal(queued.upgrade.sha256, binary.sha256);
    assert.equal(queued.upgrade.status, "pending");
    assert.ok(queued.upgrade.requested_at > 0);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(map.upgrade, { version: binary.version, url: binary.url, sha256: binary.sha256 });
    const other = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.equal(other.upgrade, null);
    if (state.wg) {
      const terminal = await ok("GET", "/control/v2/map", { token: state.wg.device_token });
      assert.equal(terminal.upgrade, null);
    }
  });

  it("accepts a report only for the queued build", async () => {
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { upgrade: { version: "0.0.1", status: "downloaded" } } });
    assert.equal((await seen()).upgrade.status, "pending");
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { upgrade: { version: binary.version, status: "downloaded", detail: "staged at /opt/easytier/next" } } });
    const node = await seen();
    assert.equal(node.upgrade.status, "downloaded");
    assert.equal(node.upgrade.detail, "staged at /opt/easytier/next");
    assert.ok(node.upgrade.reported_at > 0);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(map.upgrade, null, "a reported build is not staged twice");
  });

  it("records a failed download without replacing the running binary", async () => {
    await ok("PUT", base(), { token: state.bob, body: { ...binary, version: "3.2.0" } });
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { upgrade: { version: "3.2.0", status: "failed", detail: "sha256 mismatch" } } });
    const node = await seen();
    assert.equal(node.upgrade.status, "failed");
    assert.equal(node.upgrade.detail, "sha256 mismatch");
  });

  it("cancels a queued build", async () => {
    await ok("PUT", base(), { token: state.bob, body: { ...binary, version: "3.3.0" } });
    const cleared = await ok("DELETE", base(), { token: state.bob });
    assert.equal(cleared.upgrade, null);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(map.upgrade, null);
    await fails("DELETE", base(), { token: state.bob }, 404, "upgrade_not_found");
  });
});

describe("service tunnelling (port forwards)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/forwards`;

  it("validates the request", async () => {
    const good = { node_id: state.nodeA.device_id, proto: "tcp", public_port: 8443, target_ip: "10.144.0.9", target_port: 443 };
    await fails("POST", base(), { token: state.bob, body: { ...good, proto: "icmp" } }, 400, "invalid_proto");
    await fails("POST", base(), { token: state.bob, body: { ...good, public_port: 0 } }, 400);
    await fails("POST", base(), { token: state.bob, body: { ...good, target_port: 70000 } }, 400);
    await fails("POST", base(), { token: state.bob, body: { ...good, node_id: "nope" } }, 400, "node_not_in_network");
    await fails("POST", base(), { token: state.bob, body: { ...good, target_ip: "8.8.8.8" } }, 400, "target_unreachable");
    await fails("POST", base(), { token: state.bob, body: { ...good, target_ip: "not-an-ip" } }, 400);
  });

  it("publishes a forward only to the node that listens", async () => {
    const good = { node_id: state.nodeA.device_id, proto: "tcp", public_port: 8443, target_ip: "10.144.0.9", target_port: 443, label: "web" };
    const created = await ok("POST", base(), { token: state.bob, body: good }, 201);
    await fails("POST", base(), { token: state.bob, body: good }, 409, "port_in_use");
    await ok("POST", base(), { token: state.bob, body: { ...good, proto: "udp" } }, 201);
    const listed = await ok("GET", base(), { token: state.bob });
    assert.equal(listed.forwards.length, 2);
    assert.equal(listed.forwards[0].enabled, true);
    const a = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(a.networks[0].forwards.map((f) => [f.proto, f.public_port, f.target_ip, f.target_port]), [["tcp", 8443, "10.144.0.9", 443], ["udp", 8443, "10.144.0.9", 443]]);
    const b = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(b.networks[0].forwards, []);
    state.forward = created.id;
  });

  it("accepts targets behind an approved route and removes forwards", async () => {
    await ok("POST", base(), { token: state.bob, body: { node_id: state.nodeA.device_id, proto: "tcp", public_port: 2222, target_ip: "192.168.50.20", target_port: 22 } }, 201);
    await ok("DELETE", `${base()}/${state.forward}`, { token: state.bob });
    await fails("DELETE", `${base()}/${state.forward}`, { token: state.bob }, 404);
    const a = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(a.networks[0].forwards.length, 2);
  });
});

describe("access gateway (published apps)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/apps`;
  const app = (extra = {}) => ({ node_id: state.nodeA.device_id, host: "Wiki.Example.com", target_ip: "10.144.0.9", target_port: 8080, policy: { require: "login" }, ...extra });

  it("validates the request", async () => {
    await fails("POST", base(), { token: state.bob, body: app({ host: "not a host" }) }, 400);
    await fails("POST", base(), { token: state.bob, body: app({ host: "localhost" }) }, 400);
    await fails("POST", base(), { token: state.bob, body: app({ scheme: "ftp" }) }, 400);
    await fails("POST", base(), { token: state.bob, body: app({ target_port: 0 }) }, 400);
    await fails("POST", base(), { token: state.bob, body: app({ node_id: "nope" }) }, 400, "node_not_in_network");
    await fails("POST", base(), { token: state.bob, body: app({ target_ip: "8.8.8.8" }) }, 400, "target_unreachable");
    await fails("POST", base(), { token: state.bob, body: app({ policy: { require: "nobody" } }) }, 400);
    await fails("POST", base(), { token: state.bob, body: app({ policy: { require: "rules", roles: ["wizard"] } }) }, 400);
    await fails("POST", base(), { token: state.carol, body: app() }, 404);
  });

  it("publishes an app only to the node that serves it, and the host is unique", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: app() }, 201);
    await fails("POST", base(), { token: state.bob, body: app({ host: "wiki.example.com" }) }, 409, "host_in_use");
    const listed = await ok("GET", base(), { token: state.bob });
    assert.equal(listed.apps.length, 1);
    assert.equal(listed.apps[0].host, "wiki.example.com");
    assert.equal(listed.apps[0].enabled, true);
    assert.equal(listed.apps[0].policy.require, "login");
    const a = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(a.networks[0].apps.map((x) => [x.host, x.scheme, x.target_ip, x.target_port, x.policy.require]), [["wiki.example.com", "http", "10.144.0.9", 8080, "login"]]);
    const b = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(b.networks[0].apps, []);
    state.app = created.id;
  });

  it("serves a public key that verifies the grants it issues", async () => {
    const jwks = await ok("GET", "/gateway/jwks");
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].kty, "OKP");
    assert.equal(jwks.keys[0].crv, "Ed25519");
    const grant = await ok("POST", "/gateway/grant", { token: state.bob, body: { host: "WIKI.example.com" } });
    const [header, payload, signature] = grant.token.split(".");
    const head = JSON.parse(Buffer.from(header, "base64url"));
    assert.equal(head.alg, "EdDSA");
    assert.equal(head.kid, jwks.keys[0].kid);
    const claims = JSON.parse(Buffer.from(payload, "base64url"));
    assert.equal(claims.aud, "wiki.example.com");
    assert.equal(claims.sub, state.bobId);
    assert.equal(claims.role, "network_admin");
    assert.equal(claims.exp - claims.iat, 3600);
    const { createPublicKey, verify } = await import("node:crypto");
    const key = createPublicKey({ key: jwks.keys[0], format: "jwk" });
    assert.equal(verify(null, Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, "base64url")), true);
  });

  it("decides access from the policy", async () => {
    await fails("POST", "/gateway/grant", { body: { host: "wiki.example.com" } }, 401);
    await ok("POST", "/gateway/grant", { token: state.carol, body: { host: "wiki.example.com" } });
    const member = `/orgs/${state.org}/members/${state.bobId}`;
    await ok("PATCH", member, { token: state.admin, body: { status: "suspended" } });
    await fails("POST", "/gateway/grant", { token: state.bob, body: { host: "wiki.example.com" } }, 403, "access_denied");
    await ok("PATCH", member, { token: state.admin, body: { status: "active" } });
    await fails("POST", "/gateway/grant", { token: state.bob, body: { host: "nothing.example.com" } }, 404, "app_not_found");
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { policy: { require: "org" } } });
    await fails("POST", "/gateway/grant", { token: state.carol, body: { host: "wiki.example.com" } }, 403, "access_denied");
    await ok("POST", "/gateway/grant", { token: state.bob, body: { host: "wiki.example.com" } });
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { policy: { require: "rules", roles: ["owner"] } } });
    await fails("POST", "/gateway/grant", { token: state.bob, body: { host: "wiki.example.com" } }, 403, "access_denied");
    await ok("POST", "/gateway/grant", { token: state.admin, body: { host: "wiki.example.com" } });
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { policy: { require: "rules", email_domains: ["example.com"] } } });
    await ok("POST", "/gateway/grant", { token: state.bob, body: { host: "wiki.example.com" } });
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { policy: { require: "public" } } });
    await fails("POST", "/gateway/grant", { token: state.bob, body: { host: "wiki.example.com" } }, 400, "app_is_public");
  });

  it("stops serving a disabled or deleted app", async () => {
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { enabled: false } });
    assert.deepEqual((await ok("GET", "/control/v2/map", { token: state.nodeA.device_token })).networks[0].apps, []);
    await ok("PATCH", `${base()}/${state.app}`, { token: state.bob, body: { enabled: true } });
    await ok("DELETE", `${base()}/${state.app}`, { token: state.bob });
    await fails("DELETE", `${base()}/${state.app}`, { token: state.bob }, 404);
    assert.deepEqual((await ok("GET", base(), { token: state.bob })).apps, []);
  });
});

describe("plugins (WOL)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/plugins`;
  const plugin = (extra = {}) => ({ node_id: state.nodeA.device_id, kind: "wol", name: "desk-pc", config: { mac: "AA-BB-CC-DD-EE-01" }, ...extra });

  it("validates the request", async () => {
    await fails("POST", base(), { token: state.bob, body: plugin({ kind: "camera" }) }, 400, "invalid_kind");
    await fails("POST", base(), { token: state.bob, body: plugin({ config: { mac: "zz" } }) }, 400, "invalid_mac");
    await fails("POST", base(), { token: state.bob, body: plugin({ config: { mac: "aa-bb-cc-dd-ee-ff", broadcast: "300.1.1.1" } }) }, 400);
    await fails("POST", base(), { token: state.bob, body: plugin({ config: { mac: "aa-bb-cc-dd-ee-ff", port: 0 } }) }, 400);
    await fails("POST", base(), { token: state.bob, body: plugin({ node_id: "nope" }) }, 400, "node_not_in_network");
  });

  it("hands a wake job to its node and records the outcome", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: plugin() }, 201);
    await fails("POST", base(), { token: state.bob, body: plugin() }, 409, "name_in_use");
    const listed = await ok("GET", base(), { token: state.bob });
    assert.deepEqual(listed.plugins.map((p) => [p.kind, p.name, p.config.mac]), [["wol", "desk-pc", "aabbccddee01"]]);
    const a = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(a.networks[0].plugins.map((p) => p.name), ["desk-pc"]);
    assert.deepEqual(a.networks[0].jobs, []);
    const b = await ok("GET", "/control/v2/map", { token: state.nodeB.device_token });
    assert.deepEqual(b.networks[0].plugins, []);

    const job = await ok("POST", `${base()}/${created.id}/run`, { token: state.bob, body: {} });
    assert.equal(job.status, "pending");
    const pending = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(pending.networks[0].jobs.map((j) => [j.id, j.action, j.kind, j.config.mac]), [[job.id, "wake", "wol", "aabbccddee01"]]);
    await fails("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeB.device_token, body: { status: "done" } }, 403, "not_job_owner");
    await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "done" } });
    await fails("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "done" } }, 409, "job_finished");
    assert.deepEqual((await ok("GET", "/control/v2/map", { token: state.nodeA.device_token })).networks[0].jobs, []);
    state.plugin = created.id;
  });

  it("stops offering a disabled plugin", async () => {
    await ok("PATCH", `${base()}/${state.plugin}`, { token: state.bob, body: { enabled: false } });
    assert.deepEqual((await ok("GET", "/control/v2/map", { token: state.nodeA.device_token })).networks[0].plugins, []);
    await fails("POST", `${base()}/${state.plugin}/run`, { token: state.bob, body: {} }, 400, "plugin_disabled");
    await ok("DELETE", `${base()}/${state.plugin}`, { token: state.bob });
  });
});

describe("plugins (printer)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/plugins`;
  const printer = (extra = {}) => ({ node_id: state.nodeA.device_id, kind: "printer", name: "office-printer", config: { host: "192.168.1.20" }, ...extra });

  it("validates the printer config", async () => {
    await fails("POST", base(), { token: state.bob, body: printer({ config: { host: "a b" } }) }, 400, "invalid_host");
    await fails("POST", base(), { token: state.bob, body: printer({ config: { host: "p.lan", protocol: "lpd" } }) }, 400, "invalid_protocol");
    await fails("POST", base(), { token: state.bob, body: printer({ config: { host: "p.lan", port: 70000 } }) }, 400, "invalid_request");
    await fails("POST", base(), { token: state.bob, body: printer({ config: { host: "p.lan", display_name: "x".repeat(64) } }) }, 400, "invalid_display_name");
  });

  it("publishes DNS-SD records and queues a check", async () => {
    const created = await ok(
      "POST",
      base(),
      { token: state.bob, body: printer({ config: { host: "printer.lan", protocol: "ipp", display_name: "Office Printer" } }) },
      201,
    );
    const listed = await ok("GET", base(), { token: state.bob });
    const row = listed.plugins.find((plugin) => plugin.id === created.id);
    assert.equal(row.config.port, 631);
    assert.equal(row.dns_sd.service, "_ipp._tcp");
    assert.equal(row.dns_sd.fqdn, "Office Printer._ipp._tcp.local.");
    assert.equal(row.dns_sd.srv.target, "printer.lan.local.");
    assert.deepEqual(row.dns_sd.txt, ["txtvers=1", "ty=Office Printer"]);

    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const seen = map.networks[0].plugins.find((plugin) => plugin.id === created.id);
    assert.deepEqual(seen.config, { host: "printer.lan", protocol: "ipp", port: 631, display_name: "Office Printer" });

    const job = await ok("POST", `${base()}/${created.id}/run`, { token: state.bob, body: {} });
    assert.equal(job.status, "pending");
    const pending = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const queued = pending.networks[0].jobs.find((item) => item.id === job.id);
    assert.deepEqual([queued.kind, queued.action, queued.config.host], ["printer", "check", "printer.lan"]);
    await fails("POST", `${base()}/${created.id}/run`, { token: state.bob, body: { action: "wake" } }, 400, "invalid_action");
    await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "failed", detail: "cannot connect to printer.lan:631" } });
    await fails("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "done" } }, 409, "job_finished");

    await ok("DELETE", `${base()}/${created.id}`, { token: state.bob });
  });
});

describe("plugins (remote desktop)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/plugins`;
  const desktop = (extra = {}) => ({ node_id: state.nodeA.device_id, kind: "desktop", name: "workshop-pc", config: { host: "192.168.1.30" }, ...extra });

  it("validates the desktop config", async () => {
    await fails("POST", base(), { token: state.bob, body: desktop({ config: { host: "pc.lan", protocol: "ssh" } }) }, 400, "invalid_protocol");
    await fails("POST", base(), { token: state.bob, body: desktop({ config: { host: "" } }) }, 400, "invalid_host");
  });

  it("queues a check and reports the launch link", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: desktop() }, 201);
    const listed = await ok("GET", base(), { token: state.bob });
    const row = listed.plugins.find((plugin) => plugin.id === created.id);
    assert.deepEqual(row.config, { host: "192.168.1.30", protocol: "rdp", port: 3389, display_name: "workshop-pc" });
    assert.deepEqual(row.desktop, { protocol: "rdp", address: "192.168.1.30:3389", uri: "rdp://192.168.1.30:3389" });
    assert.equal(row.dns_sd, null);

    const job = await ok("POST", `${base()}/${created.id}/run`, { token: state.bob, body: {} });
    const pending = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const queued = pending.networks[0].jobs.find((item) => item.id === job.id);
    assert.deepEqual([queued.kind, queued.action, queued.config.port], ["desktop", "check", 3389]);
    await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "done", detail: "accepted in 3 ms" } });
    await ok("DELETE", `${base()}/${created.id}`, { token: state.bob });
  });
});

describe("plugins (USB/IP)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/plugins`;
  const usb = (extra = {}) => ({ node_id: state.nodeA.device_id, kind: "usb", name: "usb-stick", config: { busid: "1-1.2" }, ...extra });

  it("validates the USB config", async () => {
    await fails("POST", base(), { token: state.bob, body: usb({ config: { busid: "1" } }) }, 400, "invalid_busid");
    await fails("POST", base(), { token: state.bob, body: usb({ config: { busid: "1-1", host: "a b" } }) }, 400, "invalid_host");
  });

  it("queues a share job with the bus id", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: usb() }, 201);
    const listed = await ok("GET", base(), { token: state.bob });
    const row = listed.plugins.find((plugin) => plugin.id === created.id);
    assert.deepEqual(row.config, { busid: "1-1.2", host: "" });

    const job = await ok("POST", `${base()}/${created.id}/run`, { token: state.bob, body: {} });
    const pending = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const queued = pending.networks[0].jobs.find((item) => item.id === job.id);
    assert.deepEqual([queued.kind, queued.action, queued.config.busid], ["usb", "share", "1-1.2"]);
    await fails("POST", `${base()}/${created.id}/run`, { token: state.bob, body: { action: "wake" } }, 400, "invalid_action");
    await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body: { status: "failed", detail: "usbip.exe is not installed" } });
    await ok("DELETE", `${base()}/${created.id}`, { token: state.bob });
  });
});

describe("a node joins and leaves a network on its own", () => {
  it("uses the device token and the organisation's networks only", async () => {
    const extra = await ok("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "lab", cidr: "10.146.0.0/24" } }, 201);
    await fails("POST", `/control/v2/networks/${extra.id}/join`, { token: state.terminal.device_token, body: {} }, 403, "nodes_only");
    await fails("POST", "/control/v2/networks/nope/join", { token: state.nodeA.device_token, body: {} }, 404, "network_not_found");

    const joined = await ok("POST", `/control/v2/networks/${extra.id}/join`, { token: state.nodeA.device_token, body: {} }, 201);
    assert.match(joined.ip, /^10\.146\.0\./);
    const again = await ok("POST", `/control/v2/networks/${extra.id}/join`, { token: state.nodeA.device_token, body: {} }, 201);
    assert.equal(again.ip, joined.ip);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(map.networks.map((network) => network.name).sort(), ["lab", "office"]);

    await ok("DELETE", `/control/v2/networks/${extra.id}/leave`, { token: state.nodeA.device_token });
    await fails("DELETE", `/control/v2/networks/${extra.id}/leave`, { token: state.nodeA.device_token }, 404, "not_member");
    const after = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(after.networks.map((network) => network.name), ["office"]);
    await ok("DELETE", `/orgs/${state.org}/networks/${extra.id}`, { token: state.bob });
  });
});

describe("api specification", () => {
  it("documents every device endpoint and matches real responses", async () => {
    const spec = await ok("GET", "/openapi.json");
    assert.match(spec.openapi, /^3\./);
    assert.equal(spec.components.securitySchemes.deviceToken.scheme, "bearer");
    for (const path of [
      "/control/v2/enroll", "/control/v2/map", "/control/v2/events", "/control/v2/report",
      "/control/v2/jobs/{id}", "/control/v2/networks/{id}/join", "/control/v2/networks/{id}/leave", "/control/v2/wg-config", "/control/v2/vless-config",
      "/control/v2/ssh-sessions/{id}/output", "/control/v2/ssh-sessions/{id}/input",
    ]) {
      assert.ok(spec.paths[path], `the spec documents ${path}`);
    }

    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    for (const field of spec.components.schemas.MapResponse.required) assert.ok(field in map, `the map carries ${field}`);
    const report = await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: {} });
    for (const field of spec.components.schemas.ReportResponse.required) assert.ok(field in report, `the report carries ${field}`);
    assert.ok(spec.components.schemas.LimitVerdict.properties.action.enum.includes(report.limit.action));
  });
});

describe("device keys expire and can be rotated", () => {
  let node;
  let rotated;

  it("validates and stores the organisation key lifetime", async () => {
    await fails("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { device_key_days: -1 } }, 400);
    await fails("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { device_key_days: 3651 } }, 400);
    const org = await ok("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { device_key_days: 30 } });
    assert.equal(org.device_key_days, 30);
  });

  it("issues a key with the organisation lifetime", async () => {
    const key = await ok("POST", `/orgs/${state.org}/join-keys`, { token: state.bob, body: { label: "keys" } }, 201);
    node = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key.key, name: "key-node" } }, 201);
    assert.ok(node.key_expires_at > Date.now() / 1000 + 29 * 86_400, String(node.key_expires_at));
    await ok("GET", "/control/v2/map", { token: node.device_token });
  });

  it("rotates a key and retires the old one", async () => {
    await fails("POST", `/orgs/${state.org}/nodes/${node.device_id}/rotate`, { token: state.carol }, 404);
    await fails("POST", `/orgs/${state.org}/nodes/${node.device_id}/rotate`, { token: state.bob, body: { expires_in: 0 } }, 400);
    rotated = await ok("POST", `/orgs/${state.org}/nodes/${node.device_id}/rotate`, { token: state.bob, body: { expires_in: 3600 } });
    assert.match(rotated.device_token, /^ftd_/);
    assert.ok(rotated.key_expires_at > Date.now() / 1000);
    await fails("GET", "/control/v2/map", { token: node.device_token }, 401);
    await ok("GET", "/control/v2/map", { token: rotated.device_token });
  });

  it("refuses an expired key and takes a fresh one", async () => {
    const short = await ok("POST", `/orgs/${state.org}/nodes/${node.device_id}/rotate`, { token: state.bob, body: { expires_in: 1 } });
    await new Promise((resolve) => setTimeout(resolve, 1200));
    await fails("GET", "/control/v2/map", { token: short.device_token }, 401, "device_key_expired");
    await fails("POST", "/control/v2/report", { token: short.device_token, body: { usage: {} } }, 401, "device_key_expired");

    const restored = await ok("POST", `/orgs/${state.org}/nodes/${node.device_id}/rotate`, { token: state.bob });
    assert.ok(restored.key_expires_at > Date.now() / 1000 + 29 * 86_400);
    await ok("GET", "/control/v2/map", { token: restored.device_token });
    const listed = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    assert.ok(listed.nodes.find((item) => item.id === node.device_id).key_expires_at > 0);

    await ok("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { device_key_days: 0 } });
    await ok("DELETE", `/orgs/${state.org}/nodes/${node.device_id}`, { token: state.bob });
  });
});

describe("device health", () => {
  const report = (health) => ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { health } });
  const seenNode = async () => (await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob })).nodes.find((item) => item.id === state.nodeA.device_id);

  it("keeps the reported snapshot and derives warnings", async () => {
    await report({ disk_encrypted: false, firewall: true, os_version: "Ubuntu 24.04", agent_version: "1.2.3", uptime: 3600, vendor: "ignored" });
    let seen = await seenNode();
    assert.deepEqual(seen.health, { disk_encrypted: false, firewall: true, os_version: "Ubuntu 24.04", agent_version: "1.2.3", uptime: 3600 });
    assert.deepEqual(seen.warnings, ["disk_not_encrypted"]);
    assert.ok(seen.health_at > 0);

    await report({ disk_encrypted: true, firewall: false });
    seen = await seenNode();
    assert.deepEqual(seen.warnings, ["firewall_off"]);

    await report({ disk_encrypted: true, firewall: true });
    assert.deepEqual((await seenNode()).warnings, []);
  });

  it("rejects malformed snapshots", async () => {
    const url = "/control/v2/report";
    await fails("POST", url, { token: state.nodeA.device_token, body: { health: [] } }, 400, "invalid_health");
    await fails("POST", url, { token: state.nodeA.device_token, body: { health: { disk_encrypted: "yes" } } }, 400, "invalid_health");
    await fails("POST", url, { token: state.nodeA.device_token, body: { health: { uptime: -1 } } }, 400, "invalid_health");
    await fails("POST", url, { token: state.nodeA.device_token, body: { health: { os_version: 5 } } }, 400, "invalid_health");
  });
});

describe("device alerts", () => {
  const received = [];
  let server;
  let endpoint;
  let node;
  let hookId = null;
  const patrol = (token = state.admin) => call("POST", "/admin/alerts/patrol", { token });
  const delivered = async (event, deviceId) => {
    for (let i = 0; i < 50; i++) {
      const hit = received.find((item) => item.event === event && JSON.parse(item.body).data.device_id === deviceId);
      if (hit) return JSON.parse(hit.body);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return null;
  };
  const alerts = (event, deviceId) => received.filter((item) => item.event === event && JSON.parse(item.body).data.device_id === deviceId).length;
  const seenNode = async () => (await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob })).nodes.find((item) => item.id === node.device_id);

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        received.push({ event: request.headers["x-fasttier-event"], body });
        response.writeHead(204).end();
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    endpoint = `http://127.0.0.1:${server.address().port}/alerts`;
  });

  after(async () => {
    if (hookId) await call("DELETE", `/orgs/${state.org}/webhooks/${hookId}`, { token: state.bob });
    await call("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "0" } });
    server.close();
  });

  it("keeps the patrol to the super admin and validates the window", async () => {
    await fails("POST", "/admin/alerts/patrol", {}, 401);
    await fails("POST", "/admin/alerts/patrol", { token: state.bob }, 403);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "soon" } }, 400);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "-5" } }, 400);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "90000" } }, 400);
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "0" } });
    const off = await patrol();
    assert.deepEqual([off.status, off.data], [200, { threshold_seconds: 0, offline: { node: 0, terminal: 0 }, recovered: { node: 0, terminal: 0 }, expired: { node: 0, terminal: 0 } }]);
  });

  it("raises one offline alert and clears it when the node reports back", async () => {
    const hook = await ok("POST", `/orgs/${state.org}/webhooks`, { token: state.bob, body: { url: endpoint, events: ["node.offline", "node.online"] } }, 201);
    hookId = hook.id;
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "alert_offline_seconds", value: "5" } });
    const key = await ok("POST", `/orgs/${state.org}/join-keys`, { token: state.bob, body: { label: "alert", network_ids: [state.net], max_uses: 1 } }, 201);
    node = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key.key, name: "silent-node" } }, 201);

    await patrol();
    assert.equal((await seenNode()).alerted, false, "a freshly enrolled node is not late yet");

    await new Promise((resolve) => setTimeout(resolve, 6000));
    await patrol();
    assert.equal((await seenNode()).alerted, true);
    const offline = await delivered("node.offline", node.device_id);
    assert.ok(offline, "the hook receives node.offline");
    assert.deepEqual([offline.event, offline.org_id, offline.data.name], ["node.offline", state.org, "silent-node"]);

    await patrol();
    assert.equal(alerts("node.offline", node.device_id), 1, "an ongoing outage is not alerted twice");

    await ok("GET", "/control/v2/map", { token: node.device_token });
    await patrol();
    assert.equal((await seenNode()).alerted, false);
    assert.ok(await delivered("node.online", node.device_id), "the hook receives node.online");
    assert.equal(alerts("node.online", node.device_id), 1);

    await patrol();
    assert.equal(alerts("node.online", node.device_id), 1, "a recovery is not announced twice");
  });
});

describe("white-label branding", () => {
  it("serves the built-in identity until the super admin sets one", async () => {
    assert.deepEqual(await ok("GET", "/branding"), { name: "FastTier", logo_url: "" });
    await fails("PUT", "/admin/settings", { token: state.bob, body: { key: "brand_name", value: "Acme" } }, 403);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_name", value: "x".repeat(41) } }, 400);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_logo_url", value: "logo.svg" } }, 400);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_logo_url", value: "javascript:alert(1)" } }, 400);

    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_name", value: "Acme Cloud" } });
    assert.deepEqual(await ok("GET", "/branding"), { name: "Acme Cloud", logo_url: "" });
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_logo_url", value: "https://cdn.example.com/logo.svg" } });
    assert.deepEqual(await ok("GET", "/branding"), { name: "Acme Cloud", logo_url: "https://cdn.example.com/logo.svg" });

    const settings = await ok("GET", "/admin/settings", { token: state.admin });
    assert.deepEqual([settings.settings.brand_name, settings.settings.brand_logo_url], ["Acme Cloud", "https://cdn.example.com/logo.svg"]);
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "brand_name", value: "FastTier" } });
  });
});

describe("SCIM provisioning", () => {
  const token = "scim-test-token-1234";
  const auth = { authorization: `Bearer ${token}` };
  const scim = async (method, path, body, headers = auth) => {
    const response = await fetch(`${P}/scim/v2${path}`, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/scim+json" }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    return { status: response.status, data };
  };
  let userId;

  it("stays closed until the super admin issues a token", async () => {
    assert.equal((await scim("GET", "/Users")).status, 401);
    assert.equal((await scim("GET", "/Users", undefined, { authorization: "Bearer nope" })).status, 401);
    await fails("PUT", "/admin/settings", { token: state.bob, body: { key: "scim_token", value: token } }, 403);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "scim_token", value: "short" } }, 400);
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "scim_token", value: token } });
    assert.equal((await ok("GET", "/admin/settings", { token: state.admin })).settings.scim_token, "********");

    const config = await scim("GET", "/ServiceProviderConfig");
    assert.deepEqual([config.status, config.data.patch.supported, config.data.authenticationSchemes[0].type], [200, true, "oauthbearertoken"]);
  });

  it("creates, filters, disables and deprovisions a user", async () => {
    const created = await scim("POST", "/Users", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "Scim.User@Example.com", name: { formatted: "Scim User" }, active: true });
    assert.equal(created.status, 201, JSON.stringify(created.data));
    userId = created.data.id;
    assert.deepEqual([created.data.userName, created.data.displayName, created.data.active], ["scim.user@example.com", "Scim User", true]);
    assert.equal((await scim("POST", "/Users", { userName: "scim.user@example.com" })).status, 409);
    assert.equal((await scim("POST", "/Users", { userName: "not-an-email" })).status, 400);
    assert.equal((await scim("POST", "/Users", {})).status, 400);

    const filtered = await scim("GET", `/Users?filter=${encodeURIComponent('userName eq "SCIM.USER@example.com"')}`);
    assert.deepEqual([filtered.data.totalResults, filtered.data.Resources.map((user) => user.id)], [1, [userId]]);
    assert.equal((await scim("GET", `/Users?filter=${encodeURIComponent('emails.value co "x"')}`)).status, 400);
    assert.equal((await scim("GET", "/Users?startIndex=0")).status, 400);
    assert.equal((await scim("GET", `/Users/${userId}`)).data.userName, "scim.user@example.com");
    assert.equal((await scim("GET", "/Users/missing")).status, 404);

    const disabled = await scim("PATCH", `/Users/${userId}`, { Operations: [{ op: "replace", path: "active", value: false }] });
    assert.deepEqual([disabled.status, disabled.data.active], [200, false]);
    await fails("POST", "/auth/login", { body: { identifier: "scim.user@example.com", password: "whatever-pass" } }, 401);
    assert.equal((await scim("PATCH", `/Users/${userId}`, { Operations: [{ op: "replace", value: { active: true, name: { formatted: "Renamed" } } }] })).data.displayName, "Renamed");
    assert.equal((await scim("PATCH", `/Users/${userId}`, { Operations: [{ op: "remove", path: "active" }] })).status, 400);
    assert.equal((await scim("PATCH", "/Users/missing", { Operations: [{ op: "replace", path: "active", value: true }] })).status, 404);

    assert.equal((await scim("DELETE", `/Users/${userId}`)).status, 204);
    assert.equal((await scim("GET", `/Users/${userId}`)).data.active, false);
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "scim_token", value: "scim-test-token-5678" } });
    assert.equal((await scim("GET", "/Users")).status, 401, "the rotated token retires the old one");
  });
});

// The legacy config-server bridge exists on the Rust backend only.
const legacyBridge = (await fetch(`${P}/legacy/validate-token`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: "{}",
})).status !== 404 ? describe : describe.skip;

legacyBridge("legacy config-server bridge", () => {
  const secret = "legacy-bridge-secret-1234";
  const internal = "legacy-internal-token-1234";
  const calls = [];
  const machine = randomUUID();
  let server;
  let instance;
  let key;

  before(async () => {
    server = createServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => { raw += chunk; });
      req.on("end", () => {
        calls.push({ method: req.method, url: req.url, auth: req.headers["x-internal-auth"], body: raw ? JSON.parse(raw) : null });
        res.writeHead(204).end();
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    instance = `http://127.0.0.1:${server.address().port}`;
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "legacy_webhook_secret", value: secret } });
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "legacy_internal_token", value: internal } });
    assert.equal((await ok("GET", "/admin/settings", { token: state.admin })).settings.legacy_webhook_secret, "********");
    key = (await ok("POST", `/orgs/${state.org}/join-keys`, { token: state.admin, body: { label: "legacy", network_ids: [state.net], max_uses: 2 } }, 201)).key;
  });
  after(() => server?.close());

  const validate = async (body, headers = { "x-internal-auth": secret }) => {
    const response = await fetch(`${P}/legacy/validate-token`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
    const text = await response.text();
    return { status: response.status, data: text ? JSON.parse(text) : null };
  };
  const heartbeat = (extra = {}) => ({
    token: key, machine_id: machine, public_ip: "203.0.113.5", hostname: "legacy-host", version: "2.4.0",
    os_type: "linux", os_version: "6.8", os_distribution: "debian", web_instance_id: "web-1",
    web_instance_api_base_url: instance, applied_config_revision_known: true, failed_instance_ids: [], ...extra,
  });

  it("stays closed without the shared secret and rejects unknown tokens", async () => {
    assert.equal((await validate(heartbeat(), {})).status, 401);
    assert.equal((await validate(heartbeat(), { "x-internal-auth": "nope" })).status, 401);
    assert.equal((await validate(heartbeat({ token: "" }))).data.valid, false);
    assert.equal((await validate(heartbeat({ token: "ftk_unknown" }))).data.valid, false);
    assert.equal((await validate(heartbeat({ machine_id: "not-a-uuid" }))).data.valid, false);
    assert.equal((await fetch(`${P}/legacy/webhook/node-connected`, {
      method: "POST", headers: { "content-type": "application/json", "x-internal-auth": secret },
      body: JSON.stringify({ machine_id: randomUUID(), user_id: 1 }),
    })).status, 404);
  });

  it("enrols a legacy machine into the networks named by its join key", async () => {
    const first = await validate(heartbeat());
    assert.deepEqual([first.status, first.data.valid, first.data.pre_approved], [200, true, true]);
    assert.equal(first.data.config_revision, "");
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.admin });
    const node = nodes.nodes.find((row) => row.id === machine);
    assert.ok(node, "the machine id becomes the node id");
    assert.equal(node.name, "legacy-host");
    assert.equal(node.os, "linux");
    assert.equal(node.online, true);

    const again = await validate(heartbeat());
    assert.deepEqual([again.data.valid, again.data.config_revision], [true, ""]);
    assert.equal((await ok("GET", `/orgs/${state.org}/nodes`, { token: state.admin })).nodes.filter((row) => row.id === machine).length, 1);
  });

  it("pushes managed configs once the config server names its user", async () => {
    const connected = await fetch(`${P}/legacy/webhook/node-connected`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-internal-auth": secret },
      body: JSON.stringify({ machine_id: machine, token: key, user_id: 42, hostname: "legacy-host", version: "2.4.0" }),
    });
    assert.equal(connected.status, 204);
    assert.equal(calls.length, 1, "the bridge pushes as soon as it knows where to push");
    const put = calls[0];
    assert.equal(put.method, "PUT");
    assert.equal(put.url, `/api/internal/users/42/machines/${machine}/networks`);
    assert.equal(put.auth, internal);
    assert.match(put.body.config_revision, /^legacy-\d+$/);
    assert.equal(put.body.managed_network_configs.length, 1);
    const config = put.body.managed_network_configs[0].network_config;
    assert.equal(typeof config.instance_name, "string");
    assert.match(config.ipv4, /^10\.\d+\.\d+\.\d+\/\d+$/);
    assert.ok(config.network_identity.network_name.startsWith("ft-"));
    assert.ok(config.network_identity.network_secret.length > 0);
    assert.ok(Array.isArray(config.peer));

    const settled = await validate(heartbeat({ persisted_config_revision: put.body.config_revision }));
    assert.deepEqual([settled.data.valid, settled.data.config_revision], [true, put.body.config_revision]);
    assert.equal(calls.length, 1, "a server that already holds the revision is not pushed again");

    await validate(heartbeat());
    assert.equal(calls.length, 2, "a server that lost its configs is pushed again");
    assert.equal(calls[1].body.config_revision, put.body.config_revision);
  });

  it("stops validating once the node is disabled and resumes when enabled", async () => {
    await ok("PATCH", `/orgs/${state.org}/nodes/${machine}`, { token: state.admin, body: { status: "disabled" } });
    assert.equal((await validate(heartbeat())).data.valid, false);
    await ok("PATCH", `/orgs/${state.org}/nodes/${machine}`, { token: state.admin, body: { status: "active" } });
    assert.equal((await validate(heartbeat())).data.valid, true);
  });

  it("accepts a platform device token as the machine credential", async () => {
    const enrolled = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key, name: "v2-node" } }, 201);
    const token = enrolled.device_token;
    const other = randomUUID();
    const result = await validate(heartbeat({ token, machine_id: other }));
    assert.deepEqual([result.data.valid, result.data.pre_approved], [true, true]);
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.admin });
    assert.ok(nodes.nodes.some((row) => row.id === enrolled.device_id));
  });
});

describe("node templates", () => {
  const base = () => `/orgs/${state.org}/node-templates`;
  let template;
  let nodeA;
  let nodeB;

  before(async () => {
    const key = (await ok("POST", `/orgs/${state.org}/join-keys`, { token: state.admin, body: { label: "templates", network_ids: [state.net], max_uses: 2 } }, 201)).key;
    nodeA = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key, name: "tpl-a" } }, 201);
    nodeB = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "join_key", join_key: key, name: "tpl-b" } }, 201);
  });

  it("validates and stores a template", async () => {
    assert.equal((await ok("GET", base(), { token: state.bob })).templates.length, 0);
    await fails("POST", base(), { token: state.bob, body: { name: "edge", config: { wg_port: 1 } } }, 400);
    await fails("POST", base(), { token: state.bob, body: { name: "edge", config: { max_terminals: -1 } } }, 400);
    await fails("POST", base(), { token: state.bob, body: { name: "edge", config: { tags: ["ok", 2] } } }, 400);
    await fails("POST", base(), { token: state.bob, body: { name: "   ", config: {} } }, 400);
    await fails("GET", base(), { token: state.carol }, 404);

    template = await ok("POST", base(), { token: state.bob, body: { name: "edge", config: { allow_relay: false, max_terminals: 3, tags: ["edge", " edge "] } } }, 201);
    assert.deepEqual(template.config, { allow_relay: false, allow_terminal: true, max_terminals: 3, tags: ["edge"] });
    await fails("POST", base(), { token: state.bob, body: { name: "edge", config: {} } }, 409);

    const renamed = await ok("PATCH", `${base()}/${template.id}`, { token: state.bob, body: { name: "edge-v2" } });
    assert.equal(renamed.name, "edge-v2");
    assert.deepEqual(renamed.config, template.config);
  });

  it("applies a template to the named nodes only", async () => {
    await fails("POST", `${base()}/${template.id}/apply`, { token: state.bob, body: { node_ids: [] } }, 400);
    await fails("POST", `${base()}/${template.id}/apply`, { token: state.bob, body: { node_ids: [nodeA.device_id, randomUUID()] } }, 404);
    const untouched = (await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob })).nodes.find((row) => row.id === nodeA.device_id);
    assert.deepEqual([untouched.allow_relay, untouched.max_terminals], [true, null], "a rejected batch changes nothing");

    assert.equal((await ok("POST", `${base()}/${template.id}/apply`, { token: state.bob, body: { node_ids: [nodeA.device_id, nodeB.device_id] } })).applied, 2);
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    for (const id of [nodeA.device_id, nodeB.device_id]) {
      const row = nodes.nodes.find((node) => node.id === id);
      assert.deepEqual([row.allow_relay, row.allow_terminal, row.max_terminals, row.tags], [false, true, 3, ["edge"]]);
    }
    const logs = await ok("GET", `/orgs/${state.org}/audit`, { token: state.admin });
    assert.equal(logs.logs[0].action, "node_template.apply");
  });

  it("deletes a template", async () => {
    await ok("DELETE", `${base()}/${template.id}`, { token: state.bob });
    assert.equal((await ok("GET", base(), { token: state.bob })).templates.length, 0);
    await fails("POST", `${base()}/${template.id}/apply`, { token: state.bob, body: { node_ids: [nodeA.device_id] } }, 404);
  });
});

describe("file drop", () => {
  const base = () => `/orgs/${state.org}/files`;
  const upload = (query, bytes, token = state.bob) =>
    fetch(`${P}${base()}?${new URLSearchParams(query)}`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/octet-stream" },
      body: bytes,
    });

  it("uploads a file for the organisation and downloads it back", async () => {
    const bytes = randomBytes(150 * 1024);
    const sha = createHash("sha256").update(bytes).digest("hex");
    const response = await upload({ name: "quarterly report.bin", to: "org", sha256: sha }, bytes);
    assert.equal(response.status, 201, await response.clone().text());
    const file = await response.json();
    assert.deepEqual([file.name, file.size, file.sha256, file.target_kind, file.target_id], ["quarterly report.bin", bytes.length, sha, "org", null]);

    const listed = await ok("GET", base(), { token: state.admin });
    assert.ok(listed.files.some((row) => row.id === file.id));
    const download = await fetch(`${P}${base()}/${file.id}`, { headers: { authorization: `Bearer ${state.admin}` } });
    assert.equal(download.status, 200);
    assert.equal(download.headers.get("x-file-sha256"), sha);
    assert.match(download.headers.get("content-disposition"), /^attachment; filename\*=UTF-8''/);
    assert.equal(createHash("sha256").update(Buffer.from(await download.arrayBuffer())).digest("hex"), sha);

    const after = (await ok("GET", base(), { token: state.admin })).files.find((row) => row.id === file.id);
    assert.equal(after.downloads, 1);
    await fails("GET", base(), { token: state.carol }, 404, "org_not_found");
    await ok("DELETE", `${base()}/${file.id}`, { token: state.admin });
    await fails("GET", `${base()}/${file.id}`, { token: state.admin }, 404, "file_not_found");
  });

  it("validates names, targets, hashes and the size cap", async () => {
    const bytes = randomBytes(1024);
    assert.equal((await upload({ name: "", to: "org" }, bytes)).status, 400);
    assert.equal((await upload({ name: "../escape", to: "org" }, bytes)).status, 400);
    assert.equal((await upload({ name: "ok.bin", to: `user:${state.carolId}` }, bytes)).status, 400);
    assert.equal((await upload({ name: "ok.bin", to: "team" }, bytes)).status, 400);
    assert.equal((await upload({ name: "ok.bin", to: "org", sha256: "0".repeat(64) }, bytes)).status, 400);
    assert.equal((await upload({ name: "big.bin", to: "org" }, Buffer.alloc(8 * 1024 * 1024 + 1))).status, 400);
  });

  it("delivers a user-addressed file only to that member", async () => {
    const dave = await ok("POST", "/auth/login", { body: { identifier: "dave", password: "dave-password-1" } });
    const invite = await ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "code", max_uses: 1 } }, 201);
    const frank = await ok("POST", "/auth/register", { body: { username: "frank", password: "frank-password", invite_code: invite.code } }, 201);

    const response = await upload({ name: "note.txt", to: `user:${dave.user.id}` }, randomBytes(4096), state.admin);
    assert.equal(response.status, 201);
    const file = await response.json();
    assert.equal(file.target_kind, "user");
    assert.ok((await ok("GET", base(), { token: dave.token })).files.some((row) => row.id === file.id), "the recipient sees it");
    assert.ok((await ok("GET", base(), { token: state.admin })).files.some((row) => row.id === file.id), "the uploader sees it");
    assert.equal((await ok("GET", base(), { token: frank.token })).files.some((row) => row.id === file.id), false);
    await fails("GET", `${base()}/${file.id}`, { token: frank.token }, 404, "file_not_found");
    await fails("DELETE", `${base()}/${file.id}`, { token: frank.token }, 403, "forbidden");
    await ok("DELETE", `${base()}/${file.id}`, { token: state.admin });
  });
});

describe("temporary access grants (JIT)", () => {
  const base = () => `/orgs/${state.org}/networks/${state.net}/apps`;
  const app = (extra = {}) => ({
    node_id: state.nodeA.device_id, host: "jit.example.com", target_ip: "10.144.0.9", target_port: 8080,
    policy: { require: "rules", roles: ["owner"] }, ...extra,
  });
  let appId;
  let guest;

  it("validates the request and keeps grants to managers", async () => {
    const created = await ok("POST", base(), { token: state.bob, body: app() }, 201);
    appId = created.id;
    guest = await ok("POST", "/auth/register", { body: { email: "guest-jit@example.com", username: "jit-guest", password: "guest-password" } }, 201);
    await fails("GET", `${base()}/${appId}/grants`, { token: state.carol }, 404);
    await fails("POST", `${base()}/${appId}/grants`, { token: state.bob, body: { email: "not-an-email", hours: 2 } }, 400, "invalid_email");
    await fails("POST", `${base()}/${appId}/grants`, { token: state.bob, body: { email: "guest@x.io", hours: 0 } }, 400);
    await fails("POST", `${base()}/${appId}/grants`, { token: state.bob, body: { email: "guest@x.io", hours: 999 } }, 400);
  });

  it("admits the granted email, publishes the grant, and lapses on revoke", async () => {
    await fails("POST", "/gateway/grant", { token: guest.token, body: { host: "jit.example.com" } }, 403, "access_denied");
    await fails("POST", "/gateway/grant", { token: state.bob, body: { host: "jit.example.com" } }, 403, "access_denied");

    const grant = await ok("POST", `${base()}/${appId}/grants`, { token: state.bob, body: { email: "Guest-JIT@Example.com", hours: 2 } }, 201);
    assert.equal(grant.email, "guest-jit@example.com");
    assert.ok(grant.expires_at > Date.now() / 1000);
    await ok("POST", "/gateway/grant", { token: guest.token, body: { host: "jit.example.com" } });

    const listed = await ok("GET", `${base()}/${appId}/grants`, { token: state.bob });
    assert.deepEqual(listed.grants.map((item) => item.email), ["guest-jit@example.com"]);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    const seen = map.networks[0].apps.find((item) => item.host === "jit.example.com");
    assert.deepEqual(seen.policy.grants.map((item) => item.email), ["guest-jit@example.com"]);

    const again = await ok("POST", `${base()}/${appId}/grants`, { token: state.bob, body: { email: "guest-jit@example.com", hours: 4 } }, 201);
    assert.equal((await ok("GET", `${base()}/${appId}/grants`, { token: state.bob })).grants.length, 1);
    await ok("DELETE", `${base()}/${appId}/grants/${again.id}`, { token: state.bob });
    await fails("DELETE", `${base()}/${appId}/grants/${again.id}`, { token: state.bob }, 404);
    await fails("POST", "/gateway/grant", { token: guest.token, body: { host: "jit.example.com" } }, 403, "access_denied");
    assert.deepEqual((await ok("GET", `${base()}/${appId}/grants`, { token: state.bob })).grants, []);
    await ok("DELETE", `${base()}/${appId}`, { token: state.bob });
  });
});

describe("webhooks", () => {
  const base = () => `/orgs/${state.org}/webhooks`;
  const received = [];
  let server;
  let endpoint;

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        received.push({
          event: request.headers["x-fasttier-event"],
          signature: request.headers["x-fasttier-signature"],
          timestamp: request.headers["x-fasttier-timestamp"],
          body,
        });
        response.writeHead(204).end();
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    endpoint = `http://127.0.0.1:${server.address().port}/hook`;
  });

  after(() => server.close());

  it("validates the request and keeps secrets out of the list", async () => {
    await fails("POST", base(), { token: state.bob, body: { url: "ftp://example.com/hook" } }, 400, "invalid_url");
    await fails("POST", base(), { token: state.bob, body: { url: "not a url" } }, 400, "invalid_url");
    await fails("POST", base(), { token: state.bob, body: { url: endpoint, events: ["nope"] } }, 400, "invalid_event");
    await fails("GET", base(), { token: state.carol }, 404);

    const created = await ok("POST", base(), { token: state.bob, body: { url: endpoint, events: ["plugin.run", "app.grant", "member.joined"] } }, 201);
    assert.match(created.secret, /^whsec_/);
    const listed = await ok("GET", base(), { token: state.bob });
    const hook = listed.webhooks.find((item) => item.id === created.id);
    assert.deepEqual([hook.url, hook.enabled, hook.secret], [endpoint, true, undefined]);
    assert.deepEqual(hook.events, ["plugin.run", "app.grant", "member.joined"]);
    state.webhook = created;
  });

  it("signs the test delivery with the webhook secret", async () => {
    const sent = await ok("POST", `${base()}/${state.webhook.id}/test`, { token: state.bob });
    assert.deepEqual([sent.status, sent.response_code], ["ok", 204]);
    const hook = received.at(-1);
    assert.equal(hook.event, "test");
    const expected = `sha256=${createHmac("sha256", state.webhook.secret).update(`${hook.timestamp}.${hook.body}`).digest("hex")}`;
    assert.equal(hook.signature, expected);
    const payload = JSON.parse(hook.body);
    assert.deepEqual([payload.event, payload.org_id], ["test", state.org]);
    const deliveries = await ok("GET", `${base()}/${state.webhook.id}/deliveries`, { token: state.bob });
    assert.deepEqual(deliveries.deliveries.map((item) => [item.event, item.status, item.response_code]), [["test", "ok", 204]]);
  });

  it("delivers subscribed events from the API", async () => {
    const plugin = await ok(
      "POST",
      `/orgs/${state.org}/networks/${state.net}/plugins`,
      { token: state.bob, body: { node_id: state.nodeA.device_id, kind: "wol", name: "hook-pc", config: { mac: "aabbccddee02" } } },
      201,
    );
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/plugins/${plugin.id}/run`, { token: state.bob, body: {} });
    let delivered = [];
    for (let i = 0; i < 40; i++) {
      delivered = (await ok("GET", `${base()}/${state.webhook.id}/deliveries`, { token: state.bob })).deliveries;
      if (delivered.some((item) => item.event === "plugin.run")) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const run = delivered.find((item) => item.event === "plugin.run");
    assert.equal(run?.status, "ok", JSON.stringify(delivered));
    assert.equal(received.at(-1).event, "plugin.run");
    await ok("DELETE", `/orgs/${state.org}/networks/${state.net}/plugins/${plugin.id}`, { token: state.bob });

    const invite = await ok("POST", `/orgs/${state.org}/invitations`, { token: state.admin, body: { kind: "code", max_uses: 1 } }, 201);
    const joined = await ok("POST", "/auth/register", { body: { email: "webhook-joined@example.com", password: "joined-password" } }, 201);
    await ok("POST", "/invitations/accept", { token: joined.token, body: { code: invite.code } });
    let joinedDelivery;
    for (let i = 0; i < 40 && !joinedDelivery; i++) {
      const rows = (await ok("GET", `${base()}/${state.webhook.id}/deliveries`, { token: state.bob })).deliveries;
      joinedDelivery = rows.find((item) => item.event === "member.joined");
      if (!joinedDelivery) await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.equal(joinedDelivery?.status, "ok", JSON.stringify(received));
    const joinedPayload = JSON.parse(received.at(-1).body);
    assert.deepEqual([joinedPayload.event, joinedPayload.data.role, joinedPayload.data.user_id], ["member.joined", "member", joined.user.id]);
  });

  it("stops delivering when disabled and forgets a deleted hook", async () => {
    await ok("PATCH", `${base()}/${state.webhook.id}`, { token: state.bob, body: { enabled: false } });
    const plugin = await ok(
      "POST",
      `/orgs/${state.org}/networks/${state.net}/plugins`,
      { token: state.bob, body: { node_id: state.nodeA.device_id, kind: "wol", name: "hook-off", config: { mac: "aabbccddee03" } } },
      201,
    );
    const before = received.length;
    await ok("POST", `/orgs/${state.org}/networks/${state.net}/plugins/${plugin.id}/run`, { token: state.bob, body: {} });
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(received.length, before, "a disabled hook receives nothing");
    await ok("DELETE", `/orgs/${state.org}/networks/${state.net}/plugins/${plugin.id}`, { token: state.bob });

    await ok("DELETE", `${base()}/${state.webhook.id}`, { token: state.bob });
    await fails("DELETE", `${base()}/${state.webhook.id}`, { token: state.bob }, 404);
    assert.deepEqual((await ok("GET", `${base()}/${state.webhook.id}/deliveries`, { token: state.bob })).deliveries, []);
    assert.deepEqual((await ok("GET", base(), { token: state.bob })).webhooks, []);
  });
});

describe("webhook retry", () => {
  const base = () => `/orgs/${state.org}/webhooks`;
  const bodies = [];
  let server;
  let endpoint;

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        bodies.push(body);
        response.writeHead(bodies.length === 1 ? 500 : 204).end();
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    endpoint = `http://127.0.0.1:${server.address().port}/hook`;
  });

  after(() => server.close());

  it("replays a failed delivery with the same body", async () => {
    const hook = await ok("POST", base(), { token: state.bob, body: { url: endpoint, events: ["node.enrolled"] } }, 201);
    const failed = await ok("POST", `${base()}/${hook.id}/test`, { token: state.bob });
    assert.deepEqual([failed.status, failed.response_code], ["failed", 500]);
    const listed = await ok("GET", `${base()}/${hook.id}/deliveries`, { token: state.bob });
    assert.deepEqual(listed.deliveries.map((d) => [d.event, d.status]), [["test", "failed"]]);

    await ok("PATCH", `${base()}/${hook.id}`, { token: state.bob, body: { enabled: false } });
    await fails("POST", `${base()}/${hook.id}/deliveries/${listed.deliveries[0].id}/retry`, { token: state.bob }, 409, "webhook_disabled");
    await ok("PATCH", `${base()}/${hook.id}`, { token: state.bob, body: { enabled: true } });

    const retried = await ok("POST", `${base()}/${hook.id}/deliveries/${listed.deliveries[0].id}/retry`, { token: state.bob });
    assert.deepEqual([retried.status, retried.response_code], ["ok", 204]);
    assert.notEqual(retried.id, listed.deliveries[0].id, "the retry is a new delivery");
    assert.equal(bodies.length, 2);
    assert.equal(bodies[1], bodies[0], "the endpoint sees the stored body again");
    const after = await ok("GET", `${base()}/${hook.id}/deliveries`, { token: state.bob });
    assert.deepEqual(after.deliveries.map((d) => [d.status, d.response_code]), [["ok", 204], ["failed", 500]]);

    await fails("POST", `${base()}/${hook.id}/deliveries/nope/retry`, { token: state.bob }, 404);
    await ok("DELETE", `${base()}/${hook.id}`, { token: state.bob });
    await fails("POST", `${base()}/${hook.id}/deliveries/${listed.deliveries[0].id}/retry`, { token: state.bob }, 404);
  });
});

describe("pending approval and device replacement", () => {
  it("only allows pending enrollment when the organization enables it", async () => {
    await fails("POST", "/control/v2/enroll", { body: { kind: "node", method: "pending", org_id: state.org, name: "lab-pc" } }, 403, "pending_disabled");
    await fails("POST", "/control/v2/enroll", { body: { kind: "terminal", method: "pending", org_id: state.org, name: "x" } }, 400);
    await ok("PATCH", `/orgs/${state.org}`, { token: state.admin, body: { allow_pending: true } });
    const pending = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "pending", org_id: state.org, name: "lab-pc" } }, 201);
    state.pending = pending;
    assert.equal(pending.status, "pending");
    assert.deepEqual(await ok("GET", "/control/v2/map", { token: pending.device_token }), { status: "pending" });
  });

  it("assigns an owner and networks on approval", async () => {
    await fails("POST", `/orgs/${state.org}/nodes/${state.pending.device_id}/approve`, {
      token: state.bob, body: { network_ids: [state.net, "missing-network"] },
    }, 404, "network_not_found");
    assert.deepEqual(await ok("GET", "/control/v2/map", { token: state.pending.device_token }), { status: "pending" });
    const approved = await ok("POST", `/orgs/${state.org}/nodes/${state.pending.device_id}/approve`, {
      token: state.bob,
      body: { owner_user_id: state.bobId, network_ids: [state.net] },
    });
    assert.equal(approved.status, "active");
    assert.equal(approved.owner_user_id, state.bobId);
    const map = await ok("GET", "/control/v2/map", { token: state.pending.device_token });
    assert.equal(map.networks.length, 1);
    await fails("POST", `/orgs/${state.org}/nodes/${state.pending.device_id}/approve`, { token: state.bob, body: {} }, 400, "not_pending");
  });

  it("refuses to replace an online device but replaces an offline one", async () => {
    await fails("POST", "/control/v2/enroll", {
      body: { kind: "node", method: "replace", org_id: state.org, device_id: state.nodeA.device_id, identifier: "bob", password: "battery-staple" },
    }, 409, "device_online");
    // This node was enrolled but never connected, so it counts as offline.
    const idle = await ok("POST", "/control/v2/enroll", { body: { kind: "node", method: "pending", org_id: state.org, name: "idle" } }, 201);
    await ok("POST", `/orgs/${state.org}/nodes/${idle.device_id}/approve`, { token: state.bob, body: { owner_user_id: state.bobId } });
    await fails("POST", "/control/v2/enroll", {
      body: { kind: "node", method: "replace", org_id: state.org, device_id: idle.device_id, identifier: "dave", password: "dave-password-1" },
    }, 403);
    const replaced = await ok("POST", "/control/v2/enroll", {
      body: { kind: "node", method: "replace", org_id: state.org, device_id: idle.device_id, identifier: "bob", password: "battery-staple", public_key: "NEW" },
    });
    assert.equal(replaced.device_id, idle.device_id);
    assert.notEqual(replaced.device_token, idle.device_token);
    await fails("GET", "/control/v2/map", { token: idle.device_token }, 401);
    await ok("GET", "/control/v2/map", { token: replaced.device_token });
  });
});

describe("limits and usage", () => {
  const url = () => `/orgs/${state.org}/limits`;
  const report = (device, usage) => ok("POST", "/control/v2/report", { token: device.device_token, body: { usage } });

  it("restricts policy changes to managers and validates input", async () => {
    const policy = { scope_kind: "node", scope_id: state.nodeA.device_id, traffic_bytes: 1000 };
    await fails("PUT", url(), { token: state.bob, body: policy }, 403);
    await ok("GET", url(), { token: state.bob });
    await fails("GET", url(), {}, 401);
    await fails("PUT", url(), { token: state.admin, body: { ...policy, scope_kind: "galaxy" } }, 400, "invalid_scope");
    await fails("PUT", url(), { token: state.admin, body: { ...policy, scope_id: "00000000-0000-0000-0000-000000000000" } }, 404, "scope_not_found");
    await fails("PUT", url(), { token: state.admin, body: { scope_kind: "node", scope_id: state.nodeA.device_id } }, 400);
    await fails("PUT", url(), { token: state.admin, body: { ...policy, cycle: { kind: "hourly" } } }, 400);
    await fails("PUT", url(), { token: state.admin, body: { ...policy, on_exceed: { kind: "throttle", rate_bps: 0 } } }, 400);
    await fails("PUT", url(), { token: state.admin, body: { ...policy, traffic_bytes: -5 } }, 400);
  });

  it("blocks a node once its traffic quota is used up", async () => {
    const created = await ok("PUT", url(), {
      token: state.admin,
      body: { scope_kind: "node", scope_id: state.nodeA.device_id, traffic_bytes: 1000, bandwidth_down_bps: 5000, cycle: { kind: "monthly", day: 1 }, on_exceed: { kind: "block" } },
    }, 201);
    state.nodePolicy = created.id;
    assert.equal(created.used_bytes, 0);
    assert.equal(typeof created.period.start, "number");

    const first = await report(state.nodeA, { up: 300, down: 200 });
    assert.deepEqual(first.limit, { action: "allow", up_bps: null, down_bps: 5000 });
    const second = await report(state.nodeA, { up: 400, down: 200 });
    assert.equal(second.limit.action, "block");
    assert.deepEqual(second.limit.reasons, [`node:${state.nodeA.device_id}`]);

    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(map.limit.action, "block");
    const listed = await ok("GET", url(), { token: state.admin });
    assert.equal(listed.policies.find((p) => p.id === created.id).used_bytes, 1100);

    const usage = await ok("GET", `/orgs/${state.org}/usage`, { token: state.bob });
    const row = usage.totals.find((t) => t.scope_kind === "node" && t.scope_id === state.nodeA.device_id);
    assert.deepEqual([row.up_bytes, row.down_bytes], [700, 400]);
    await fails("POST", "/control/v2/report", { token: state.nodeA.device_token, body: { usage: { up: -1 } } }, 400);
  });

  it("applies the strictest rule across organization, network and node scopes", async () => {
    const org = await ok("PUT", url(), { token: state.admin, body: { scope_kind: "org", traffic_bytes: 1, on_exceed: { kind: "throttle", rate_bps: 2000 } } }, 201);
    const net = await ok("PUT", url(), { token: state.admin, body: { scope_kind: "network", scope_id: state.net, bandwidth_up_bps: 1500 } }, 201);
    state.otherPolicies = [org.id, net.id];

    const throttled = await report(state.nodeB, { up: 10, down: 0, networks: { [state.net]: { up: 10, down: 0 }, "not-mine": { up: 99, down: 99 } } });
    assert.equal(throttled.limit.action, "throttle");
    assert.deepEqual([throttled.limit.up_bps, throttled.limit.down_bps], [1500, 2000]);
    assert.deepEqual(throttled.limit.reasons, ["org:" + state.org]);

    const blocked = await report(state.nodeA, {});
    assert.equal(blocked.limit.action, "block", "a block outranks a throttle");

    const usage = await ok("GET", `/orgs/${state.org}/usage`, { token: state.admin });
    assert.ok(!usage.totals.some((t) => t.scope_id === "not-mine"), "foreign networks are ignored");
    assert.equal(usage.totals.find((t) => t.scope_kind === "network" && t.scope_id === state.net).up_bytes, 10);
  });

  it("updates a policy in place and removing policies restores access", async () => {
    const updated = await ok("PUT", url(), {
      token: state.admin,
      body: { scope_kind: "node", scope_id: state.nodeA.device_id, traffic_bytes: 1_000_000, cycle: { kind: "monthly", day: 1 }, on_exceed: { kind: "block" } },
    });
    assert.equal(updated.id, state.nodePolicy);
    assert.equal(updated.used_bytes, 1100, "usage survives a quota change");
    assert.equal((await report(state.nodeA, {})).limit.action, "throttle", "only the organization throttle remains");

    for (const id of [state.nodePolicy, ...state.otherPolicies]) await ok("DELETE", `${url()}/${id}`, { token: state.admin });
    await fails("DELETE", `${url()}/${state.nodePolicy}`, { token: state.admin }, 404);
    assert.deepEqual((await report(state.nodeA, {})).limit, { action: "allow", up_bps: null, down_bps: null });
    assert.equal((await ok("GET", url(), { token: state.admin })).policies.length, 0);
  });

  it("charts hourly traffic for members and ranks the top networks and nodes", async () => {
    const before = await ok("GET", `/orgs/${state.org}/traffic?hours=6`, { token: state.bob });
    assert.deepEqual([before.hours, before.series.length], [6, 6]);
    assert.equal(before.to - before.from, 5 * 3600);
    assert.ok(before.series.every((point) => point.hour % 3600 === 0));

    await report(state.nodeA, { up: 120, down: 80, networks: { [state.net]: { up: 100, down: 50 } } });
    const after = await ok("GET", `/orgs/${state.org}/traffic?hours=6`, { token: state.admin });
    assert.deepEqual([after.total.up_bytes - before.total.up_bytes, after.total.down_bytes - before.total.down_bytes], [120, 80]);
    const last = after.series.at(-1);
    assert.ok(last.up_bytes >= 120 && last.down_bytes >= 80, "the current hour carries the report");
    assert.ok(after.top.network.find((row) => row.id === state.net).up_bytes >= 100);
    assert.ok(after.top.node.find((row) => row.id === state.nodeA.device_id).up_bytes >= 120);
    assert.ok(after.top.network.length <= 10);

    for (const query of ["hours=0", "hours=1000", "hours=soon"]) {
      await fails("GET", `/orgs/${state.org}/traffic?${query}`, { token: state.bob }, 400);
    }
    await fails("GET", `/orgs/${state.org}/traffic`, { token: state.carol }, 404);
  });
});

describe("device idempotency", () => {
  const key = () => randomUUID();
  const usageOf = async () => {
    const usage = await ok("GET", `/orgs/${state.org}/usage`, { token: state.admin });
    const row = usage.totals.find((t) => t.scope_kind === "node" && t.scope_id === state.nodeB.device_id);
    return [row?.up_bytes ?? 0, row?.down_bytes ?? 0];
  };

  it("returns the first response for a repeated report without crediting usage twice", async () => {
    const start = await usageOf();
    const nonce = key();
    const body = { usage: { up: 1234, down: 5678 } };
    const first = await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body, headers: { "idempotency-key": nonce } });
    const replay = await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body, headers: { "idempotency-key": nonce } });
    assert.deepEqual(replay, first, "a replay returns the stored body");
    assert.deepEqual(await usageOf(), [start[0] + 1234, start[1] + 5678], "the retry does not credit usage again");
    await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body, headers: { "idempotency-key": key() } });
    assert.deepEqual(await usageOf(), [start[0] + 2468, start[1] + 11356], "a different key is a fresh report");
  });

  it("replays a job result instead of reporting a finished job", async () => {
    const base = `/orgs/${state.org}/networks/${state.net}/plugins`;
    const plugin = await ok("POST", base, {
      token: state.bob,
      body: { node_id: state.nodeA.device_id, kind: "wol", name: "idem-wake", config: { mac: "aa-bb-cc-dd-ee-02" } },
    }, 201);
    const job = await ok("POST", `${base}/${plugin.id}/run`, { token: state.bob, body: {} });
    const nonce = key();
    const body = { status: "done", detail: "woken" };
    const first = await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body, headers: { "idempotency-key": nonce } });
    assert.deepEqual(await ok("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body, headers: { "idempotency-key": nonce } }), first);
    await fails("POST", `/control/v2/jobs/${job.id}`, { token: state.nodeA.device_token, body, headers: { "idempotency-key": key() } }, 409, "job_finished");
    await ok("DELETE", `${base}/${plugin.id}`, { token: state.bob });
  });

  it("replays a self-service join and leave", async () => {
    const network = await ok("POST", `/orgs/${state.org}/networks`, { token: state.bob, body: { name: "idem-lab", cidr: "10.147.0.0/24" } }, 201);
    const nonce = key();
    const first = await ok("POST", `/control/v2/networks/${network.id}/join`, { token: state.nodeA.device_token, body: {}, headers: { "idempotency-key": nonce } }, 201);
    assert.deepEqual(await ok("POST", `/control/v2/networks/${network.id}/join`, { token: state.nodeA.device_token, body: {}, headers: { "idempotency-key": nonce } }, 201), first);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.equal(map.networks.filter((n) => n.id === network.id).length, 1, "a replayed join adds one membership");

    const leave = key();
    await ok("DELETE", `/control/v2/networks/${network.id}/leave`, { token: state.nodeA.device_token, headers: { "idempotency-key": leave } });
    await ok("DELETE", `/control/v2/networks/${network.id}/leave`, { token: state.nodeA.device_token, headers: { "idempotency-key": leave } });
    await fails("DELETE", `/control/v2/networks/${network.id}/leave`, { token: state.nodeA.device_token, headers: { "idempotency-key": key() } }, 404, "not_member");
    await ok("DELETE", `/orgs/${state.org}/networks/${network.id}`, { token: state.bob });
  });

  it("rejects malformed keys and keeps keys per device", async () => {
    await fails("POST", "/control/v2/report", { token: state.nodeB.device_token, body: {}, headers: { "idempotency-key": "short" } }, 400, "invalid_idempotency_key");
    await fails("POST", "/control/v2/report", { token: state.nodeB.device_token, body: {}, headers: { "idempotency-key": "bad key with spaces" } }, 400, "invalid_idempotency_key");
    const shared = key();
    await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: {}, headers: { "idempotency-key": shared } });
    await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body: {}, headers: { "idempotency-key": shared } });
    await ok("POST", "/control/v2/report", { token: state.nodeB.device_token, body: {} });
  });
});

describe("temporary devices", () => {
  it("gives a join-key node a lifetime and removes it when it runs out", async () => {
    await fails("POST", `/orgs/${state.org}/join-keys`, { token: state.bob, body: { device_ttl: 31 * 86400 } }, 400);
    const key = await ok("POST", `/orgs/${state.org}/join-keys`, {
      token: state.bob,
      body: { label: "contractor", network_ids: [state.net], max_uses: 1, device_ttl: 2 },
    }, 201);
    const listed = await ok("GET", `/orgs/${state.org}/join-keys`, { token: state.bob });
    assert.equal(listed.keys.find((k) => k.id === key.id).device_ttl, 2, "the lifetime is shown with the key");

    const enrolled = await ok("POST", "/control/v2/enroll", {
      body: { kind: "node", method: "join_key", join_key: key.key, name: "temp-node" },
    }, 201);
    assert.equal(enrolled.status, "active");
    assert.ok(enrolled.expires_at > Math.floor(Date.now() / 1000), "a temporary device carries a deadline");
    await ok("POST", "/control/v2/report", { token: enrolled.device_token, body: {} });

    await new Promise((resolve) => setTimeout(resolve, 3100));
    await fails("POST", "/control/v2/report", { token: enrolled.device_token, body: {} }, 401, "device_expired");
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.bob });
    assert.ok(!nodes.nodes.some((n) => n.id === enrolled.device_id), "the expired device is swept from the list");
    await fails("GET", "/control/v2/map", { token: enrolled.device_token }, 401);
  });

  it("lets a manager set and clear a lifetime on an existing device", async () => {
    const terminal = await ok("POST", "/control/v2/enroll", {
      body: { kind: "terminal", method: "user_login", identifier: "bob@example.com", password: "battery-staple", org_id: state.org, name: "temp-laptop" },
    }, 201);
    await fails("PATCH", `/orgs/${state.org}/terminals/${terminal.device_id}`, { token: state.bob, body: { expires_in: -5 } }, 400);

    const cleared = await ok("PATCH", `/orgs/${state.org}/terminals/${terminal.device_id}`, { token: state.bob, body: { expires_in: 0 } });
    assert.equal(cleared.expires_at, null, "zero clears the lifetime");
    const patched = await ok("PATCH", `/orgs/${state.org}/terminals/${terminal.device_id}`, { token: state.bob, body: { expires_in: 2 } });
    assert.ok(patched.expires_at > 0);
    assert.equal(patched.expires_at, (await ok("GET", `/orgs/${state.org}/terminals`, { token: state.bob })).terminals.find((t) => t.id === terminal.device_id).expires_at);

    const patrol = await ok("POST", "/admin/alerts/patrol", { token: state.admin });
    assert.ok(patrol.expired && typeof patrol.expired.node === "number" && typeof patrol.expired.terminal === "number", "the patrol reports what it swept");

    await new Promise((resolve) => setTimeout(resolve, 3100));
    await fails("POST", "/control/v2/report", { token: terminal.device_token, body: {} }, 401, "device_expired");
    const terminals = await ok("GET", `/orgs/${state.org}/terminals`, { token: state.bob });
    assert.ok(!terminals.terminals.some((t) => t.id === terminal.device_id));
  });
});

describe("billing", () => {
  const billing = (suffix = "") => `/orgs/${state.org}/billing${suffix}`;

  it("lets only the super admin manage the catalogue and validates products", async () => {
    const plan = { code: "team", kind: "plan", name: "Team", price_cents: 5000, months: 1, payload: { networks: 3, nodes: "unlimited", terminals: 10, bandwidth_bps: 1_000_000, features: ["acl"] } };
    await fails("POST", "/admin/products", { token: state.bob, body: plan }, 403);
    await fails("POST", "/admin/products", {}, 401);
    await fails("POST", "/admin/products", { token: state.admin, body: { ...plan, code: "Bad Code" } }, 400);
    await fails("POST", "/admin/products", { token: state.admin, body: { ...plan, kind: "bundle" } }, 400, "invalid_kind");
    await fails("POST", "/admin/products", { token: state.admin, body: { ...plan, code: "broken", payload: { networks: "lots" } } }, 400);
    await fails("POST", "/admin/products", { token: state.admin, body: { ...plan, price_cents: -1 } }, 400);
    state.plan = await ok("POST", "/admin/products", { token: state.admin, body: plan }, 201);
    state.addon = await ok("POST", "/admin/products", {
      token: state.admin,
      body: { code: "extra-net", kind: "addon", name: "Extra networks", price_cents: 1000, months: 0, payload: { kind: "networks", amount: 2 } },
    }, 201);
    await fails("POST", "/admin/products", { token: state.admin, body: plan }, 409, "code_taken");

    const draft = await ok("POST", "/admin/products", { token: state.admin, body: { ...plan, code: "draft", name: "Draft", active: false } }, 201);
    const visible = await ok("GET", "/billing/products", { token: state.bob });
    assert.deepEqual(visible.products.map((p) => p.code).sort(), ["extra-net", "team"]);
    await ok("PATCH", `/admin/products/${draft.id}`, { token: state.admin, body: { active: true, price_cents: 1 } });
    assert.equal((await ok("GET", "/billing/products", { token: state.bob })).products.length, 3);
    await ok("PATCH", `/admin/products/${draft.id}`, { token: state.admin, body: { active: false } });
  });

  it("limits billing pages to billing roles and starts with an empty wallet", async () => {
    await fails("GET", billing(), { token: state.bob }, 403);
    await fails("POST", billing("/purchase"), { token: state.bob, body: { product_id: state.plan.id } }, 403);
    const start = await ok("GET", billing(), { token: state.admin });
    assert.equal(start.balance_cents, 0);
    assert.equal(start.enforce, false);
    assert.deepEqual(start.subscriptions, []);
    await fails("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.plan.id } }, 402, "insufficient_balance");
  });

  it("tops up with manual adjustments and one-time redeem codes", async () => {
    await fails("POST", `/admin/orgs/${state.org}/wallet`, { token: state.bob, body: { cents: 100 } }, 403);
    await fails("POST", `/admin/orgs/${state.org}/wallet`, { token: state.admin, body: { cents: 0 } }, 400);
    await fails("POST", `/admin/orgs/${state.org}/wallet`, { token: state.admin, body: { cents: -1 } }, 402, "insufficient_balance");
    assert.equal((await ok("POST", `/admin/orgs/${state.org}/wallet`, { token: state.admin, body: { cents: 10000, note: "invoice 7" } })).balance_cents, 10000);

    const code = await ok("POST", "/admin/redeem-codes", { token: state.admin, body: { cents: 2500, max_uses: 1, note: "promo" } }, 201);
    assert.match(code.code, /^FTR-/);
    await fails("POST", "/admin/redeem-codes", { token: state.admin, body: { cents: 5, code: code.code } }, 409, "code_taken");
    await fails("POST", billing("/redeem"), { token: state.bob, body: { code: code.code } }, 403);
    await fails("POST", billing("/redeem"), { token: state.admin, body: { code: "FTR-NOPE" } }, 400, "invalid_code");
    const redeemed = await ok("POST", billing("/redeem"), { token: state.admin, body: { code: code.code } });
    assert.deepEqual([redeemed.credited_cents, redeemed.balance_cents], [2500, 12500]);
    await fails("POST", billing("/redeem"), { token: state.admin, body: { code: code.code } }, 409, "already_redeemed");

    const expired = await ok("POST", "/admin/redeem-codes", { token: state.admin, body: { cents: 100, expires_in: 1 } }, 201);
    await new Promise((r) => setTimeout(r, 2100));
    await fails("POST", billing("/redeem"), { token: state.admin, body: { code: expired.code } }, 400, "code_expired");
    const listed = await ok("GET", "/admin/redeem-codes", { token: state.admin });
    assert.ok(listed.codes.every((c) => c.code === undefined && c.code_hash === undefined), "codes are never listed in clear");
    assert.equal(listed.codes.find((c) => c.id === code.id).used_count, 1);
  });

  it("charges the wallet for plans and add-ons and records ledger entries", async () => {
    await fails("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.plan.id, qty: 2 } }, 400);
    await fails("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.addon.id, periods: 2 } }, 400);
    await fails("POST", billing("/purchase"), { token: state.admin, body: { product_id: "nope" } }, 404, "product_not_found");

    const plan = await ok("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.plan.id, periods: 2 } }, 201);
    assert.deepEqual([plan.subtotal_cents, plan.total_cents, plan.balance_cents], [10000, 10000, 2500]);
    await fails("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.addon.id, qty: 3 } }, 402, "insufficient_balance");
    assert.equal((await ok("GET", billing(), { token: state.admin })).balance_cents, 2500, "a failed purchase leaves the wallet untouched");
    const addon = await ok("POST", billing("/purchase"), { token: state.admin, body: { product_id: state.addon.id, qty: 2 } }, 201);
    assert.equal(addon.balance_cents, 500);

    const ledger = await ok("GET", billing("/ledger"), { token: state.admin });
    assert.deepEqual(ledger.entries.map((e) => [e.kind, e.delta_cents, e.balance_after]), [["purchase", -2000, 500], ["purchase", -10000, 2500], ["redeem", 2500, 12500], ["adjust", 10000, 10000]]);
    const orders = await ok("GET", billing("/orders"), { token: state.admin });
    assert.deepEqual(orders.orders.map((o) => [o.product_name, o.total_cents]), [["Extra networks", 2000], ["Team", 10000]]);
  });

  it("merges plans and add-ons into entitlements", async () => {
    const summary = await ok("GET", billing(), { token: state.admin });
    assert.equal(summary.entitlements.networks, 7, "3 from the plan plus 2 x 2 from the add-on");
    assert.equal(summary.entitlements.nodes, "unlimited");
    assert.equal(summary.entitlements.terminals, 10);
    assert.deepEqual(summary.entitlements.features, ["acl"]);
    assert.equal(summary.subscriptions.length, 2);
    assert.ok(summary.subscriptions.every((s) => s.active));
    const plan = summary.subscriptions.find((s) => s.kind === "plan");
    assert.equal(plan.expires_at - plan.starts_at, 2 * 30 * 86400);
    assert.equal(summary.subscriptions.find((s) => s.kind === "addon").expires_at, null);
    assert.ok(summary.usage.networks >= 1);
  });

  it("enforces quotas and bandwidth only when billing enforcement is on", async () => {
    await fails("PUT", "/admin/settings", { token: state.bob, body: { key: "billing_enforce", value: "1" } }, 403);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "nope", value: "1" } }, 400, "invalid_setting");
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_enforce", value: "yes" } }, 400);
    await fails("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_default_entitlements", value: "{\"networks\":\"many\"}" } }, 400);

    const poor = await ok("POST", "/orgs", { token: state.admin, body: { name: "Free tier", slug: "free-tier" } }, 201);
    const net = (name, cidr) => ok("POST", `/orgs/${poor.id}/networks`, { token: state.admin, body: { name, cidr } }, 201);
    await net("before", "10.50.0.0/24");

    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_enforce", value: "1" } });
    await fails("POST", `/orgs/${poor.id}/networks`, { token: state.admin, body: { name: "blocked", cidr: "10.51.0.0/24" } }, 402, "quota_exceeded");

    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_default_entitlements", value: "{\"networks\":2}" } });
    await net("within-free-tier", "10.52.0.0/24");
    await fails("POST", `/orgs/${poor.id}/networks`, { token: state.admin, body: { name: "third", cidr: "10.53.0.0/24" } }, 402, "quota_exceeded");
    await fails("POST", "/control/v2/enroll", { body: { kind: "node", method: "pending", org_id: poor.id, name: "x" } }, 403);

    const settings = await ok("GET", "/admin/settings", { token: state.admin });
    assert.equal(settings.settings.billing_enforce, "1");
    assert.equal(settings.settings.billing_default_entitlements, "{\"networks\":2}");

    const capped = await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: {} });
    assert.deepEqual(capped.limit, { action: "allow", up_bps: 1_000_000, down_bps: 1_000_000 });

    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_enforce", value: "0" } });
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "billing_default_entitlements", value: "{}" } });
    await net("unlimited-again", "10.54.0.0/24");
    const uncapped = await ok("POST", "/control/v2/report", { token: state.nodeA.device_token, body: {} });
    assert.deepEqual(uncapped.limit, { action: "allow", up_bps: null, down_bps: null });
  });
});

describe("payment gateway (epay)", () => {
  const KEY = "gateway-secret";
  const sign = (params) =>
    createHash("md5")
      .update(Object.keys(params).sort().filter((k) => params[k] !== "" && k !== "sign" && k !== "sign_type").map((k) => `${k}=${params[k]}`).join("&") + KEY)
      .digest("hex");
  const setting = (key, value, token = state.admin) => call("PUT", "/admin/settings", { token, body: { key, value } });
  const balance = async () => (await ok("GET", `/orgs/${state.org}/billing`, { token: state.admin })).balance_cents;
  const notification = (payment, extra = {}) => {
    const fields = { pid: "1001", trade_no: `T${payment.payment_id.slice(0, 8)}`, out_trade_no: payment.payment_id, type: "alipay", name: "FastTier top-up", money: "12.34", trade_status: "TRADE_SUCCESS", ...extra };
    return { ...fields, sign: sign(fields), sign_type: "MD5" };
  };
  const notify = (fields, method = "GET") => {
    const query = new URLSearchParams(Object.entries(fields).filter(([, v]) => v !== undefined)).toString();
    return method === "GET"
      ? fetch(`${P}/payments/epay/notify?${query}`).then(async (r) => ({ status: r.status, text: await r.text() }))
      : fetch(`${P}/payments/epay/notify`, { method, headers: { "content-type": "application/x-www-form-urlencoded" }, body: query }).then(async (r) => ({ status: r.status, text: await r.text() }));
  };

  it("offers no provider until the super admin configures one", async () => {
    assert.deepEqual((await ok("GET", "/billing/providers", { token: state.admin })).providers, []);
    await fails("POST", `/orgs/${state.org}/billing/topup`, { token: state.admin, body: { provider: "epay", cents: 500 } }, 400, "provider_unavailable");
    assert.equal((await setting("epay_url", "https://pay.example.com/", state.bob)).status, 403);
    assert.equal((await setting("epay_url", "pay.example.com")).status, 400);
    for (const [key, value] of [["public_url", "https://fasttier.example.com"], ["epay_url", "https://pay.example.com/"], ["epay_pid", "1001"], ["epay_key", KEY]]) {
      assert.equal((await setting(key, value)).status, 200, key);
    }
    const shown = await ok("GET", "/admin/settings", { token: state.admin });
    assert.equal(shown.settings.epay_key, "********", "the gateway key is never returned");
    assert.equal(shown.settings.epay_pid, "1001");
    assert.deepEqual((await ok("GET", "/billing/providers", { token: state.admin })).providers, [{ id: "epay", channels: ["alipay", "wxpay", "qqpay"] }]);
  });

  it("validates top-up requests and signs the redirect URL", async () => {
    const topup = (body, token = state.admin) => call("POST", `/orgs/${state.org}/billing/topup`, { token, body });
    assert.equal((await topup({ provider: "epay", cents: 500 }, state.bob)).status, 403);
    assert.equal((await topup({ provider: "stripe", cents: 500 })).status, 400);
    assert.equal((await topup({ provider: "epay", cents: 500, channel: "cash" })).status, 400);
    assert.equal((await topup({ provider: "epay", cents: 0 })).status, 400);
    assert.equal((await topup({ provider: "epay", cents: 12.5 })).status, 400);

    const created = await ok("POST", `/orgs/${state.org}/billing/topup`, { token: state.admin, body: { provider: "epay", channel: "alipay", cents: 1234 } }, 201);
    state.payment = created;
    const url = new URL(created.pay_url);
    assert.equal(`${url.origin}${url.pathname}`, "https://pay.example.com/submit.php");
    const sent = Object.fromEntries(url.searchParams);
    assert.equal(sent.money, "12.34");
    assert.equal(sent.out_trade_no, created.payment_id);
    assert.equal(sent.notify_url, `https://fasttier.example.com/api/platform/v1/payments/epay/notify`);
    assert.equal(sent.sign, sign(sent), "the signature matches an independent MD5");
    const listed = await ok("GET", `/orgs/${state.org}/billing/payments`, { token: state.admin });
    assert.deepEqual(listed.payments.map((p) => [p.id, p.status, p.amount_cents]), [[created.payment_id, "pending", 1234]]);
  });

  it("credits the wallet exactly once for a valid notification", async () => {
    const before = await balance();
    const good = notification(state.payment);

    for (const bad of [
      { ...good, sign: "0".repeat(32) },
      { ...good, money: "0.01" },
      { ...good, pid: "9999" },
      { ...good, out_trade_no: "missing" },
      { ...good, sign: undefined },
    ]) {
      const refused = await notify(bad);
      assert.deepEqual([refused.status, refused.text], [400, "fail"], JSON.stringify(bad));
    }
    assert.equal(await balance(), before, "refused notifications do not credit anything");

    const pending = notification(state.payment, { trade_status: "WAIT_BUYER_PAY" });
    assert.deepEqual(await notify(pending), { status: 200, text: "success" });
    assert.equal(await balance(), before, "an unfinished trade does not credit");

    assert.deepEqual(await notify(good), { status: 200, text: "success" });
    assert.equal(await balance(), before + 1234);
    assert.deepEqual(await notify(good), { status: 200, text: "success" }, "a replay is acknowledged");
    assert.deepEqual(await notify(good, "POST"), { status: 200, text: "success" }, "form POST is accepted too");
    assert.equal(await balance(), before + 1234, "and never credited twice");

    const [payment] = (await ok("GET", `/orgs/${state.org}/billing/payments`, { token: state.admin })).payments;
    assert.equal(payment.status, "paid");
    assert.ok(payment.paid_at);
    const ledger = await ok("GET", `/orgs/${state.org}/billing/ledger?limit=1`, { token: state.admin });
    assert.deepEqual([ledger.entries[0].kind, ledger.entries[0].delta_cents], ["topup", 1234]);
  });
});

describe("payment gateway (stripe)", () => {
  const SECRET = "sk_test_fasttier";
  const WEBHOOK_SECRET = "whsec_fasttier";
  const AMOUNT = 2500;
  const sessions = [];
  let server;
  let gateway;

  const setting = (key, value, token = state.admin) => call("PUT", "/admin/settings", { token, body: { key, value } });
  const balance = async () => (await ok("GET", `/orgs/${state.org}/billing`, { token: state.admin })).balance_cents;
  const nowSeconds = () => Math.floor(Date.now() / 1000);
  const eventFor = (payment, over = {}, type = "checkout.session.completed") => ({
    id: "evt_fasttier",
    object: "event",
    type,
    data: { object: { id: "cs_test_fasttier", object: "checkout.session", client_reference_id: payment.payment_id, amount_total: AMOUNT, currency: "cny", payment_status: "paid", ...over } },
  });
  const signed = (event, { secret = WEBHOOK_SECRET, timestamp = nowSeconds() } = {}) => {
    const raw = typeof event === "string" ? event : JSON.stringify(event);
    return { raw, header: `t=${timestamp},v1=${createHmac("sha256", secret).update(`${timestamp}.${raw}`).digest("hex")}` };
  };
  const webhook = (raw, header) =>
    fetch(`${P}/payments/stripe/webhook`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(header ? { "stripe-signature": header } : {}) },
      body: raw,
    }).then(async (response) => ({ status: response.status, data: await response.json().catch(() => null) }));

  before(async () => {
    server = createServer((request, response) => {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        sessions.push({ path: request.url, auth: request.headers.authorization, form: Object.fromEntries(new URLSearchParams(body)) });
        const id = `cs_test_${sessions.length}`;
        response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id, object: "checkout.session", url: `https://checkout.stripe.test/${id}` }));
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    gateway = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => server.close());

  it("validates the gateway settings before listing the provider", async () => {
    assert.deepEqual((await ok("GET", "/billing/providers", { token: state.admin })).providers.map((p) => p.id), ["epay"]);
    assert.equal((await setting("stripe_secret", SECRET, state.bob)).status, 403);
    assert.equal((await setting("stripe_base_url", "stripe.example.com")).status, 400);
    assert.equal((await setting("stripe_currency", "CNY")).status, 400);
    assert.equal((await setting("stripe_currency", "cnyx")).status, 400);

    for (const [key, value] of [["stripe_secret", SECRET], ["stripe_webhook_secret", WEBHOOK_SECRET], ["stripe_base_url", `${gateway}/`]]) {
      assert.equal((await setting(key, value)).status, 200, key);
    }
    const shown = await ok("GET", "/admin/settings", { token: state.admin });
    assert.equal(shown.settings.stripe_secret, "********", "the API secret is never returned");
    assert.equal(shown.settings.stripe_webhook_secret, "********");
    assert.deepEqual((await ok("GET", "/billing/providers", { token: state.admin })).providers.map((p) => [p.id, p.channels]), [
      ["epay", ["alipay", "wxpay", "qqpay"]],
      ["stripe", ["card"]],
    ]);
  });

  it("opens a Checkout Session for a card top-up", async () => {
    const topup = (body, token = state.admin) => call("POST", `/orgs/${state.org}/billing/topup`, { token, body });
    assert.equal((await topup({ provider: "stripe", cents: 2500 }, state.bob)).status, 403);
    assert.equal((await topup({ provider: "stripe", cents: 2500, channel: "alipay" })).status, 400);
    assert.equal((await topup({ provider: "stripe", cents: 0 })).status, 400);

    const created = await ok("POST", `/orgs/${state.org}/billing/topup`, { token: state.admin, body: { provider: "stripe", cents: 2500 } }, 201);
    state.stripePayment = created;
    assert.equal(created.pay_url, "https://checkout.stripe.test/cs_test_1");

    const [call_] = sessions;
    assert.equal(call_.path, "/v1/checkout/sessions");
    assert.equal(call_.auth, `Bearer ${SECRET}`);
    assert.equal(call_.form.mode, "payment");
    assert.equal(call_.form.client_reference_id, created.payment_id);
    assert.equal(call_.form["line_items[0][price_data][currency]"], "cny", "the default currency is cny");
    assert.equal(call_.form["line_items[0][price_data][unit_amount]"], "2500", "amounts stay in minor units");
    assert.equal(call_.form.success_url, "https://fasttier.example.com/#/p/billing?paid=1");

    const [payment] = (await ok("GET", `/orgs/${state.org}/billing/payments`, { token: state.admin })).payments;
    assert.deepEqual([payment.id, payment.provider, payment.channel, payment.status, payment.amount_cents], [created.payment_id, "stripe", "card", "pending", 2500]);
  });

  it("records a failed payment when the gateway is unreachable", async () => {
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "stripe_base_url", value: "http://127.0.0.1:1" } });
    const refused = await call("POST", `/orgs/${state.org}/billing/topup`, { token: state.admin, body: { provider: "stripe", cents: 700 } });
    assert.deepEqual([refused.status, refused.data?.error?.code], [502, "stripe_unavailable"]);
    await ok("PUT", "/admin/settings", { token: state.admin, body: { key: "stripe_base_url", value: `${gateway}/` } });

    const payments = (await ok("GET", `/orgs/${state.org}/billing/payments`, { token: state.admin })).payments;
    assert.equal(payments[0].status, "failed");
    assert.equal(payments[0].amount_cents, 700);
    assert.equal(payments[1].status, "pending", "the earlier session is untouched");
  });

  it("verifies the webhook signature and credits the wallet exactly once", async () => {
    const pending = state.stripePayment;
    const before = await balance();
    const good = eventFor(pending);

    for (const [label, delivery] of [
      ["missing signature", { raw: JSON.stringify(good) }],
      ["forged digest", signed(good, { secret: "wrong-secret" })],
      ["stale timestamp", signed(good, { timestamp: nowSeconds() - 3600 })],
      ["unsigned fields", { raw: JSON.stringify(good), header: `t=${nowSeconds()}` }],
    ]) {
      const refused = await webhook(delivery.raw, delivery.header);
      assert.deepEqual([refused.status, refused.data?.error?.code], [400, "invalid_signature"], label);
    }
    assert.equal(await balance(), before, "refused deliveries never credit");

    const unknown = signed(eventFor(pending, { client_reference_id: "missing" }));
    const missing = await webhook(unknown.raw, unknown.header);
    assert.deepEqual([missing.status, missing.data?.error?.code], [404, "payment_not_found"]);
    for (const over of [{ amount_total: 1 }, { currency: "usd" }]) {
      const mismatched = signed(eventFor(pending, over));
      const refused = await webhook(mismatched.raw, mismatched.header);
      assert.deepEqual([refused.status, refused.data?.error?.code], [400, "amount_mismatch"], JSON.stringify(over));
    }
    const other = signed(eventFor(pending, {}, "payment_intent.succeeded"));
    assert.deepEqual((await webhook(other.raw, other.header)).data, { ok: true, ignored: true }, "unrelated events are acknowledged");
    const unpaid = signed(eventFor(pending, { payment_status: "unpaid" }));
    assert.deepEqual((await webhook(unpaid.raw, unpaid.header)).data, { ok: true, ignored: true });
    assert.equal(await balance(), before, "nothing credited yet");

    const paid = signed(good);
    assert.deepEqual(await webhook(paid.raw, paid.header), { status: 200, data: { ok: true } });
    assert.equal(await balance(), before + 2500);
    assert.deepEqual(await webhook(paid.raw, paid.header), { status: 200, data: { ok: true } }, "a replay is acknowledged");
    assert.equal(await balance(), before + 2500, "and never credited twice");

    const payments = (await ok("GET", `/orgs/${state.org}/billing/payments`, { token: state.admin })).payments;
    const payment = payments.find((row) => row.id === pending.payment_id);
    assert.equal(payment.status, "paid");
    assert.ok(payment.paid_at);
    assert.ok(payment.paid_at);
    const ledger = await ok("GET", `/orgs/${state.org}/billing/ledger?limit=1`, { token: state.admin });
    assert.deepEqual([ledger.entries[0].kind, ledger.entries[0].delta_cents], ["topup", 2500]);
  });
});

describe("platform directory", () => {
  it("lists tenants, accounts and orders for the super admin only", async () => {
    for (const path of ["/admin/orgs", "/admin/users", "/admin/orders"]) {
      await fails("GET", path, {}, 401);
      await fails("GET", path, { token: state.bob }, 403);
    }
    const orgs = await ok("GET", "/admin/orgs", { token: state.admin });
    const org = orgs.orgs.find((row) => row.id === state.org);
    assert.ok(org, JSON.stringify(orgs.orgs));
    assert.deepEqual([org.slug, org.name, org.hidden], ["acme", "Acme", false]);
    assert.ok(org.members >= 1);
    assert.ok(org.networks >= 1, "the network count follows the tenant");
    assert.ok(org.balance_cents >= 0);
    assert.ok(orgs.orgs.some((row) => row.slug === "secret-lab" && row.hidden === true), "hidden tenants are listed too");
    assert.deepEqual((await ok("GET", "/admin/orgs?q=secret", { token: state.admin })).orgs.map((row) => row.slug), ["secret-lab"]);
    assert.equal((await ok("GET", "/admin/orgs?q=nothing", { token: state.admin })).total, 0);

    const users = await ok("GET", "/admin/users", { token: state.admin });
    assert.equal(users.users.find((row) => row.id === state.adminId).is_super_admin, true);
    assert.ok(users.users.some((row) => row.id === state.bobId));
    assert.deepEqual((await ok("GET", "/admin/users?q=bob@example.com", { token: state.admin })).users.map((row) => row.id), [state.bobId]);
    assert.equal((await ok("GET", "/admin/users?q=nobody-here", { token: state.admin })).total, 0);

    const orders = await ok("GET", "/admin/orders", { token: state.admin });
    assert.ok(orders.orders.some((row) => row.org_id === state.org && row.org_name === "Acme" && row.product_name === "Team"));
    const searched = await ok("GET", "/admin/orders?q=team", { token: state.admin });
    assert.ok(searched.orders.length >= 1);
    assert.ok(searched.orders.every((row) => row.product_name === "Team"));
  });

  it("suspends an account and revokes its access", async () => {
    const created = await ok("POST", "/auth/register", { body: { email: "suspend@example.com", password: "suspend-pass-1" } }, 201);
    await fails("PATCH", `/admin/users/${created.user.id}`, { token: state.bob, body: { status: "disabled" } }, 403);
    await fails("PATCH", `/admin/users/${created.user.id}`, { token: state.admin, body: { status: "gone" } }, 400, "invalid_request");
    await fails("PATCH", `/admin/users/${state.adminId}`, { token: state.admin, body: { status: "disabled" } }, 400, "self_target");
    await fails("PATCH", "/admin/users/missing", { token: state.admin, body: { status: "disabled" } }, 404, "user_not_found");

    assert.deepEqual((await ok("PATCH", `/admin/users/${created.user.id}`, { token: state.admin, body: { status: "disabled" } })).user.status, "disabled");
    await fails("GET", "/me", { token: created.token }, 401);
    await fails("POST", "/auth/login", { body: { identifier: "suspend@example.com", password: "suspend-pass-1" } }, 401, "invalid_credentials");
    const suspended = (await ok("GET", "/admin/users?q=suspend@example.com", { token: state.admin })).users;
    assert.deepEqual(suspended.map((row) => row.status), ["disabled"]);

    await ok("PATCH", `/admin/users/${created.user.id}`, { token: state.admin, body: { status: "active" } });
    await ok("POST", "/auth/login", { body: { identifier: "suspend@example.com", password: "suspend-pass-1" } });
  });
});

describe("audit log and cleanup", () => {
  it("records administrative actions for admins and auditors only", async () => {
    const logs = await ok("GET", `/orgs/${state.org}/audit?limit=200`, { token: state.admin });
    const actions = logs.logs.map((l) => l.action);
    for (const expected of ["network.create", "acl.update", "device.enroll", "node.approve", "device.replace"]) {
      assert.ok(actions.includes(expected), `missing ${expected} in ${actions.join(",")}`);
    }
    await fails("GET", `/orgs/${state.org}/audit`, { token: state.bob }, 403);
    await ok("PATCH", `/orgs/${state.org}/members/${state.bobId}`, { token: state.admin, body: { role: "auditor" } });
    await ok("GET", `/orgs/${state.org}/audit`, { token: state.bob });
  });

  it("elects one subnet gateway, fences previous owners and withdraws after both leave", async () => {
    const admin = { token: state.admin };
    const [primary, backup] = [state.nodeA, state.nodeB];
    const net = await ok("POST", `/orgs/${state.org}/networks`, { ...admin, body: { name: "Redundant subnet", cidr: "10.218.41.0/24" } }, 201);
    const base = `/orgs/${state.org}/networks/${net.id}`;
    const join = node => ok("POST", `/orgs/${state.org}/nodes/${node.device_id}/networks`, { ...admin, body: { network_id: net.id } }, 201);
    const leave = node => ok("DELETE", `/control/v2/networks/${net.id}/leave`, { token: node.device_token });
    const map = async node => (await ok("GET", "/control/v2/map", { token: node.device_token })).networks.find(n => n.id === net.id);
    await join(primary);
    await join(backup);
    await map(primary);
    const body = { cidr: "192.168.53.0/24", via_node_id: primary.device_id, backup_node_id: backup.device_id, approved: true };
    await fails("POST", `${base}/routes`, { ...admin, body: { ...body, backup_node_id: primary.device_id } }, 400, "duplicate_gateway");
    const route = await ok("POST", `${base}/routes`, { ...admin, body }, 201);
    const current = async () => (await ok("GET", `${base}/routes`, admin)).routes[0];
    const receipt = (node, generation, status) => ok("POST", "/control/v2/report", { token: node.device_token, body: { route_receipts: [{ id: route.id, generation, status }] } });
    const [first] = (await map(backup)).routes;
    assert.equal(first.via_node_id, primary.device_id);
    await leave(primary);
    assert.equal(await map(primary), undefined);
    const taken = (await map(backup)).routes;
    assert.deepEqual(taken.map(r => r.via_node_id), [backup.device_id]);
    assert.ok(taken[0].generation > first.generation);
    await receipt(backup, taken[0].generation, "applied");
    await receipt(primary, taken[0].generation, "failed");
    assert.equal((await current()).receipt_status, "applied");
    await leave(backup);
    assert.equal((await current()).forwarding_node_id, null);
    await join(primary);
    await join(backup);
    const restored = (await map(backup)).routes;
    assert.deepEqual(restored.map(r => r.via_node_id), [primary.device_id]);
    await receipt(primary, first.generation, "failed");
    const final = await current();
    assert.equal(final.forwarding_node_id, primary.device_id);
    assert.ok(final.generation > final.receipt_generation);
    assert.equal(final.receipt_status, "applied");
    await ok("DELETE", base, admin);
  });

  it("removing a member removes their terminals", async () => {
    await ok("DELETE", `/orgs/${state.org}/members/${state.bobId}`, { token: state.admin });
    const terminals = await ok("GET", `/orgs/${state.org}/terminals`, { token: state.admin });
    assert.equal(terminals.terminals.length, 0);
    const nodes = await ok("GET", `/orgs/${state.org}/nodes`, { token: state.admin });
    assert.ok(nodes.nodes.every((n) => n.owner_user_id !== state.bobId));
  });

  it("deleting a network releases its addresses", async () => {
    await ok("DELETE", `/orgs/${state.org}/networks/${state.net}`, { token: state.admin });
    const list = await ok("GET", `/orgs/${state.org}/networks`, { token: state.admin });
    assert.equal(list.networks.length, 0);
    const map = await ok("GET", "/control/v2/map", { token: state.nodeA.device_token });
    assert.deepEqual(map.networks, []);
  });
});
