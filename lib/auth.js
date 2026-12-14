// Pure credential helpers: password hashing, cookie signing, CSRF, throttling.
// Nothing here touches the filesystem or the Host so every branch is unit-testable.
import crypto from "node:crypto";

/** scrypt cost. N=2^15 keeps a login under ~100 ms on a phone-class CPU. */
const SCRYPT = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  keylen: 32,
  saltBytes: 16,
  maxmem: 64 * 1024 * 1024,
});

/** `scrypt$N$r$p$salt$hash`, all integers and both blobs in base64url. */
export function hashPassword(password, params = SCRYPT) {
  const value = String(password ?? "");
  if (!value) throw new Error("password must not be empty");
  const salt = crypto.randomBytes(params.saltBytes);
  const hash = crypto.scryptSync(value, salt, params.keylen, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: params.maxmem,
  });
  return [
    "scrypt",
    params.N,
    params.r,
    params.p,
    salt.toString("base64url"),
    hash.toString("base64url"),
  ].join("$");
}

function parseHash(stored) {
  const parts = String(stored ?? "").split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return null;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return null;
  try {
    return {
      N,
      r,
      p,
      salt: Buffer.from(parts[4], "base64url"),
      hash: Buffer.from(parts[5], "base64url"),
    };
  } catch {
    return null;
  }
}


/** Top-of-the-list passwords people actually type; length alone is not the point. */
const WEAK_PASSWORDS = new Set([
  "12345678", "123456789", "1234567890", "password", "password1", "password123",
  "qwertyui", "qwerty123", "1q2w3e4r", "abc12345", "abcd1234", "11111111",
  "00000000", "88888888", "66666666", "12341234", "12312312", "iloveyou",
  "admin123", "changeme", "letmein1", "passw0rd", "aa123456", "woaini1314",
]);

/**
 * Empty string means acceptable; anything else is the message to show.
 * Kept next to the hashing so the UI, the HTTP API and the CLI agree.
 */
export function validatePassword(password, username) {
  const value = String(password ?? "");
  if (value.length < 8) return "密码至少 8 位";
  if (value.length > 256) return "密码过长";
  const lower = value.toLowerCase();
  const name = String(username ?? "").trim().toLowerCase();
  if (name && lower === name) return "密码不能与用户名相同";
  if (name && lower.includes(name) && name.length >= 3) return "密码不能包含用户名";
  if (WEAK_PASSWORDS.has(lower)) return "密码过于常见，请换一个";
  if (/^(.)\1+$/.test(value)) return "密码不能是重复字符";
  return "";
}

/** Constant-time password check; a malformed stored hash never matches. */
export function verifyPassword(password, stored) {
  const parsed = parseHash(stored);
  if (!parsed || parsed.hash.length === 0) return false;
  const candidate = crypto.scryptSync(String(password ?? ""), parsed.salt, parsed.hash.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem: SCRYPT.maxmem,
  });
  return candidate.length === parsed.hash.length && crypto.timingSafeEqual(candidate, parsed.hash);
}

function mac(secret, text) {
  return crypto.createHmac("sha256", secret).update(text).digest("base64url");
}

/**
 * Sign `{v,u,iat,exp,jti}` into `<payload>.<mac>`.
 * The cookie carries no password material; only the username and lifetime.
 */
export function signCookie({ username, secret, maxAgeDays = 30, now = Date.now(), epoch = 0, userVersion = 0 }) {
  if (!secret) throw new Error("cookie secret is required");
  const issuedAt = now;
  const expiresAt = now + Math.max(1, maxAgeDays) * 24 * 60 * 60 * 1000;
  const payload = {
    v: 1,
    u: String(username ?? ""),
    e: Number.isInteger(epoch) ? epoch : 0,
    uv: Number.isInteger(userVersion) ? userVersion : 0,
    iat: issuedAt,
    exp: expiresAt,
    jti: crypto.randomBytes(9).toString("base64url"),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return { value: `${body}.${mac(secret, body)}`, payload };
}

/** Verify signature, shape and expiry. Returns the payload or null. */
export function verifyCookie(value, secret, now = Date.now()) {
  if (!value || !secret) return null;
  const text = String(value);
  const cut = text.lastIndexOf(".");
  if (cut <= 0) return null;
  const body = text.slice(0, cut);
  const signature = text.slice(cut + 1);
  const expected = mac(secret, body);
  const a = Buffer.from(signature, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (!payload || payload.v !== 1 || typeof payload.u !== "string") return null;
  if (!Number.isInteger(payload.exp) || payload.exp <= now) return null;
  return payload;
}

/**
 * Header lookup that works for both shapes the Host hands us: a node
 * `IncomingMessage.headers` record and a WHATWG `Headers` instance (the
 * authorization event passes the latter, and it has no plain properties).
 */
export function headerValue(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") {
    const value = headers.get(name);
    if (value !== null && value !== undefined) return String(value);
  }
  const lower = String(name).toLowerCase();
  const direct = headers[lower] ?? headers[name];
  if (direct !== undefined) return Array.isArray(direct) ? direct.join("; ") : String(direct);
  return "";
}

/** Read a cookie value out of a node HTTP / Fetch header bag. */
export function readCookie(headers, name) {
  const text = headerValue(headers, "cookie");
  if (!text) return "";
  for (const piece of text.split(";")) {
    const at = piece.indexOf("=");
    if (at < 0) continue;
    if (piece.slice(0, at).trim() !== name) continue;
    return decodeURIComponent(piece.slice(at + 1).trim());
  }
  return "";
}

/** `Basic base64(user:pass)` → `{ username, password }` or null. */
export function parseBasicAuth(headers) {
  const text = headerValue(headers, "authorization");
  const match = /^Basic\s+(.+)$/i.exec(text.trim());
  if (!match) return null;
  let decoded;
  try {
    decoded = Buffer.from(match[1], "base64").toString("utf8");
  } catch {
    return null;
  }
  const cut = decoded.indexOf(":");
  if (cut < 0) return null;
  return { username: decoded.slice(0, cut), password: decoded.slice(cut + 1) };
}

/** Short-lived HMAC for the login form; bound to the client address. */
export function makeCsrf(secret, address, now = Date.now()) {
  const stamp = Math.floor(now / 1000);
  return `${stamp}.${mac(secret, `csrf:${address}:${stamp}`)}`;
}

export function checkCsrf(secret, address, token, now = Date.now(), ttlSeconds = 1800) {
  const text = String(token ?? "");
  const cut = text.indexOf(".");
  if (cut <= 0) return false;
  const stamp = Number(text.slice(0, cut));
  if (!Number.isFinite(stamp)) return false;
  if (Math.abs(Math.floor(now / 1000) - stamp) > ttlSeconds) return false;
  const expected = mac(secret, `csrf:${address}:${stamp}`);
  const a = Buffer.from(text.slice(cut + 1), "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * Failure counter with a lockout window, keyed by client address.
 * `now` is injectable so tests do not sleep.
 */
export function createLimiter({ maxFailures = 5, lockoutMs = 5 * 60 * 1000, now = Date.now } = {}) {
  const rows = new Map();
  const row = (key) => {
    let hit = rows.get(key);
    if (!hit) {
      hit = { failures: 0, lockedUntil: 0 };
      rows.set(key, hit);
    }
    return hit;
  };
  return {
    /** Remaining lock in ms, 0 when the key may try again. */
    lockedFor(key) {
      const hit = rows.get(key);
      if (!hit) return 0;
      const left = hit.lockedUntil - now();
      if (left <= 0) return 0;
      return left;
    },
    fail(key) {
      const hit = row(key);
      hit.failures += 1;
      if (hit.failures >= maxFailures) {
        hit.failures = 0;
        hit.lockedUntil = now() + lockoutMs;
      }
      return hit;
    },
    succeed(key) {
      rows.delete(key);
    },
    reset() {
      rows.clear();
    },
    size() {
      return rows.size;
    },
  };
}

/** Minimal escaping for text interpolated into the login page. */
export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
