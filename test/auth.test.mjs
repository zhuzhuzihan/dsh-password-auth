import test from "node:test";
import assert from "node:assert/strict";
import {
  checkCsrf,
  createLimiter,
  escapeHtml,
  hashPassword,
  makeCsrf,
  parseBasicAuth,
  readCookie,
  signCookie,
  validatePassword,
  verifyCookie,
  verifyPassword,
} from "../lib/auth.js";

test("passwords hash with scrypt and verify in constant time", () => {
  const stored = hashPassword("correct horse");
  assert.match(stored, /^scrypt\$32768\$8\$1\$/);
  assert.equal(verifyPassword("correct horse", stored), true);
  assert.equal(verifyPassword("wrong horse", stored), false);
  assert.equal(verifyPassword("", stored), false);
  // A different salt must not verify with the same password text.
  assert.notEqual(hashPassword("correct horse"), stored);
});

test("malformed stored hashes never match", () => {
  for (const bad of ["", "plaintext", "scrypt$1$2$3", "bcrypt$32768$8$1$aa$bb"]) {
    assert.equal(verifyPassword("x", bad), false);
  }
});

test("cookies carry only identity and expiry, and survive a round trip", () => {
  const secret = Buffer.from("a".repeat(64), "hex");
  const now = 1_760_000_000_000;
  const { value, payload } = signCookie({ username: "zihan", secret, maxAgeDays: 2, now, epoch: 3 });
  assert.equal(payload.u, "zihan");
  assert.equal(payload.e, 3);
  const back = verifyCookie(value, secret, now + 1000);
  assert.equal(back.u, "zihan");
  assert.equal(back.e, 3);
  assert.equal(verifyCookie(value, secret, payload.exp + 1), null);
});

test("tampered or foreign cookies are rejected", () => {
  const secret = Buffer.from("b".repeat(64), "hex");
  const other = Buffer.from("c".repeat(64), "hex");
  const { value } = signCookie({ username: "zihan", secret, now: 1_760_000_000_000 });
  assert.equal(verifyCookie(value, secret), null, "expiry still applies with real clock");
  const fresh = signCookie({ username: "zihan", secret, now: Date.now() }).value;
  assert.equal(verifyCookie(fresh, other), null);
  const [body, mac] = fresh.split(".");
  const flipped = `${body.slice(0, -1)}${body.at(-1) === "A" ? "B" : "A"}.${mac}`;
  assert.equal(verifyCookie(flipped, secret), null);
  assert.equal(verifyCookie("garbage", secret), null);
  assert.equal(verifyCookie("", secret), null);
});

test("basic auth parses user:pass and rejects other shapes", () => {
  const header = `Basic ${Buffer.from("zihan:p@ss:word").toString("base64")}`;
  assert.deepEqual(parseBasicAuth({ authorization: header }), { username: "zihan", password: "p@ss:word" });
  assert.equal(parseBasicAuth({ authorization: "Bearer abc" }), null);
  assert.equal(parseBasicAuth({ authorization: `Basic ${Buffer.from("nocolon").toString("base64")}` }), null);
  assert.equal(parseBasicAuth({}), null);
});

test("cookie header parsing finds the named cookie only", () => {
  const headers = { cookie: "a=1; dsh_pw=abc.def; b=2" };
  assert.equal(readCookie(headers, "dsh_pw"), "abc.def");
  assert.equal(readCookie(headers, "missing"), "");
  assert.equal(readCookie({}, "dsh_pw"), "");
});

test("csrf tokens are bound to address and time", () => {
  const secret = Buffer.from("d".repeat(64), "hex");
  const now = 1_760_000_000_000;
  const token = makeCsrf(secret, "10.0.0.5", now);
  assert.equal(checkCsrf(secret, "10.0.0.5", token, now + 1000), true);
  assert.equal(checkCsrf(secret, "10.0.0.6", token, now + 1000), false, "other address");
  assert.equal(checkCsrf(secret, "10.0.0.5", token, now + 2 * 60 * 60 * 1000), false, "expired");
  assert.equal(checkCsrf(secret, "10.0.0.5", `${token}x`, now + 1000), false, "tampered");
  assert.equal(checkCsrf(secret, "10.0.0.5", "", now + 1000), false);
});

test("limiter locks after the configured failures and clears on success", () => {
  let clock = 1_000_000;
  const limiter = createLimiter({ maxFailures: 3, lockoutMs: 60_000, now: () => clock });
  limiter.fail("ip");
  limiter.fail("ip");
  assert.equal(limiter.lockedFor("ip"), 0);
  limiter.fail("ip");
  assert.equal(limiter.lockedFor("ip"), 60_000);
  clock += 60_000;
  assert.equal(limiter.lockedFor("ip"), 0, "window expired");
  limiter.fail("ip");
  limiter.succeed("ip");
  assert.equal(limiter.size(), 0, "success forgets the address");
});

test("html escaping covers the characters the login page interpolates", () => {
  assert.equal(escapeHtml(`<b>&"'`), "&lt;b&gt;&amp;&quot;&#39;");
});

test("password policy rejects short, weak, repeated and username-bearing secrets", () => {
  assert.equal(validatePassword("Str0ng-Pass!", "zihan"), "");
  assert.equal(validatePassword("short", "zihan"), "密码至少 8 位");
  assert.equal(validatePassword("12345678", "zihan"), "密码过于常见，请换一个");
  assert.equal(validatePassword("zihan1234", "zihan"), "密码不能包含用户名");
  assert.equal(validatePassword("aaaaaaaa", "zihan"), "密码不能是重复字符");
  assert.equal(validatePassword("zihan", "zihan"), "密码至少 8 位");
  assert.equal(validatePassword("a".repeat(257), "zihan"), "密码过长");
});

test("cookies carry the account credential version", () => {
  const secret = Buffer.from("e".repeat(64), "hex");
  const now = 1_760_000_000_000;
  const { value } = signCookie({ username: "zihan", secret, now, userVersion: 4 });
  const back = verifyCookie(value, secret, now + 1);
  assert.equal(back.uv, 4);
  const legacy = signCookie({ username: "zihan", secret, now }).value;
  assert.equal(verifyCookie(legacy, secret, now + 1).uv, 0, "old cookies default to version 0");
});
