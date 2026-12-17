import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createLimiter } from "../lib/auth.js";
import { handleRequest } from "../lib/index.js";

function home(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpa-coexist-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "dsh-password-auth.json"), JSON.stringify({
    enabled: true,
    standalone: true,
    cookieName: "dsh_pw",
    users: [],
  }));
  return dir;
}

function state(dir, authentication) {
  return { home: dir, cached: null, cachedAt: 0, secret: null, peer: null, limiter: createLimiter(), authentication };
}

function response() {
  return {
    status: 0,
    headers: null,
    body: "",
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    end(chunk) {
      if (chunk !== undefined && chunk !== null) this.body += Buffer.from(chunk).toString("utf8");
    },
    get headersSent() { return this.status !== 0; },
  };
}

function request(url, headers = {}) {
  return { method: "GET", url, headers: { host: "127.0.0.1:3080", ...headers }, socket: { remoteAddress: "127.0.0.1" } };
}

test("a request already admitted by another provider is left to the Host", async (t) => {
  const dir = home(t);
  const st = state(dir, { authenticate: () => ({ peer: { id: "host-cookie" } }) });
  const res = response();
  assert.equal(await handleRequest(request("/"), res, st), false);
  assert.equal(res.status, 0);
});

test("the launch-token exchange GET /?token= is left to the Host", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/?token=abc"), res, st), false);
  assert.equal(res.status, 0);
});

test("without a Host credential the password wall still answers", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/"), res, st), true);
  assert.equal(res.status, 200);
  assert.match(res.body, /password/);
});

test("an invalid password cookie does not bypass the wall", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/", { cookie: "dsh_pw=not-a-valid-cookie" }), res, st), true);
  assert.equal(res.status, 200);
});
