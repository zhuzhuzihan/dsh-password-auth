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
  return {
    home: dir,
    cached: null,
    cachedAt: 0,
    secret: null,
    peers: new Map(),
    limiter: createLimiter(),
    authentication,
  };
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

function request(url, headers = {}, method = "GET", body = "") {
  const chunks = body ? [Buffer.from(body)] : [];
  return {
    method,
    url,
    headers: { host: "127.0.0.1:3080", ...headers },
    socket: { remoteAddress: "127.0.0.1" },
    [Symbol.asyncIterator]() {
      let i = 0;
      return {
        next: async () => i < chunks.length
          ? { value: chunks[i++], done: false }
          : { value: undefined, done: true },
      };
    },
  };
}

test("a document request already admitted by another provider is left to the Host", async (t) => {
  const dir = home(t);
  const st = state(dir, { authenticate: () => ({ peer: { id: "host-cookie" } }) });
  const res = response();
  assert.equal(await handleRequest(request("/", { accept: "text/html" }), res, st), false);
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
  assert.equal(await handleRequest(request("/", { accept: "text/html" }), res, st), true);
  assert.equal(res.status, 200);
  assert.match(res.body, /password/);
});

test("an invalid password cookie does not bypass the wall", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/", { accept: "text/html", cookie: "dsh_pw=not-a-valid-cookie" }), res, st), true);
  assert.equal(res.status, 200);
});

test("management API paths pass through to WebServer while login/logout are handled by middleware", async (t) => {
  let hostChecks = 0;
  const st = state(home(t), { authenticate: () => { hostChecks += 1; return { rejection: 401 }; } });

  const apiRes = response();
  assert.equal(await handleRequest(request("/dsh-password-auth/status", { accept: "application/json" }), apiRes, st), false);

  const loginGet = response();
  assert.equal(await handleRequest(request("/__dsh-password-auth/login"), loginGet, st), true);
  assert.equal(loginGet.status, 200);

  const logout = response();
  assert.equal(await handleRequest(request("/__dsh-password-auth/logout"), logout, st), true);
  assert.equal(logout.status, 302);
  assert.equal(hostChecks, 0, "own login/logout and management paths never call hostAdmitted");
});

test("Origin: null form POST reaches CSRF check instead of bare Connection 403 forbidden", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  const body = new URLSearchParams({ username: "zihan", password: "x", _csrf: "bad" }).toString();
  const handled = await handleRequest(request(
    "/__dsh-password-auth/login",
    { origin: "null", "content-type": "application/x-www-form-urlencoded" },
    "POST",
    body,
  ), res, st);
  assert.equal(handled, true);
  assert.equal(res.status, 400, "Origin: null is not rejected as 403 forbidden by route admission");
  assert.notEqual(res.body, "forbidden");
});

test("explicit cross-site Sec-Fetch-Site POST is refused with an explanatory login page, not bare forbidden", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  const body = new URLSearchParams({ username: "zihan", password: "x", _csrf: "bad" }).toString();
  const handled = await handleRequest(request(
    "/__dsh-password-auth/login",
    { origin: "https://evil.example", "sec-fetch-site": "cross-site", "content-type": "application/x-www-form-urlencoded" },
    "POST",
    body,
  ), res, st);
  assert.equal(handled, true);
  assert.equal(res.status, 403);
  assert.match(res.body, /跨站请求已拒绝/);
});

test("non-document requests pass straight to Host without credential registry probes", async (t) => {
  let hostChecks = 0;
  const st = state(home(t), { authenticate: () => { hostChecks += 1; return { rejection: 401 }; } });
  for (const [url, headers] of [
    ["/pairing/client.js", { accept: "*/*" }],
    ["/plugins/dsh-password-auth/client.js", { accept: "*/*" }],
    ["/api/sessions", { accept: "application/json" }],
  ]) {
    const res = response();
    assert.equal(await handleRequest(request(url, headers), res, st), false);
    assert.equal(res.status, 0);
  }
  assert.equal(hostChecks, 0, "static and API requests never call hostAdmitted");
});

test("QR login POST / is left to the Host middleware", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/?qr=1", { accept: "text/html" }, "POST"), res, st), false);
  assert.equal(res.status, 0);
});

test("non-root HTML document redirects to / with next so Host relative assets resolve", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  const res = response();
  assert.equal(await handleRequest(request("/sessions/abc?tab=files", { accept: "text/html,application/xhtml+xml" }), res, st), true);
  assert.equal(res.status, 302);
  assert.equal(res.headers.location, `/?next=${encodeURIComponent("/sessions/abc?tab=files")}`);
});

test("untrusted request sources are refused before serving the login page", async (t) => {
  let hostChecks = 0;
  const st = state(home(t), { authenticate: () => { hostChecks += 1; return { rejection: 401 }; } });
  st.authorizeSource = () => 403;
  const res = response();
  assert.equal(await handleRequest(request("/", { accept: "text/html" }), res, st), true);
  assert.equal(res.status, 403);
  assert.equal(hostChecks, 0);
});

test("own login route bypasses middleware source wall and API paths delegate to required routes", async (t) => {
  const st = state(home(t), { authenticate: () => ({ rejection: 401 }) });
  st.authorizeSource = () => 403;
  const loginRes = response();
  assert.equal(await handleRequest(request("/__dsh-password-auth/login", { accept: "text/html" }), loginRes, st), true);
  assert.equal(loginRes.status, 200);

  const apiRes = response();
  assert.equal(await handleRequest(request("/dsh-password-auth/status", { accept: "application/json" }), apiRes, st), false);
});
