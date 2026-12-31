import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createLimiter, hashPassword } from "../lib/auth.js";
import { writeConfig } from "../lib/store.js";
import { handleRequest } from "../lib/index.js";

/** Host 0.4-shaped authorization page markup (token form + device pairing + relative assets). */
const HOST_PAGE_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Connect to this Host</title><style>.methods{display:grid}</style></head><body><main class="page"><section id="auth-card" class="card" aria-labelledby="title"><h1 id="title">Connect to this Host</h1><div class="methods"><form id="token-form" action="./" method="get" aria-labelledby="token-title"><h2 id="token-title"><label id="token-label" for="token">Enter a login token or link</label></h2><input id="token" type="password" name="token" required></form><dsh-device-pairing><noscript><p>JavaScript is required to request device pairing.</p></noscript></dsh-device-pairing></div></section></main><script>(function(){})();</script><script defer src="./pairing/client.js"></script></body></html>`;

const HOST_CSP = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'";

function hostServer(t) {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push({ url: req.url, headers: req.headers });
    res.writeHead(401, {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": HOST_CSP,
      "accept-ch": "Sec-CH-UA-Model",
      "cache-control": "no-store",
    });
    res.end(HOST_PAGE_HTML);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      t.after(() => new Promise((done) => server.close(done)));
      resolve({
        origin: `http://127.0.0.1:${server.address().port}`,
        hits,
      });
    });
  });
}

function home(t, standalone = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpa-merge-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  writeConfig({ enabled: true, standalone }, dir);
  const fsPath = path.join(dir, "dsh-password-auth.json");
  const cfg = JSON.parse(fs.readFileSync(fsPath, "utf8"));
  cfg.users.push({
    username: "zihan",
    passwordHash: hashPassword("Str0ng-Pass!99"),
    version: 0,
    createdAt: new Date().toISOString(),
  });
  fs.writeFileSync(fsPath, JSON.stringify(cfg));
  return dir;
}

function makeState(homeDir, origin) {
  return {
    home: homeDir,
    cached: null,
    cachedAt: 0,
    secret: null,
    peers: new Map(),
    limiter: createLimiter(),
    authentication: { authenticate: () => ({ rejection: 401 }) },
    webServer: { protocol: "http:", getOrigin: () => origin },
  };
}

function makeResponse() {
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

function pageRequest(url = "/", headers = {}) {
  return {
    method: "GET",
    url,
    headers: { host: "dsh.example.test:3080", accept: "text/html,application/xhtml+xml", "accept-language": "en-US,en;q=0.9", ...headers },
    socket: { remoteAddress: "10.0.0.8" },
  };
}

test("merges our account form into the real Host page grid and preserves Host CSP", async (t) => {
  const host = await hostServer(t);
  const st = makeState(home(t, false), host.origin);
  const res = makeResponse();

  assert.equal(await handleRequest(pageRequest("/?next=%2Fsessions%2Fabc"), res, st), true);
  assert.equal(res.status, 401);
  assert.match(res.body, /id="token-form"/);
  assert.match(res.body, /<dsh-device-pairing>/);
  assert.match(res.body, /<form id="dpa-password-form"/);
  assert.match(res.body, /<input id="dpa-password" name="password"/);
  assert.ok(!res.body.includes('id="dpa-password" class="dpa-password"'), "form and input do not share an id");
  assert.equal(res.headers["content-security-policy"], HOST_CSP);
  assert.equal(res.headers["accept-ch"], "Sec-CH-UA-Model");
  assert.match(res.body, /name="next" value="\/sessions\/abc"/);

  // Inserted right after </dsh-device-pairing>, still inside .methods (before </div></section>).
  const pairingEnd = res.body.indexOf("</dsh-device-pairing>");
  const formStart = res.body.indexOf('<form id="dpa-password-form"');
  const methodsEnd = res.body.indexOf("</div></section>");
  assert.ok(pairingEnd >= 0 && formStart > pairingEnd && formStart < methodsEnd);

  // Probe carried the private bypass header and no cookies, so it never looped.
  assert.equal(host.hits.length, 1);
  assert.ok(host.hits[0].headers["x-dpa-internal"]);
  assert.equal(host.hits[0].headers.cookie, undefined);
});

test("falls back to standalone login when the Host page cannot be probed", async (t) => {
  const st = makeState(home(t, false), "http://127.0.0.1:1");
  const res = makeResponse();
  assert.equal(await handleRequest(pageRequest("/"), res, st), true);
  assert.equal(res.status, 200);
  assert.match(res.body, /name="password"/);
});
