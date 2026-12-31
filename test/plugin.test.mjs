import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hashPassword } from "../lib/auth.js";
import { writeConfig, addUser } from "../lib/store.js";
import { apply } from "../lib/index.js";

const PASSWORD = "Str0ng-Pass!99";
const NEW_PASSWORD = "N3w-Secret!456";

function tempHome(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpa-plugin-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  writeConfig({ enabled: true, standalone: true }, dir);
  addUser({ username: "zihan", passwordHash: hashPassword(PASSWORD), home: dir });
  return dir;
}

/** Minimal DSH 0.4-shaped Cordis + WebServer + Connection environment. */
function createHarness() {
  const routes = new Map();
  const listeners = [];
  const providers = new Set();
  const allPeers = [];
  const injectCalls = [];
  const state = { sourceDecision: null };

  function makeScope(disposerRecords) {
    const pushRecord = (cleanup) => {
      let done = false;
      const fn = typeof cleanup === "function" ? cleanup : null;
      const run = async () => {
        if (done) return;
        done = true;
        if (fn) await fn();
      };
      disposerRecords.push(run);
      return run;
    };

    const scope = {
      effect(setup) {
        const cleanup = setup();
        return pushRecord(cleanup);
      },
      on(event, fn, options) {
        const entry = { event, fn, options };
        listeners.push(entry);
        const remove = () => {
          const index = listeners.indexOf(entry);
          if (index >= 0) listeners.splice(index, 1);
        };
        return pushRecord(remove);
      },
      webServer: {
        protocol: "http:",
        getOrigin: () => "http://127.0.0.1:1",
        register(route) {
          const key = `${route.kind} ${route.path}`;
          if (routes.has(key)) throw new Error(`webserver: duplicate ${route.kind} route "${route.path}"`);
          routes.set(key, route);
          return () => { routes.delete(key); };
        },
      },
      connection: {
        authentication: null,
        createPeer({ principal }) {
          const controller = new AbortController();
          const peer = {
            id: crypto.randomUUID(),
            principal,
            signal: controller.signal,
            disposed: false,
            dispose() {
              if (peer.disposed) return Promise.resolve();
              peer.disposed = true;
              controller.abort();
              return Promise.resolve();
            },
          };
          allPeers.push(peer);
          return peer;
        },
      },
      get(name) {
        return name === "connection:authentication" ? scope.connection.authentication : undefined;
      },
    };

    const authentication = {
      register(provider) {
        providers.add(provider);
        // ConnectionAuthentication.register also binds withdrawal to caller scope.
        pushRecord(() => { providers.delete(provider); });
        return async () => { providers.delete(provider); };
      },
      authenticate(request) {
        for (const provider of [...providers]) {
          const peer = provider.authenticate(request);
          if (peer !== undefined && !peer.signal.aborted) return { peer };
          if (!providers.has(provider)) continue;
        }
        return { rejection: 401 };
      },
    };
    scope.connection.authentication = authentication;
    return scope;
  }

  const ctx = {
    inject(names, cb) {
      injectCalls.push(names);
      cb(makeScope(ctx._currentRecords));
    },
    bail(_subject, event, request, policy) {
      assert.equal(event, "webserver/authorize");
      assert.equal(policy, "anonymous");
      if (state.sourceDecision) return state.sourceDecision(request, policy);
      return { kind: "allow" };
    },
  };

  function mount(home) {
    const records = [];
    ctx._currentRecords = records;
    apply(ctx, { home });
    ctx._currentRecords = null;
    return async function unmount() {
      for (const run of [...records].reverse()) await run();
      await new Promise((resolve) => setTimeout(resolve, 0));
    };
  }

  function makeExchange(method, url, { headers = {}, body = "" } = {}) {
    const chunks = body ? [Buffer.from(typeof body === "string" ? body : JSON.stringify(body))] : [];
    const req = {
      method,
      url,
      headers: { host: "127.0.0.1:3080", ...headers },
      socket: { remoteAddress: "127.0.0.1", destroyed: false },
      [Symbol.asyncIterator]() {
        let index = 0;
        return { next: async () => index < chunks.length ? { value: chunks[index++], done: false } : { value: undefined, done: true } };
      },
    };
    const res = {
      status: 0,
      headers: {},
      body: "",
      headersSent: false,
      writeHead(status, hdrs = {}) {
        this.status = status;
        this.headers = { ...this.headers, ...hdrs };
        this.headersSent = true;
      },
      end(chunk) {
        if (chunk !== undefined && chunk !== null) this.body += Buffer.from(chunk).toString("utf8");
        this.headersSent = true;
      },
    };
    return { req, res };
  }

  async function request(method, url, options = {}) {
    const { req, res } = makeExchange(method, url, options);
    const pathname = new URL(url, "http://host.invalid").pathname;

    const authenticate = (requestFacts) => {
      for (const provider of [...providers]) {
        if (!providers.has(provider)) continue;
        const peer = provider.authenticate(requestFacts);
        if (peer !== undefined && !peer.signal.aborted) return { peer };
      }
      return { rejection: 401 };
    };

    const dispatchRoute = async () => {
      const route = routes.get(`exact ${pathname}`);
      if (!route) {
        // Stand-in for dsh-client-remote-connection's exact '/' route (readRoot):
        // anonymous policy at WebServer, then connection.authentication for content.
        if (pathname === "/") {
          const admission = authenticate({ headers: req.headers, method: req.method, url: req.url, socket: req.socket });
          if ("rejection" in admission) {
            res.writeHead(401, { "content-type": "text/html" });
            res.end('<section id="auth-card"><form id="token-form"></form></section>');
            return;
          }
          res.writeHead(200, { "content-type": "text/html" });
          res.end(`<html>index for ${admission.peer.principal.kind}</html>`);
          return;
        }
        res.writeHead(404);
        res.end();
        return;
      }
      const policy = route.auth ?? "required";
      if (policy === "required") {
        const admission = authenticate({ headers: req.headers, method: req.method, url: req.url, socket: req.socket });
        if ("rejection" in admission) {
          res.writeHead(admission.rejection);
          res.end("unauthorized");
          return;
        }
        await route.handler(req, res, admission.peer);
        return;
      }
      await route.handler(req, res);
    };

    const wallListeners = listeners.filter((entry) => entry.event === "webserver/request");
    const runNext = (index) =>
      index < wallListeners.length
        ? wallListeners[index].fn(req, res, () => runNext(index + 1))
        : dispatchRoute();
    await runNext(0);
    return res;
  }

  return { mount, request, routes, listeners, providers, allPeers, injectCalls, state };
}

function extractCsrf(html) {
  const match = /name="_csrf" value="([^"]+)"/.exec(html);
  assert.ok(match, "login page carries a CSRF token");
  return match[1];
}

function cookieFrom(res) {
  const setCookie = res.headers["set-cookie"];
  assert.ok(setCookie, "response sets a cookie");
  return String(setCookie).split(";")[0];
}

async function login(h, password) {
  const formPage = await h.request("GET", "/__dsh-password-auth/login");
  assert.equal(formPage.status, 200);
  const csrf = extractCsrf(formPage.body);
  const body = new URLSearchParams({ username: "zihan", password, _csrf: csrf, next: "/" }).toString();
  return h.request("POST", "/__dsh-password-auth/login", {
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "text/html" },
    body,
  });
}

test("registers colon-keyed provider and disposed routes; mounts, unmounts and remounts cleanly", async (t) => {
  const home = tempHome(t);
  const h = createHarness();

  const unmount = h.mount(home);
  assert.deepEqual(h.injectCalls[0], ["connection", "connection:authentication"]);
  assert.ok(h.injectCalls.every((keys) => keys.every((key) => key !== "connection.authentication")));

  assert.equal(h.routes.size, 5, "5 management API routes on webServer; login/logout handled by middleware");
  assert.equal(h.routes.get("exact /dsh-password-auth/status").auth, "required");
  assert.equal(h.routes.has("exact /__dsh-password-auth/login"), false, "login bypasses route Origin fence");
  assert.equal(h.routes.has("exact /__dsh-password-auth/logout"), false, "logout bypasses route Origin fence");
  assert.equal(h.listeners.length, 1);
  assert.equal(h.listeners[0].options.prepend, true);

  // Unauthenticated document falls back to standalone wall when Host probe is unreachable.
  const wall = await h.request("GET", "/", { headers: { accept: "text/html" } });
  assert.equal(wall.status, 200);
  assert.match(wall.body, /dpa-password-form|name="password"/);

  // Login CSRF and wrong password are rejected; right password issues a cookie.
  const badCsrf = await h.request("POST", "/__dsh-password-auth/login", {
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username: "zihan", password: PASSWORD, _csrf: "bad", next: "/" }).toString(),
  });
  assert.equal(badCsrf.status, 400);

  const badPassword = await login(h, "definitely-wrong-password");
  assert.equal(badPassword.status, 401);

  const okLogin = await login(h, PASSWORD);
  assert.equal(okLogin.status, 302);
  assert.equal(okLogin.headers.location, "/");
  const cookie = cookieFrom(okLogin);
  assert.match(String(okLogin.headers["set-cookie"]), /HttpOnly/);

  // Password cookie serves the SPA through the simulated Host '/' readRoot and admits the API.
  const homePage = await h.request("GET", "/", { headers: { accept: "text/html", cookie } });
  assert.equal(homePage.status, 200);
  assert.match(homePage.body, /index for owner/);

  const status = await h.request("GET", "/dsh-password-auth/status", { headers: { cookie } });
  assert.equal(status.status, 200);
  const statusBody = JSON.parse(status.body);
  assert.equal(statusBody.ok, true);
  assert.deepEqual(statusBody.users.map((u) => u.username), ["zihan"]);

  const anonStatus = await h.request("GET", "/dsh-password-auth/status");
  assert.equal(anonStatus.status, 401);

  // Same account + version reuses one Peer; peer is an owner PeerScope.
  const oldPeer = h.allPeers.at(-1);
  assert.equal(oldPeer.principal.kind, "owner");
  assert.ok(!oldPeer.signal.aborted);

  // Password change revokes both the cookie and the live Peer, immediately.
  const changed = await h.request("POST", "/dsh-password-auth/users", {
    headers: { cookie, "content-type": "application/json" },
    body: JSON.stringify({ action: "passwd", username: "zihan", password: NEW_PASSWORD }),
  });
  assert.equal(changed.status, 200);
  assert.equal(oldPeer.signal.aborted, true, "password change disposes the account's Peer");

  const staleStatus = await h.request("GET", "/dsh-password-auth/status", { headers: { cookie } });
  assert.equal(staleStatus.status, 401);

  const relogin = await login(h, NEW_PASSWORD);
  assert.equal(relogin.status, 302);
  const newCookie = cookieFrom(relogin);
  const newStatus = await h.request("GET", "/dsh-password-auth/status", { headers: { cookie: newCookie } });
  assert.equal(newStatus.status, 200);

  // Basic Auth also authenticates through our provider.
  const basicToken = Buffer.from(`zihan:${NEW_PASSWORD}`).toString("base64");
  const basicStatus = await h.request("GET", "/dsh-password-auth/status", {
    headers: { authorization: `Basic ${basicToken}` },
  });
  assert.equal(basicStatus.status, 200);

  // logout-all bumps epoch, kills live peers and rejects the current cookie.
  const logoutAll = await h.request("POST", "/dsh-password-auth/logout-all", { headers: { cookie: newCookie } });
  assert.equal(logoutAll.status, 200);
  assert.ok(h.allPeers.every((peer) => peer.signal.aborted), "all Peers aborted after logout-all");
  const afterLogoutAll = await h.request("GET", "/dsh-password-auth/status", { headers: { cookie: newCookie } });
  assert.equal(afterLogoutAll.status, 401);

  // Simulate HMR / live plugin reload: unmount removes routes, listeners and providers.
  await unmount();
  assert.equal(h.routes.size, 0, "all WebServer routes removed on unload");
  assert.equal(h.listeners.length, 0, "webserver/request listener removed on unload");
  assert.equal(h.providers.size, 0, "authentication provider removed on unload");

  // Remounting on the SAME shared WebServer must not throw duplicate route errors.
  const unmount2 = h.mount(home);
  assert.equal(h.routes.size, 5);
  const relogin2 = await login(h, NEW_PASSWORD);
  assert.equal(relogin2.status, 302);
  await unmount2();
  assert.equal(h.routes.size, 0);
});
