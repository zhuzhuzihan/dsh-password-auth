// dsh-password-auth — username/password access for a DSH Host (DSH 0.4+).
//
// The Host decides which credentials it accepts through `connection:authentication`
// (exposed as `ctx.connection.authentication`): an ordered registry of synchronous
// verifiers returning a live `PeerScope` or `undefined`. Registering one more
// verifier is the supported way to add a login method — no cookie forgery, no
// reverse proxy, no launch token.
//
// Flow:
//   GET /                     no cookie  → Host authorization page + our account form
//   POST .../login            password  → signed cookie + 302 (handled in webserver/request)
//   any request with cookie   → our provider admits it as an owner Peer

import crypto from "node:crypto";
import {
  checkCsrf,
  createLimiter,
  escapeHtml,
  hashPassword,
  headerValue,
  makeCsrf,
  parseBasicAuth,
  readCookie,
  signCookie,
  validatePassword,
  verifyCookie,
  verifyPassword,
} from "./auth.js";
import { logAuth, readAuthLog } from "./audit.js";
import {
  addUser,
  configPath,
  dshHomeDir,
  findUser,
  readConfig,
  readSecret,
  removeUser,
  writeConfig,
} from "./store.js";

export const name = "dsh-password-auth";
/** Services are resolved through scoped `ctx.inject` so a late registry cannot block mounting. */
export const inject = [];

const LOGIN_PATH = "/__dsh-password-auth/login";
const LOGOUT_PATH = "/__dsh-password-auth/logout";
const API_PREFIX = "/dsh-password-auth";
const MAX_BODY_BYTES = 8 * 1024;
/** Private marker so only our own probe skips the login wall. */
const INTERNAL_PROBE = crypto.randomBytes(16).toString("hex");
const CONFIG_TTL_MS = 1000;
const AUTH_PAGE_TTL_MS = 60 * 1000;

/** Verified against when the username does not exist, so both paths cost one scrypt. */
const DUMMY_HASH = hashPassword("timing-equaliser");

const PAGE_CSS = `
/* Mirrors the Host authorization page so the two screens look like one product. */
:root{color-scheme:light dark;font-family:var(--dsw-font-family,-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Hiragino Sans GB','Microsoft YaHei','Helvetica Neue',Helvetica,Arial,sans-serif);-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;background:light-dark(#fafafa,#171717);color:light-dark(#222,#eee)}
body{margin:0;min-height:100dvh}
.page{display:flex;align-items:center;justify-content:center;box-sizing:border-box;min-height:100dvh;padding:max(24px,env(safe-area-inset-top)) max(16px,env(safe-area-inset-right)) max(24px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left))}
.card{display:flex;flex-direction:column;gap:12px;box-sizing:border-box;min-width:0;width:100%;max-width:360px;padding:24px;border:.5px solid color-mix(in srgb,currentColor 16%,transparent);border-radius:var(--dsw-radius-lg,12px);background:light-dark(#fff,#232324)}
h1{margin:0;font-size:20px;line-height:1.3;font-weight:500}
p{margin:0;font-size:14px;line-height:1.5;overflow-wrap:anywhere}
.description,.hint{color:color-mix(in srgb,currentColor 72%,transparent)}
form{display:flex;flex-direction:column;gap:10px;min-width:0;margin-top:4px}
label{display:block;font-size:13px;line-height:1.4;color:color-mix(in srgb,currentColor 72%,transparent)}
input,button{box-sizing:border-box;min-width:0;min-height:44px;padding:8px 12px;font:inherit;font-size:14px;line-height:1.5;border-radius:8px}
input{width:100%;margin-top:4px;line-height:22px;color:inherit;background:light-dark(#fafafa,#1b1b1c);border:.5px solid color-mix(in srgb,currentColor 16%,transparent);outline:none}
input::placeholder{color:var(--dsw-alias-label-caption,light-dark(#adb2b8,#81858c));opacity:1}
input:focus{border-color:var(--dsw-alias-state-business-primary,light-dark(#4176e6,#7aaaff))}
.error{font-size:13px;line-height:1.5;color:light-dark(#ec1313,#f25a5a)}
.error:empty{display:none}
button{cursor:pointer;font-weight:500;color:light-dark(#fff,#222);background:light-dark(#222,#eee);border:0;margin-top:2px}
button:disabled{cursor:wait;opacity:.6}
button:focus-visible,input:focus-visible{outline:2px solid currentColor;outline-offset:2px}
@media(hover:hover){button:not(:disabled):hover{background:light-dark(#3c3c3d,#d4d4d4)}}
@media(pointer:coarse){input{font-size:16px;line-height:24px}}
`;

function nowMs() {
  return Date.now();
}

function disposeUserPeer(state, username) {
  const key = String(username || "");
  const entry = state.peers?.get(key);
  if (!entry) return;
  state.peers.delete(key);
  try {
    void Promise.resolve(entry.peer.dispose?.()).catch(() => {});
  } catch {
    /* already disposed */
  }
}

function disposeAllPeers(state) {
  if (!state.peers || state.peers.size === 0) return;
  const entries = [...state.peers.values()];
  state.peers.clear();
  for (const entry of entries) {
    try {
      void Promise.resolve(entry.peer.dispose?.()).catch(() => {});
    } catch {
      /* already disposed */
    }
  }
}

function syncRuntimeConfig(state, config) {
  const limiterKey = `${config.maxFailures}:${config.lockoutMinutes}`;
  if (state.limiterKey !== limiterKey) {
    state.limiter = createLimiter({
      maxFailures: config.maxFailures,
      lockoutMs: config.lockoutMinutes * 60 * 1000,
    });
    state.limiterKey = limiterKey;
  }
  // Also catches `dsh-password-auth logout-all` run from another process.
  if (state.lastEpoch !== undefined && config.epoch !== state.lastEpoch) {
    disposeAllPeers(state);
  }
  state.lastEpoch = config.epoch;
}

function configFor(state) {
  const at = nowMs();
  if (!state.cached || at - state.cachedAt > CONFIG_TTL_MS) {
    state.cached = readConfig(state.home);
    state.cachedAt = at;
    syncRuntimeConfig(state, state.cached);
  }
  return state.cached;
}

function secretFor(state) {
  if (!state.secret) state.secret = readSecret(state.home);
  return state.secret;
}

/** One Peer per account + credential version, owned by our plugin scope. */
function ownerPeerFor(scope, state, username, userVersion) {
  const key = String(username);
  const version = Number.isInteger(userVersion) ? userVersion : 0;
  const existing = state.peers.get(key);
  if (existing && existing.version === version && !existing.peer.signal?.aborted) {
    return existing.peer;
  }
  if (existing) disposeUserPeer(state, key);
  const peer = scope.connection.createPeer({ principal: { kind: "owner" } });
  state.peers.set(key, { peer, version });
  if (peer.signal && typeof peer.signal.addEventListener === "function") {
    peer.signal.addEventListener(
      "abort",
      () => {
        if (state.peers.get(key)?.peer === peer) state.peers.delete(key);
      },
      { once: true },
    );
  }
  return peer;
}

/** @returns {{kind:'cookie'|'basic', username:string, userVersion:number} | null} */
function checkCredentials(request, state) {
  const config = configFor(state);
  if (!config.enabled || config.users.length === 0) return null;
  const headers = request?.headers || {};
  const cookie = readCookie(headers, config.cookieName);
  if (cookie) {
    const payload = verifyCookie(cookie, secretFor(state), nowMs());
    const user = payload ? findUser(config, payload.u) : null;
    if (
      payload &&
      user &&
      payload.e === config.epoch &&
      (payload.uv ?? 0) === (user.version ?? 0)
    ) {
      return { kind: "cookie", username: user.username, userVersion: user.version ?? 0 };
    }
  }
  if (!config.allowBasicAuth) return null;
  const basic = parseBasicAuth(headers);
  if (!basic) return null;
  const user = findUser(config, basic.username);
  if (!verifyPassword(basic.password, user ? user.passwordHash : DUMMY_HASH) || !user) return null;
  return { kind: "basic", username: user.username, userVersion: user.version ?? 0 };
}

/** Token-bearing carriers may terminate TLS on a proxy; trust the forwarded scheme. */
function isSecureRequest(request, webServer) {
  if (webServer?.protocol === "https:") return true;
  if (request?.socket?.encrypted) return true;
  const proto = headerValue(request?.headers, "x-forwarded-proto");
  return /^https$/i.test(String(proto || "").split(",")[0].trim());
}

function clientAddress(request) {
  const direct = request?.socket?.remoteAddress;
  if (direct) return String(direct);
  const forwarded = request?.headers?.["x-forwarded-for"];
  const text = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  return String(text || "unknown").split(",")[0].trim() || "unknown";
}

function send(response, status, body, headers = {}) {
  const payload = Buffer.from(body, "utf8");
  response.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "content-length": String(payload.length),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    ...headers,
  });
  response.end(payload);
}

/** The Host's own page keeps its scripts; only the standalone page is sealed. */
function sendStandalone(response, status, body) {
  send(response, status, body, {
    "content-security-policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
}

function safeNext(value) {
  const text = String(value || "");
  if (!text.startsWith("/") || text.startsWith("//") || text.includes("\\")) return "/";
  if (text.length > 2048) return "/";
  return text;
}

const COPY = {
  zh: {
    title: "登录",
    description: "输入账号密码以继续。",
    username: "用户名",
    password: "密码",
    submit: "登录",
    hint: "登录 {days} 天内有效。",
  },
  en: {
    title: "Sign in",
    description: "Enter your account and password to continue.",
    username: "Username",
    password: "Password",
    submit: "Sign in",
    hint: "This device stays signed in for {days} days.",
  },
};

function copyFor(language) {
  return COPY[String(language || "zh").toLowerCase().startsWith("en") ? "en" : "zh"];
}

function renderLogin(state, { csrf, error, next, language }) {
  const config = configFor(state);
  const copy = copyFor(language);
  const lang = copy === COPY.en ? "en" : "zh-CN";
  const title = escapeHtml(config.loginTitle || copy.title);
  const hint = escapeHtml(copy.hint.replace("{days}", String(config.cookieMaxAgeDays)));
  return `<!doctype html>
<html lang="${lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>${title}</title><style>${PAGE_CSS}</style></head>
<body><main class="page"><section class="card" aria-labelledby="title">
<h1 id="title">${title}</h1>
<p id="description" class="description">${escapeHtml(copy.description)}</p>
<form method="post" action="${LOGIN_PATH}" autocomplete="on">
<input type="hidden" name="_csrf" value="${escapeHtml(csrf)}">
<input type="hidden" name="next" value="${escapeHtml(next)}">
<label for="username">${escapeHtml(copy.username)}
<input id="username" name="username" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" required autofocus></label>
<label for="password">${escapeHtml(copy.password)}
<input id="password" name="password" type="password" autocomplete="current-password" required></label>
<p id="error" class="error" role="alert">${error ? escapeHtml(error) : ""}</p>
<button type="submit">${escapeHtml(copy.submit)}</button>
</form>
<p class="hint">${hint}</p>
</section></main></body></html>`;
}

/** Pick the language the browser asks for; unknown languages fall back to Chinese. */
function languageOf(request) {
  const header = headerValue(request?.headers, "accept-language");
  return /^\s*en\b/i.test(header) ? "en" : "zh";
}

/** The account block appended to the Host authorization page (pure HTML, no inline script). */
function passwordFormHtml(state, request, next) {
  const config = configFor(state);
  if (!config.enabled || config.users.length === 0) return "";
  const copy = copyFor(languageOf(request));
  const csrf = escapeHtml(makeCsrf(secretFor(state), clientAddress(request), nowMs()));
  const target = escapeHtml(safeNext(next));
  const labels = copy === COPY.en
    ? { title: "Account password", hint: "Or sign in with an account created on this Host.", user: "Username", pass: "Password", submit: "Sign in" }
    : { title: "账号密码", hint: "或用本机创建的账号密码登录。", user: "用户名", pass: "密码", submit: "登录" };
  return `<form id="dpa-password-form" class="dpa-password" method="post" action="${LOGIN_PATH}" autocomplete="on">
<h2 id="dpa-title">${escapeHtml(labels.title)}</h2>
<p class="hint">${escapeHtml(labels.hint)}</p>
<input type="hidden" name="_csrf" value="${csrf}">
<input type="hidden" name="next" value="${target}">
<label id="dpa-user-label" for="dpa-username">${escapeHtml(labels.user)}</label>
<input id="dpa-username" name="username" placeholder="${escapeHtml(labels.user)}" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" required>
<label id="dpa-pass-label" for="dpa-password">${escapeHtml(labels.pass)}</label>
<input id="dpa-password" name="password" type="password" placeholder="${escapeHtml(labels.pass)}" autocomplete="current-password" required>
<p id="dpa-error" class="error" role="alert"></p>
<button type="submit">${escapeHtml(labels.submit)}</button>
</form>`;
}

async function readForm(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      const error = new Error("body too large");
      error.code = "BODY_TOO_LARGE";
      throw error;
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  const params = new URLSearchParams(text);
  return {
    get: (key) => params.get(key) || "",
  };
}

function cookieHeader(config, value, maxAgeSeconds, secure) {
  const bits = [
    `${config.cookieName}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) bits.push("Secure");
  return bits.join("; ");
}

function redirect(response, location, extraHeaders = {}) {
  response.writeHead(302, {
    location,
    "cache-control": "no-store",
    ...extraHeaders,
  });
  response.end();
}

/**
 * Whether an authentication provider already admits this request — e.g. the
 * Host's own browser cookie from a launch-token link or QR/device-pairing login.
 * Our provider is in the same registry, but checkCredentials() has already
 * returned null here, so a peer means the Host would let the request in
 * without our password wall.
 */
function hostAdmitted(request, state) {
  const registry = state.authentication;
  if (!registry || typeof registry.authenticate !== "function") return false;
  try {
    const admission = registry.authenticate({
      headers: request.headers,
      method: request.method,
      url: typeof request.url === "string" ? request.url : request.url?.href,
      socket: request.socket,
      signal: request.signal,
    });
    return Boolean(admission && admission.peer);
  } catch {
    return false;
  }
}

/** Login page and credential exchange handler, invoked from `handleRequest`. */
export async function handleLogin(request, response, state) {
  const config = configFor(state);
  if (!config.enabled) {
    redirect(response, "/");
    return;
  }
  const url = new URL(request.url || "/", "http://host.invalid");
  const address = clientAddress(request);
  const secure = isSecureRequest(request, state.webServer);

  if (request.method === "POST") {
    let form;
    try {
      form = await readForm(request);
    } catch (error) {
      if (error.code === "BODY_TOO_LARGE") sendStandalone(response, 413, "请求过大");
      else sendStandalone(response, 400, "请求无法解析");
      return;
    }
    const next = safeNext(form.get("next") || url.searchParams.get("next"));
    if (!checkCsrf(secretFor(state), address, form.get("_csrf"), nowMs())) {
      sendStandalone(response, 400, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: "表单已过期，请重试。", next, language: languageOf(request) }));
      return;
    }
    const locked = state.limiter.lockedFor(address);
    if (locked > 0) {
      logAuth({ home: state.home, event: "login-locked", username: "", address });
      const minutes = Math.max(1, Math.ceil(locked / 60000));
      sendStandalone(response, 429, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: `尝试次数过多，请 ${minutes} 分钟后再试。`, next, language: languageOf(request) }));
      return;
    }
    const username = form.get("username").trim();
    const password = form.get("password");
    const user = findUser(config, username);
    const matched = verifyPassword(password, user ? user.passwordHash : DUMMY_HASH) && Boolean(user);
    if (!matched) {
      state.limiter.fail(address);
      logAuth({ home: state.home, event: "login-failed", username: username.slice(0, 64), address });
      console.info("[dsh-password-auth] 登录失败", { username: username.slice(0, 64), address });
      sendStandalone(response, 401, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: "用户名或密码不正确。", next, language: languageOf(request) }));
      return;
    }
    state.limiter.succeed(address);
    const { value } = signCookie({
      username: user.username,
      secret: secretFor(state),
      maxAgeDays: config.cookieMaxAgeDays,
      now: nowMs(),
      epoch: config.epoch,
      userVersion: user.version ?? 0,
    });
    logAuth({ home: state.home, event: "login-ok", username: user.username, address });
    console.info("[dsh-password-auth] 登录成功", { username: user.username, address });
    redirect(response, next, {
      "set-cookie": cookieHeader(
        config,
        value,
        config.cookieMaxAgeDays * 24 * 60 * 60,
        secure,
      ),
    });
    return;
  }

  if (request.method === "GET" || request.method === "HEAD") {
    sendStandalone(response, 200, renderLogin(state, {
      csrf: makeCsrf(secretFor(state), address, nowMs()),
      error: "",
      next: safeNext(url.searchParams.get("next") || "/"),
      language: languageOf(request),
    }));
    return;
  }

  response.writeHead(405, { allow: "GET, POST", "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" });
  response.end("method not allowed\n");
}

/** Logout handler, invoked from `handleRequest`. */
export function handleLogout(request, response, state) {
  const config = configFor(state);
  redirect(response, "/", {
    "set-cookie": cookieHeader(config, "", 0, isSecureRequest(request, state.webServer)),
  });
}

/** Handle the document login wall. Returns true when the response is finished. */
export async function handleRequest(request, response, state) {
  const config = configFor(state);
  if (!config.enabled) return false;
  // Our own template probe must reach the Host untouched.
  if (headerValue(request.headers, "x-dpa-internal") === INTERNAL_PROBE) return false;
  const url = new URL(request.url || "/", "http://host.invalid");
  const path = url.pathname;

  // Login and logout run here in `webserver/request` (the same place Host's Token
  // plugin handles `?token=` exchange), before WebServer's route admission.
  // Why: some privacy browsers / extensions send `Origin: null` (and strip
  // Sec-Fetch-*) on form POST, which Connection's `isTrustedRequest` rejects with
  // a bare 403 `forbidden` on every `webServer.register` route — even `anonymous`
  // ones. Our login POST does not rely on Origin for CSRF: it requires the HMAC
  // `_csrf` token bound to client address and secret, and refuses explicit
  // `sec-fetch-site: cross-site` below. Management APIs stay named `required`
  // routes and keep the full Host origin + credential checks.
  if (path === LOGIN_PATH) {
    if (request.method === "POST" && headerValue(request.headers, "sec-fetch-site").toLowerCase() === "cross-site") {
      logAuth({ home: state.home, event: "login-rejected", username: "", address: clientAddress(request), detail: "cross-site" });
      sendStandalone(response, 403, renderLogin(state, {
        csrf: makeCsrf(secretFor(state), clientAddress(request), nowMs()),
        error: "跨站请求已拒绝，请直接在本页输入账号密码登录。",
        next: safeNext(url.searchParams.get("next") || "/"),
        language: languageOf(request),
      }));
      return true;
    }
    await handleLogin(request, response, state);
    return true;
  }
  if (path === LOGOUT_PATH) {
    handleLogout(request, response, state);
    return true;
  }
  // Management API routes are owned by WebServer (auth: "required").
  if (path.startsWith(API_PREFIX)) return false;

  if (checkCredentials(request, state)) return false;

  // Coexist with the Host's own login: the launch-token link arrives as
  // GET /?token=… (a one-use exchange handled by the Token plugin).
  if (path === "/" && url.searchParams.has("token")) return false;

  const accept = headerValue(request.headers, "accept");
  const document =
    request.method === "GET" &&
    !path.startsWith("/api") &&
    (path === "/" || /text\/html/i.test(accept));
  // Static assets, bundle scripts and API calls go straight to WebServer, which
  // enforces each route's own `anonymous` / `required` policy.
  if (!document) return false;

  if (typeof state.authorizeSource === "function") {
    const denyStatus = state.authorizeSource(request);
    if (denyStatus) {
      response.writeHead(denyStatus, {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
      });
      response.end(denyStatus === 403 ? "forbidden\n" : "unauthorized\n");
      return true;
    }
  }

  if (hostAdmitted(request, state)) return false;

  // A client that sent credentials expects 401, not a form it cannot fill in.
  if (headerValue(request.headers, "authorization")) {
    response.writeHead(401, {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store",
      "www-authenticate": 'Basic realm="DSH", charset="UTF-8"',
    });
    response.end("认证失败\n");
    return true;
  }

  // Host's authorization page uses root-relative `./pairing/client.js` and
  // action="./": only serve it on `/` and bounce deeper document paths to it.
  if (path !== "/") {
    const target = safeNext(path + (url.search || ""));
    redirect(response, `/?next=${encodeURIComponent(target)}`);
    return true;
  }

  const next = safeNext(url.searchParams.get("next") || "/");

  // Default: one page — the Host's authorization markup with our account form
  // appended, rendered here so no response patching is involved.
  if (config.standalone !== true) {
    const merged = await mergedAuthorizationPage(state, request, next);
    if (merged) {
      send(response, 401, merged.body, merged.headers);
      return true;
    }
  }

  send(response, 200, renderLogin(state, {
    csrf: makeCsrf(secretFor(state), clientAddress(request), nowMs()),
    error: "",
    next,
    language: languageOf(request),
  }));
  return true;
}

/** Cached copy of the Host authorization page, keyed by origin and refreshed periodically. */
let authPageCache = { at: 0, origin: "", value: null };

function hostOrigin(state, request) {
  try {
    const origin = state.webServer?.getOrigin?.();
    if (origin) return origin;
  } catch {
    /* fall back to request host */
  }
  const host = headerValue(request.headers, "host");
  if (!host) return "";
  const proto = state.webServer?.protocol || (request.socket?.encrypted ? "https:" : "http:");
  return `${proto}//${host}`;
}

async function hostAuthorizationPage(state, request) {
  const now = nowMs();
  const origin = hostOrigin(state, request);
  if (!origin) return null;
  if (authPageCache.value && authPageCache.origin === origin && now - authPageCache.at < AUTH_PAGE_TTL_MS) {
    return authPageCache.value;
  }
  const headers = {
    accept: "text/html",
    "x-dpa-internal": INTERNAL_PROBE,
  };
  const language = headerValue(request.headers, "accept-language");
  if (language) headers["accept-language"] = language;
  try {
    const response = await fetch(new URL("/", origin).href, {
      headers,
      redirect: "manual",
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    if (response.status !== 401 && !response.ok) return null;
    const text = await response.text();
    // The Host answers its authorization page with token form / pairing markup;
    // anything else (e.g. already authenticated) means we should not merge.
    const hasMethodMarkup = text.includes('id="token-form"') || text.includes("<dsh-device-pairing");
    if (!hasMethodMarkup || !text.includes("</section>")) return null;
    const passHeaders = {};
    for (const name of ["content-security-policy", "accept-ch"]) {
      const value = response.headers.get(name);
      if (value) passHeaders[name] = value;
    }
    const value = { html: text, headers: passHeaders };
    authPageCache = { at: now, origin, value };
    return value;
  } catch {
    return null;
  }
}

/** Insert our account form into the Host's `.methods` grid (or before `</section>`). */
function splicePasswordForm(base, snippet) {
  const pairing = "</dsh-device-pairing>";
  const pairingAt = base.indexOf(pairing);
  if (pairingAt >= 0) {
    const cut = pairingAt + pairing.length;
    return `${base.slice(0, cut)}${snippet}${base.slice(cut)}`;
  }
  const tokenFormAt = base.indexOf('id="token-form"');
  if (tokenFormAt >= 0) {
    const formEnd = base.indexOf("</form>", tokenFormAt);
    if (formEnd >= 0) {
      const cut = formEnd + "</form>".length;
      return `${base.slice(0, cut)}${snippet}${base.slice(cut)}`;
    }
  }
  const tail = base.lastIndexOf("</section>");
  if (tail < 0) return base;
  return `${base.slice(0, tail)}${snippet}${base.slice(tail)}`;
}

/** The Host page with our account form appended inside its methods grid. */
async function mergedAuthorizationPage(state, request, next) {
  const base = await hostAuthorizationPage(state, request);
  if (!base) return null;
  const snippet = passwordFormHtml(state, request, next);
  const body = snippet ? splicePasswordForm(base.html, snippet) : base.html;
  return { body, headers: base.headers };
}

function sendJson(response, status, body) {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(payload.length),
    "cache-control": "no-store",
  });
  response.end(payload);
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      throw Object.assign(new Error("请求过大"), { code: "BODY_TOO_LARGE" });
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw Object.assign(new Error("请求不是合法 JSON"), { code: "BAD_JSON" });
  }
}

function invalidate(state) {
  state.cached = null;
  state.cachedAt = 0;
}

/** Everything the settings page needs; password hashes never leave the Host. */
function publicState(state, request) {
  const config = configFor(state);
  return {
    enabled: config.enabled,
    allowBasicAuth: config.allowBasicAuth,
    cookieMaxAgeDays: config.cookieMaxAgeDays,
    maxFailures: config.maxFailures,
    lockoutMinutes: config.lockoutMinutes,
    loginTitle: config.loginTitle,
    epoch: config.epoch,
    configPath: configPath(state.home),
    secure: isSecureRequest(request, state.webServer),
    users: config.users.map((row) => ({ username: row.username, createdAt: row.createdAt })),
  };
}

async function handleApi(request, response, state) {
  const url = new URL(request.url || "/", "http://host.invalid");
  const path = url.pathname;
  const method = request.method || "GET";
  const notAllowed = () => sendJson(response, 405, { ok: false, error: "method-not-allowed" });
  const bodyOf = async () => {
    try {
      return await readJsonBody(request);
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
      return null;
    }
  };

  if (path === `${API_PREFIX}/status`) {
    if (method !== "GET") return notAllowed();
    return sendJson(response, 200, { ok: true, ...publicState(state, request) });
  }

  if (path === `${API_PREFIX}/users`) {
    if (method !== "POST") return notAllowed();
    const body = await bodyOf();
    if (!body) return;
    const action = String(body.action || "");
    const username = String(body.username || "").trim();
    if (!username) return sendJson(response, 400, { ok: false, error: "需要用户名" });
    if (action === "add" || action === "passwd") {
      const password = String(body.password || "");
      const problem = validatePassword(password, username);
      if (problem) return sendJson(response, 400, { ok: false, error: problem });
      if (action === "passwd" && !findUser(configFor(state), username)) {
        return sendJson(response, 404, { ok: false, error: "没有这个用户" });
      }
      addUser({ username, passwordHash: hashPassword(password), home: state.home });
      invalidate(state);
      disposeUserPeer(state, username);
      logAuth({ home: state.home, event: action === "add" ? "user-added" : "password-changed", username });
      console.info("[dsh-password-auth] 账号已更新", { username, action });
      return sendJson(response, 200, { ok: true, ...publicState(state, request) });
    }
    if (action === "remove") {
      removeUser({ username, home: state.home });
      invalidate(state);
      disposeUserPeer(state, username);
      logAuth({ home: state.home, event: "user-removed", username });
      console.info("[dsh-password-auth] 账号已删除", { username });
      return sendJson(response, 200, { ok: true, ...publicState(state, request) });
    }
    return sendJson(response, 400, { ok: false, error: "未知操作" });
  }

  if (path === `${API_PREFIX}/settings`) {
    if (method !== "POST") return notAllowed();
    const body = await bodyOf();
    if (!body) return;
    const patch = {};
    for (const key of ["enabled", "allowBasicAuth"]) {
      if (typeof body[key] === "boolean") patch[key] = body[key];
    }
    for (const key of ["cookieMaxAgeDays", "maxFailures", "lockoutMinutes"]) {
      if (Number.isFinite(body[key])) patch[key] = Number(body[key]);
    }
    if (typeof body.loginTitle === "string" && body.loginTitle.trim()) {
      patch.loginTitle = body.loginTitle.trim().slice(0, 60);
    }
    writeConfig(patch, state.home);
    invalidate(state);
    return sendJson(response, 200, { ok: true, ...publicState(state, request) });
  }

  if (path === `${API_PREFIX}/audit`) {
    if (method !== "GET") return notAllowed();
    const limit = Number(url.searchParams.get("limit") || 20);
    return sendJson(response, 200, { ok: true, entries: readAuthLog({ home: state.home, limit }) });
  }

  if (path === `${API_PREFIX}/logout-all`) {
    if (method !== "POST") return notAllowed();
    const config = readConfig(state.home);
    writeConfig({ epoch: config.epoch + 1 }, state.home);
    invalidate(state);
    disposeAllPeers(state);
    logAuth({ home: state.home, event: "logout-all", detail: `epoch ${config.epoch + 1}` });
    console.info("[dsh-password-auth] 已注销全部登录", { epoch: config.epoch + 1 });
    return sendJson(response, 200, { ok: true, ...publicState(state, request) });
  }

  return sendJson(response, 404, { ok: false, error: "not-found" });
}

export function apply(ctx, config = {}) {
  const state = {
    home: dshHomeDir(config.home || process.env.DSH_HOME || ""),
    cached: null,
    cachedAt: 0,
    secret: null,
    peers: new Map(),
    limiterKey: "",
    limiter: createLimiter({ maxFailures: 5, lockoutMs: 5 * 60 * 1000 }),
    authentication: null,
    webServer: null,
    authorizeSource: null,
  };
  try {
    syncRuntimeConfig(state, readConfig(state.home));
  } catch {
    /* defaults are fine */
  }

  // `connection:authentication` is the 0.4 colon service key; `connection.authentication`
  // remains the JavaScript property accessor on ctx.connection.
  ctx.inject(["connection", "connection:authentication"], (scope) => {
    let registry;
    try {
      registry = scope.connection?.authentication ?? scope.get?.("connection:authentication");
    } catch {
      registry = undefined;
    }
    if (!registry || typeof registry.register !== "function") {
      console.warn("[dsh-password-auth] connection:authentication 不可用，密码登录未启用");
      return;
    }
    state.authentication = registry;
    const disposeRegistration = registry.register({
      authenticate(request) {
        const hit = checkCredentials(request, state);
        return hit ? ownerPeerFor(scope, state, hit.username, hit.userVersion) : undefined;
      },
    });
    console.info("[dsh-password-auth] 已注册密码认证 provider");
    scope.effect(
      () => () => {
        disposeAllPeers(state);
        if (state.authentication === registry) state.authentication = null;
        Promise.resolve()
          .then(() => disposeRegistration?.())
          .catch(() => {});
      },
      "dsh-password-auth: provider",
    );
  });

  ctx.inject(["webServer"], (scope) => {
    state.webServer = scope.webServer;
    if (typeof ctx.bail === "function") {
      state.authorizeSource = (request) => {
        try {
          const decision = ctx.bail(
            scope.webServer,
            "webserver/authorize",
            {
              headers: request.headers,
              method: request.method,
              url: new URL(request.url || "/", "http://dsh.invalid"),
              transport: "http",
              socket: request.socket,
              signal: request.signal,
            },
            "anonymous",
          );
          // Same fallback WebServer applies to anonymous routes when nobody decides.
          if (!decision || decision.kind === "allow") return 0;
          return Number(decision.status) || 403;
        } catch {
          return 403;
        }
      };
    }

    // Bind every route registration to the fiber so HMR / live reload removes
    // them before a successor mounts (webServer.register itself does not scope).
    scope.effect(() => {
      const disposers = [];
      for (const leaf of ["status", "users", "settings", "logout-all", "audit"]) {
        disposers.push(
          scope.webServer.register({
            kind: "exact",
            path: `${API_PREFIX}/${leaf}`,
            auth: "required",
            handler: async (request, response) => {
              try {
                await handleApi(request, response, state);
              } catch (error) {
                console.warn("[dsh-password-auth] 管理接口失败", error?.message || error);
                if (!response.headersSent) sendJson(response, 500, { ok: false, error: "服务内部错误" });
              }
            },
          }),
        );
      }
      console.info("[dsh-password-auth] 已注册登录中间件与管理接口");
      return () => {
        for (const dispose of disposers.reverse()) {
          try {
            dispose();
          } catch {
            /* already removed */
          }
        }
      };
    }, "dsh-password-auth: routes");

    scope.effect(
      () =>
        scope.on(
          "webserver/request",
          async (request, response, next) => {
            try {
              if (await handleRequest(request, response, state)) return;
            } catch (error) {
              console.warn("[dsh-password-auth] 请求处理失败", error?.message || error);
              if (!response.headersSent) sendStandalone(response, 500, "服务内部错误");
              return;
            }
            await next();
          },
          { prepend: true },
        ),
      "dsh-password-auth: request wall",
    );

    scope.effect(
      () => () => {
        state.webServer = null;
        state.authorizeSource = null;
      },
      "dsh-password-auth: web state",
    );
  });
}
