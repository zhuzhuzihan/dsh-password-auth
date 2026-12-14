// dsh-password-auth — username/password access for a DSH Host.
//
// The Host already decides which credentials it accepts: `connection.authentication`
// is an ordered registry of verifiers, and the built-in Token provider returns
// `undefined` (not 401) when a request carries no DSH cookie. Registering one more
// verifier is therefore the supported way to add a login method — no cookie forgery,
// no reverse proxy, no launch token.
//
// Flow:
//   GET /                     no cookie  → our login page
//   POST .../login            password  → signed cookie + 302
//   any request with cookie   → this provider claims it as the owner Peer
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
  verifyCookie,
  verifyPassword,
} from "./auth.js";
import { addUser, configPath, findUser, readConfig, readSecret, removeUser, writeConfig } from "./store.js";

export const name = "dsh-password-auth";
/** Services are resolved through scoped `ctx.inject` so a late registry cannot block mounting. */
export const inject = [];

const LOGIN_PATH = "/__dsh-password-auth/login";
const LOGOUT_PATH = "/__dsh-password-auth/logout";
const MAX_BODY_BYTES = 8 * 1024;
const CONFIG_TTL_MS = 1000;

const PAGE_CSS = `
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f1115;color:#e8e6e1;
  font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:min(360px,calc(100vw - 40px));padding:28px 24px;border:1px solid #2a2d34;border-radius:14px;background:#161920}
h1{margin:0 0 18px;font-size:17px;font-weight:600}
label{display:block;margin-bottom:12px;font-size:13px;color:#a9a49b}
input{display:block;width:100%;margin-top:6px;padding:10px 12px;border:1px solid #2a2d34;border-radius:9px;
  background:#0f1115;color:inherit;font:inherit}
input:focus{outline:2px solid #4f7cff;outline-offset:1px;border-color:#4f7cff}
button{width:100%;margin-top:6px;padding:11px;border:0;border-radius:9px;background:#4f7cff;color:#fff;
  font:inherit;font-weight:600;cursor:pointer}
button:hover{background:#5f88ff}
.error{margin:0 0 14px;padding:9px 11px;border-radius:8px;background:#3a1d20;color:#ffb4ab;font-size:13px}
.hint{margin:14px 0 0;font-size:12px;color:#7c776e}
`;

function nowMs() {
  return Date.now();
}

function configFor(state) {
  const at = nowMs();
  if (!state.cached || at - state.cachedAt > CONFIG_TTL_MS) {
    state.cached = readConfig(state.home);
    state.cachedAt = at;
  }
  return state.cached;
}

function secretFor(state) {
  if (!state.secret) state.secret = readSecret(state.home);
  return state.secret;
}

function ownerPeer(scope, state) {
  if (!state.peer) {
    state.peer = scope.connection.createPeer({ principal: { kind: "owner" } });
  }
  return state.peer;
}

/** @returns {{kind:'cookie'|'basic', username:string} | null} */
function checkCredentials(request, state) {
  const config = configFor(state);
  if (!config.enabled || config.users.length === 0) return null;
  const headers = request?.headers || {};
  const cookie = readCookie(headers, config.cookieName);
  if (cookie) {
    const payload = verifyCookie(cookie, secretFor(state), nowMs());
    if (payload && payload.e === config.epoch && findUser(config, payload.u)) {
      return { kind: "cookie", username: payload.u };
    }
  }
  if (!config.allowBasicAuth) return null;
  const basic = parseBasicAuth(headers);
  if (!basic) return null;
  const user = findUser(config, basic.username);
  if (!user) return null;
  if (!verifyPassword(basic.password, user.passwordHash)) return null;
  return { kind: "basic", username: user.username };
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
    "content-security-policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ...headers,
  });
  response.end(payload);
}

function safeNext(value) {
  const text = String(value || "");
  if (!text.startsWith("/") || text.startsWith("//") || text.includes("\\")) return "/";
  if (text.length > 2048) return "/";
  return text;
}

function renderLogin(state, { csrf, error, next }) {
  const config = configFor(state);
  const title = escapeHtml(config.loginTitle || "DSH 登录");
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><style>${PAGE_CSS}</style></head>
<body><main>
<h1>${title}</h1>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ""}
<form method="post" action="${LOGIN_PATH}" autocomplete="on">
<input type="hidden" name="_csrf" value="${escapeHtml(csrf)}">
<input type="hidden" name="next" value="${escapeHtml(next)}">
<label>用户名<input name="username" autocomplete="username" autocapitalize="username" required autofocus></label>
<label>密码<input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">登录</button>
</form>
<p class="hint">登录 ${escapeHtml(String(config.cookieMaxAgeDays))} 天内有效。</p>
</main></body></html>`;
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

function cookieHeader(config, value, maxAgeSeconds) {
  const bits = [
    `${config.cookieName}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  return bits.join("; ");
}

/** Handle our own paths, then the login wall. Returns true when the response is finished. */
async function handleRequest(request, response, state) {
  const config = configFor(state);
  if (!config.enabled) return false;
  const url = new URL(request.url || "/", "http://host.invalid");
  const path = url.pathname;
  const address = clientAddress(request);

  if (path === LOGIN_PATH && request.method === "POST") {
    let form;
    try {
      form = await readForm(request);
    } catch (error) {
      if (error.code === "BODY_TOO_LARGE") send(response, 413, "请求过大");
      else send(response, 400, "请求无法解析");
      return true;
    }
    const next = safeNext(form.get("next") || url.searchParams.get("next"));
    if (!checkCsrf(secretFor(state), address, form.get("_csrf"), nowMs())) {
      send(response, 400, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: "表单已过期，请重试。", next }));
      return true;
    }
    const locked = state.limiter.lockedFor(address);
    if (locked > 0) {
      const minutes = Math.max(1, Math.ceil(locked / 60000));
      send(response, 429, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: `尝试次数过多，请 ${minutes} 分钟后再试。`, next }));
      return true;
    }
    const username = form.get("username").trim();
    const password = form.get("password");
    const user = findUser(config, username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      state.limiter.fail(address);
      console.info("[dsh-password-auth] 登录失败", { username: username.slice(0, 64), address });
      send(response, 401, renderLogin(state, { csrf: makeCsrf(secretFor(state), address), error: "用户名或密码不正确。", next }));
      return true;
    }
    state.limiter.succeed(address);
    const { value } = signCookie({
      username: user.username,
      secret: secretFor(state),
      maxAgeDays: config.cookieMaxAgeDays,
      now: nowMs(),
      epoch: config.epoch,
    });
    console.info("[dsh-password-auth] 登录成功", { username: user.username, address });
    response.writeHead(302, {
      location: next,
      "cache-control": "no-store",
      "set-cookie": cookieHeader(config, value, config.cookieMaxAgeDays * 24 * 60 * 60),
    });
    response.end();
    return true;
  }

  if (path === LOGIN_PATH) {
    send(response, 200, renderLogin(state, {
      csrf: makeCsrf(secretFor(state), address),
      error: "",
      next: safeNext(url.searchParams.get("next") || "/"),
    }));
    return true;
  }

  if (path === LOGOUT_PATH) {
    response.writeHead(302, {
      location: "/",
      "cache-control": "no-store",
      "set-cookie": cookieHeader(config, "", 0),
    });
    response.end();
    return true;
  }

  if (checkCredentials(request, state)) return false;

  const accept = headerValue(request.headers, "accept");
  const document =
    request.method === "GET" &&
    !path.startsWith("/api") &&
    !path.startsWith("/dsh-password-auth") &&
    (path === "/" || /text\/html/i.test(accept));
  if (!document) return false;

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

  send(response, 200, renderLogin(state, {
    csrf: makeCsrf(secretFor(state), address),
    error: "",
    next: safeNext(path + (url.search || "")),
  }));
  return true;
}


const API_PREFIX = "/dsh-password-auth";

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
function publicState(state) {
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
    return sendJson(response, 200, { ok: true, ...publicState(state) });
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
      if (password.length < 6) return sendJson(response, 400, { ok: false, error: "密码至少 6 位" });
      if (action === "passwd" && !findUser(configFor(state), username)) {
        return sendJson(response, 404, { ok: false, error: "没有这个用户" });
      }
      addUser({ username, passwordHash: hashPassword(password), home: state.home });
      invalidate(state);
      console.info("[dsh-password-auth] 账号已更新", { username, action });
      return sendJson(response, 200, { ok: true, ...publicState(state) });
    }
    if (action === "remove") {
      removeUser({ username, home: state.home });
      invalidate(state);
      console.info("[dsh-password-auth] 账号已删除", { username });
      return sendJson(response, 200, { ok: true, ...publicState(state) });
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
    return sendJson(response, 200, { ok: true, ...publicState(state) });
  }

  if (path === `${API_PREFIX}/logout-all`) {
    if (method !== "POST") return notAllowed();
    const config = readConfig(state.home);
    writeConfig({ epoch: config.epoch + 1 }, state.home);
    invalidate(state);
    console.info("[dsh-password-auth] 已注销全部登录", { epoch: config.epoch + 1 });
    return sendJson(response, 200, { ok: true, ...publicState(state) });
  }

  return sendJson(response, 404, { ok: false, error: "not-found" });
}

export function apply(ctx, config = {}) {
  const state = {
    home: config.home || process.env.DSH_HOME || "",
    cached: null,
    cachedAt: 0,
    secret: null,
    peer: null,
    limiter: createLimiter({
      maxFailures: 5,
      lockoutMs: 5 * 60 * 1000,
    }),
  };
  // Pick up tuning once: the limiter reads its window from the file at boot.
  try {
    const initial = readConfig(state.home);
    state.limiter = createLimiter({
      maxFailures: initial.maxFailures,
      lockoutMs: initial.lockoutMinutes * 60 * 1000,
    });
  } catch {
    /* defaults are fine */
  }

  // Both names are required: DSH resolves a service's own sub-services through the
  // calling fiber, so a scope that injects only `connection` cannot read
  // `connection.authentication` (the same trap the panel's owner admission hit).
  ctx.inject(["connection", "connection.authentication"], (scope) => {
    let registry;
    try {
      registry = scope.connection?.authentication ?? scope.get?.("connection.authentication");
    } catch {
      registry = undefined;
    }
    if (!registry || typeof registry.register !== "function") {
      console.warn("[dsh-password-auth] connection.authentication 不可用，密码登录未启用");
      return;
    }
    try {
      const dispose = registry.register({
        authenticate(request) {
          const hit = checkCredentials(request, state);
          return hit ? ownerPeer(scope, state) : undefined;
        },
      });
      console.info("[dsh-password-auth] 已注册密码认证 provider");
      scope.effect(
        () => () => {
          state.peer = null;
          Promise.resolve()
            .then(() => dispose())
            .catch(() => {});
        },
        "dsh-password-auth: provider",
      );
    } catch (error) {
      console.warn("[dsh-password-auth] 注册 provider 失败", error?.message || error);
    }
  });

  ctx.inject(["webServer"], (scope) => {
    for (const leaf of ["status", "users", "settings", "logout-all"]) {
      scope.webServer.register({
        kind: "exact",
        path: `${API_PREFIX}/${leaf}`,
        handler: async (request, response) => {
          try {
            await handleApi(request, response, state);
          } catch (error) {
            console.warn("[dsh-password-auth] 管理接口失败", error?.message || error);
            if (!response.headersSent) sendJson(response, 500, { ok: false, error: "服务内部错误" });
          }
        },
      });
    }
    scope.on(
      "webserver/request",
      async (request, response, next) => {
        try {
          if (await handleRequest(request, response, state)) return;
        } catch (error) {
          console.warn("[dsh-password-auth] 请求处理失败", error?.message || error);
          if (!response.headersSent) send(response, 500, "服务内部错误");
          return;
        }
        await next();
      },
      { prepend: true },
    );
  });
}
