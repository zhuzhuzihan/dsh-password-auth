// Durable preferences and the cookie signing secret.
// Kept next to dsh-proxy.json at the Harness home root so a profile reset does
// not silently drop every password (and so `dsh plugin add` never rewrites it).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

export const CONFIG_FILE = "dsh-password-auth.json";
export const SECRET_FILE = "dsh-password-auth.secret";

const DEFAULTS = Object.freeze({
  enabled: true,
  cookieMaxAgeDays: 30,
  allowBasicAuth: true,
  maxFailures: 5,
  lockoutMinutes: 5,
  loginTitle: "DSH 登录",
  /** false = append the account form to the Host authorization page. */
  standalone: false,
  cookieName: "dsh_pw",
  /** Bumped by `logout-all`; cookies signed for another epoch are rejected. */
  epoch: 0,
  users: [],
});

export function dshHomeDir(explicit) {
  const home = explicit || process.env.DSH_HOME || "";
  if (home.trim()) return path.normalize(home.trim());
  return path.join(os.homedir(), ".dsh");
}

export function configPath(home) {
  return path.join(dshHomeDir(home), CONFIG_FILE);
}

export function secretPath(home) {
  return path.join(dshHomeDir(home), SECRET_FILE);
}

function writePrivate(file, text) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* best effort on filesystems without POSIX modes */
  }
}

function normalize(raw) {
  const merged = { ...DEFAULTS, ...(raw && typeof raw === "object" ? raw : {}) };
  merged.cookieMaxAgeDays = Number.isFinite(merged.cookieMaxAgeDays)
    ? Math.max(1, Math.min(365, Math.floor(merged.cookieMaxAgeDays)))
    : DEFAULTS.cookieMaxAgeDays;
  merged.maxFailures = Number.isFinite(merged.maxFailures)
    ? Math.max(1, Math.min(50, Math.floor(merged.maxFailures)))
    : DEFAULTS.maxFailures;
  merged.lockoutMinutes = Number.isFinite(merged.lockoutMinutes)
    ? Math.max(1, Math.min(1440, Math.floor(merged.lockoutMinutes)))
    : DEFAULTS.lockoutMinutes;
  merged.enabled = merged.enabled !== false;
  merged.standalone = merged.standalone === true;
  merged.allowBasicAuth = merged.allowBasicAuth !== false;
  merged.epoch = Number.isInteger(merged.epoch) ? merged.epoch : 0;
  merged.cookieName = String(merged.cookieName || DEFAULTS.cookieName).replace(/[^\w.-]/g, "") || DEFAULTS.cookieName;
  merged.users = Array.isArray(merged.users)
    ? merged.users
        .filter((row) => row && typeof row.username === "string" && typeof row.passwordHash === "string")
        .map((row) => ({
          username: row.username,
          passwordHash: row.passwordHash,
          version: Number.isInteger(row.version) && row.version >= 0 ? row.version : 0,
          createdAt: typeof row.createdAt === "string" ? row.createdAt : new Date().toISOString(),
          updatedAt: typeof row.updatedAt === "string" ? row.updatedAt : "",
        }))
    : [];
  return merged;
}

export function readConfig(home) {
  const file = configPath(home);
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return normalize(null);
    throw error;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // A corrupt file must not lock the operator out of their own Host: fall back
    // to defaults and let the next write repair it.
    return normalize(null);
  }
  return normalize(parsed);
}

export function writeConfig(patch, home) {
  const current = readConfig(home);
  const next = normalize({ ...current, ...patch });
  writePrivate(configPath(home), `${JSON.stringify(next, null, 2)}\n`);
  return next;
}

/** 32 random bytes, created once per Harness home. */
export function readSecret(home) {
  const file = secretPath(home);
  try {
    const text = fs.readFileSync(file, "utf8").trim();
    if (/^[0-9a-f]{64}$/i.test(text)) return Buffer.from(text, "hex");
  } catch {
    /* create below */
  }
  const secret = crypto.randomBytes(32);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  writePrivate(file, `${secret.toString("hex")}\n`);
  return secret;
}

export function addUser({ username, passwordHash, home }) {
  const name = String(username || "").trim();
  if (!name) throw new Error("username is required");
  const config = readConfig(home);
  const previous = config.users.find((row) => row.username === name);
  const users = config.users.filter((row) => row.username !== name);
  users.push({
    username: name,
    passwordHash,
    // Bumping this invalidates cookies signed for the previous password.
    version: previous ? (Number.isInteger(previous.version) ? previous.version : 0) + 1 : 0,
    createdAt: previous?.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });
  return writeConfig({ users }, home);
}

export function removeUser({ username, home }) {
  const name = String(username || "").trim();
  const config = readConfig(home);
  const users = config.users.filter((row) => row.username !== name);
  if (users.length === config.users.length) return { removed: false, config };
  return { removed: true, config: writeConfig({ users }, home) };
}

export function findUser(config, username) {
  const name = String(username || "");
  return config.users.find((row) => row.username === name) || null;
}
