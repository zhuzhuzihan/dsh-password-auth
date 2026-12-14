#!/usr/bin/env node
// Manage the accounts this plugin accepts. Kept out of the plugin itself so
// `dsh web` never has to prompt for input during startup.
import fs from "node:fs";
import { hashPassword, validatePassword } from "../lib/auth.js";
import {
  addUser,
  configPath,
  dshHomeDir,
  readConfig,
  removeUser,
  writeConfig,
} from "../lib/store.js";

const USAGE = `dsh-password-auth —— 账号密码登录

用法：
  dsh-password-auth user add <用户名> [--password <密码>]
  dsh-password-auth passwd <用户名> [--password <密码>]
  dsh-password-auth remove <用户名>
  dsh-password-auth status
  dsh-password-auth logout-all
  dsh-password-auth enable | disable

环境：
  DSH_HOME   Harness 数据目录（默认 ~/.dsh）
  配置：$DSH_HOME/dsh-password-auth.json（0600）
`;

function arg(name) {
  const at = process.argv.indexOf(name);
  return at >= 0 ? process.argv[at + 1] : undefined;
}

async function promptHidden(question) {
  const stdin = process.stdin;
  const stdout = process.stdout;
  stdout.write(question);
  if (!stdin.isTTY) {
    const chunks = [];
    for await (const chunk of stdin) chunks.push(chunk);
    const text = Buffer.concat(chunks).toString("utf8").split("\n")[0];
    stdout.write("\n");
    return text;
  }
  stdin.setRawMode(true);
  stdin.resume();
  const chars = [];
  return new Promise((resolve) => {
    const onData = (buffer) => {
      for (const byte of buffer) {
        const char = String.fromCharCode(byte);
        if (char === "\r" || char === "\n") {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener("data", onData);
          stdout.write("\n");
          resolve(chars.join(""));
          return;
        }
        if (byte === 3) {
          stdin.setRawMode(false);
          process.exit(130);
        }
        if (byte === 127 || byte === 8) {
          chars.pop();
          continue;
        }
        chars.push(char);
      }
    };
    stdin.on("data", onData);
  });
}

async function passwordFor() {
  const inline = arg("--password");
  if (inline !== undefined) {
    if (!inline) throw new Error("密码不能为空");
    return inline;
  }
  const first = await promptHidden("密码：");
  if (!first) throw new Error("密码不能为空");
  const again = await promptHidden("再输一次：");
  if (first !== again) throw new Error("两次输入不一致");
  return first;
}

function status() {
  const home = dshHomeDir(arg("--home"));
  const config = readConfig(home);
  const file = configPath(home);
  let exists = true;
  try {
    fs.accessSync(file);
  } catch {
    exists = false;
  }
  return {
    home,
    config: file,
    config_exists: exists,
    enabled: config.enabled,
    allow_basic_auth: config.allowBasicAuth,
    cookie_max_age_days: config.cookieMaxAgeDays,
    users: config.users.map((row) => ({ username: row.username, created_at: row.createdAt })),
    epoch: config.epoch,
    max_failures: config.maxFailures,
    lockout_minutes: config.lockoutMinutes,
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const [op, sub, name] = argv;
  const home = arg("--home");

  if (!op || op === "--help" || op === "-h" || op === "help") {
    process.stdout.write(USAGE);
    return;
  }

  if (op === "status") {
    process.stdout.write(`${JSON.stringify(status(), null, 2)}\n`);
    return;
  }

  if (op === "user" && sub === "add") {
    if (!name) throw new Error("需要用户名");
    const password = await passwordFor();
    const problem = validatePassword(password, name);
    if (problem) throw new Error(problem);
    const config = addUser({ username: name, passwordHash: hashPassword(password), home });
    process.stdout.write(`${JSON.stringify({ ok: true, username: name, users: config.users.length }, null, 2)}\n`);
    return;
  }

  if (op === "passwd" || (op === "user" && sub === "passwd")) {
    const username = op === "passwd" ? sub : name;
    if (!username) throw new Error("需要用户名");
    const current = readConfig(home);
    if (!current.users.some((row) => row.username === username)) {
      throw new Error(`没有这个用户：${username}`);
    }
    const password = await passwordFor();
    const problem = validatePassword(password, username);
    if (problem) throw new Error(problem);
    const config = addUser({ username, passwordHash: hashPassword(password), home });
    process.stdout.write(`${JSON.stringify({ ok: true, username, users: config.users.length }, null, 2)}\n`);
    return;
  }

  if (op === "remove" || (op === "user" && sub === "remove")) {
    const username = op === "remove" ? sub : name;
    if (!username) throw new Error("需要用户名");
    const result = removeUser({ username, home });
    process.stdout.write(`${JSON.stringify({ ok: true, removed: result.removed, users: result.config.users.length }, null, 2)}\n`);
    return;
  }

  if (op === "logout-all") {
    const config = readConfig(home);
    const next = writeConfig({ epoch: config.epoch + 1 }, home);
    process.stdout.write(`${JSON.stringify({ ok: true, epoch: next.epoch, note: "所有已签发的登录立即失效" }, null, 2)}\n`);
    return;
  }

  if (op === "enable" || op === "disable") {
    const next = writeConfig({ enabled: op === "enable" }, home);
    process.stdout.write(`${JSON.stringify({ ok: true, enabled: next.enabled }, null, 2)}\n`);
    return;
  }

  process.stderr.write(USAGE);
  process.exitCode = 2;
}

main().catch((error) => {
  process.stderr.write(`dsh-password-auth: ${error?.message || error}\n`);
  process.exitCode = 1;
});
