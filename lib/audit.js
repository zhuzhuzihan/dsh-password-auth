// Append-only sign-in history, separate from the Host's own logs.
//
// The point is answering "who has been using my Host": process stdout scrolls
// away and dies with the service, so successful and failed sign-ins land here
// in a small, rotatable JSONL file that the settings page can read back.
import fs from "node:fs";
import path from "node:path";

export const AUDIT_FILE = "dsh-password-auth-audit.jsonl";
const MAX_BYTES = 1024 * 1024;
const KEEP = 2;

function auditPath(home) {
  return path.join(home, AUDIT_FILE);
}

function rotate(file) {
  try {
    if (fs.statSync(file).size < MAX_BYTES) return;
  } catch {
    return;
  }
  for (let index = KEEP - 1; index >= 1; index -= 1) {
    const from = `${file}.${index}`;
    const to = `${file}.${index + 1}`;
    try {
      fs.renameSync(from, to);
    } catch {
      /* older shard absent */
    }
  }
  try {
    fs.renameSync(file, `${file}.1`);
  } catch {
    /* raced with another writer; dropping one rotate is acceptable */
  }
}

/**
 * Record one event. Never throws: an unwritable audit file must not block a
 * login the operator already proved they own.
 * @param {{home: string, event: string, username?: string, address?: string, detail?: string}} entry
 */
export function logAuth({ home, event, username = "", address = "", detail = "" }) {
  if (!home) return;
  const row = {
    at: new Date().toISOString(),
    event: String(event),
    username: String(username).slice(0, 64),
    address: String(address).slice(0, 64),
  };
  if (detail) row.detail = String(detail).slice(0, 200);
  try {
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    const file = auditPath(home);
    rotate(file);
    fs.appendFileSync(file, `${JSON.stringify(row)}\n`, { mode: 0o600 });
  } catch {
    /* best effort */
  }
}

/**
 * Newest-first slice for the settings page.
 * @param {{home: string, limit?: number}} options
 * @returns {Array<{at: string, event: string, username: string, address: string, detail?: string}>}
 */
export function readAuthLog({ home, limit = 20 }) {
  const max = Math.max(1, Math.min(200, Number(limit) || 20));
  const file = auditPath(home);
  let text = "";
  try {
    const size = fs.statSync(file).size;
    const take = Math.min(size, 64 * 1024);
    const fd = fs.openSync(file, "r");
    try {
      const buffer = Buffer.alloc(take);
      fs.readSync(fd, buffer, 0, take, size - take);
      text = buffer.toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return [];
  }
  const rows = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      rows.push(JSON.parse(line));
    } catch {
      /* a torn final line is expected after a crash */
    }
  }
  return rows.reverse().slice(0, max);
}
