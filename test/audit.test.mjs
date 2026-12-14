import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AUDIT_FILE, logAuth, readAuthLog } from "../lib/audit.js";

function home(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dpa-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("entries append as JSONL and come back newest first", (t) => {
  const dir = home(t);
  logAuth({ home: dir, event: "login-ok", username: "zihan", address: "10.0.0.5" });
  logAuth({ home: dir, event: "login-failed", username: "zihan", address: "10.0.0.6" });
  const file = path.join(dir, AUDIT_FILE);
  assert.equal(fs.readFileSync(file, "utf8").trim().split("\n").length, 2);
  const rows = readAuthLog({ home: dir, limit: 5 });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].event, "login-failed");
  assert.equal(rows[1].event, "login-ok");
  assert.match(rows[0].at, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test("limit caps the slice and missing files read as empty", (t) => {
  const dir = home(t);
  assert.deepEqual(readAuthLog({ home: dir }), []);
  for (let i = 0; i < 30; i += 1) logAuth({ home: dir, event: "login-ok", username: "u" + i });
  assert.equal(readAuthLog({ home: dir, limit: 5 }).length, 5);
  assert.equal(readAuthLog({ home: dir, limit: 999 }).length, 30);
});

test("a torn trailing line does not break the reader", (t) => {
  const dir = home(t);
  logAuth({ home: dir, event: "login-ok", username: "zihan" });
  fs.appendFileSync(path.join(dir, AUDIT_FILE), '{"at":"trunc');
  const rows = readAuthLog({ home: dir, limit: 10 });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].event, "login-ok");
});

test("an unwritable home never throws out of logAuth", () => {
  assert.doesNotThrow(() => logAuth({ home: "", event: "login-ok" }));
});
