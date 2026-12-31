import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isMethodAllowed, validatePolicy, PolicyError } from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

interface Harness {
  send: (msg: unknown) => void;
  next: () => Promise<any>;
  serverLog: string;
  audit: string;
  close: () => Promise<number>;
}

function startProxy(policy: unknown, extraArgs: string[] = []): Harness {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-methods-"));
  const policyPath = join(dir, "policy.json");
  const serverLog = join(dir, "server.log");
  const audit = join(dir, "audit.jsonl");
  writeFileSync(policyPath, JSON.stringify(policy));
  const proc: ChildProcess = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--audit", audit, ...extraArgs, "--",
     process.execPath, FAKE],
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, FAKE_SERVER_LOG: serverLog } });
  let buf = "";
  const queue: any[] = [];
  const waiters: Array<(v: any) => void> = [];
  proc.stdout!.setEncoding("utf8");
  proc.stdout!.on("data", (chunk: string) => {
    buf += chunk;
    let i: number;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (waiters.length) waiters.shift()!(msg); else queue.push(msg);
    }
  });
  proc.stderr!.resume();
  return {
    serverLog, audit,
    send: (msg) => proc.stdin!.write(JSON.stringify(msg) + "\n"),
    next: () => queue.length ? Promise.resolve(queue.shift())
      : new Promise((res, rej) => {
          const t = setTimeout(() => rej(new Error("timed out waiting for proxy response")), 5000);
          waiters.push((v) => { clearTimeout(t); res(v); });
        }),
    close: () => new Promise((res) => { proc.on("exit", (c) => res(c ?? -1)); proc.stdin!.end(); }),
  };
}

const BASE = ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"];
const POLICY = { allowTools: ["read_file"], allowMethods: BASE };

test("isMethodAllowed: unset allows all, set is exact + trailing-* glob, case-sensitive", () => {
  assert.equal(isMethodAllowed({}, "resources/read"), true);
  assert.equal(isMethodAllowed({ allowMethods: [] }, "ping"), false);
  assert.equal(isMethodAllowed({ allowMethods: ["resources/*"] }, "resources/read"), true);
  assert.equal(isMethodAllowed({ allowMethods: ["resources/*"] }, "resources"), false);
  assert.equal(isMethodAllowed({ allowMethods: ["Ping"] }, "ping"), false);
});

test("validatePolicy accepts allowMethods, rejects non-trailing glob", () => {
  assert.deepEqual(validatePolicy({ allowMethods: ["resources/*"] }).allowMethods, ["resources/*"]);
  assert.throws(() => validatePolicy({ allowMethods: ["*/read"] }), PolicyError);
});

test("proxy allowMethods: listed methods pass, resources/read refused + audited, never forwarded", async () => {
  const h = startProxy(POLICY);
  h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal((await h.next()).result.serverInfo.name, "fake-mcp-server");
  h.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  h.send({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "file:///etc/passwd" } });
  const denied = await h.next();
  assert.equal(denied.id, 2);
  assert.equal(denied.error.code, -32001);
  assert.match(denied.error.message, /allowMethods/);
  // Unlisted notification is dropped silently (no id to answer), and a
  // client response (no method) still passes through to the server.
  h.send({ jsonrpc: "2.0", method: "notifications/roots/list_changed" });
  h.send({ jsonrpc: "2.0", id: 99, result: { roots: [] } });
  h.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_file", arguments: {} } });
  // The fake server answers the id-99 client response with -32601; skip
  // anything that is not the tools/call reply.
  let callResp = await h.next();
  while (callResp.id !== 3) callResp = await h.next();
  assert.match(callResp.result.content[0].text, /called read_file/);
  assert.equal(await h.close(), 0);
  const seen = readFileSync(h.serverLog, "utf8");
  assert.ok(!seen.includes("resources/read"), "denied method must never reach the server");
  assert.ok(!seen.includes("roots/list_changed"), "denied notification must never reach the server");
  const audit = readFileSync(h.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const methodDenials = audit.filter((a: any) => a.override === "method-not-allowed");
  assert.equal(methodDenials.length, 2);
  assert.equal(methodDenials[0].tool, "(method:resources/read)");
  assert.equal(methodDenials[0].decision, "deny");
});

test("proxy allowMethods without tools/call denies every call at the method gate", async () => {
  const h = startProxy({ allowTools: ["read_file"], allowMethods: ["initialize", "ping"] });
  h.send({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: {} } });
  const denied = await h.next();
  assert.equal(denied.error.code, -32001);
  assert.match(denied.error.message, /tools\/call/);
  await h.close();
  assert.ok(!existsSync(h.serverLog) || !readFileSync(h.serverLog, "utf8").includes("tools/call"));
});

test("proxy shadow + allowMethods forwards but audits the would-deny", async () => {
  const h = startProxy(POLICY, ["--shadow"]);
  h.send({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "file:///x" } });
  const resp = await h.next(); // fake server answers method-not-found: it was forwarded
  assert.equal(resp.error.code, -32601);
  await h.close();
  assert.match(readFileSync(h.serverLog, "utf8"), /resources\/read/);
  const audit = JSON.parse(readFileSync(h.audit, "utf8").trim());
  assert.equal(audit.override, "method-not-allowed");
  assert.equal(audit.shadow, true);
});

test("proxy without allowMethods keeps legacy forwarding of other methods", async () => {
  const h = startProxy({ allowTools: ["read_file"] });
  h.send({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "file:///x" } });
  assert.equal((await h.next()).error.code, -32601); // reached the fake server
  await h.close();
});
