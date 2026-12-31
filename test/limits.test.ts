import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { CallLimiter, validatePolicy, PolicyError } from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

test("validatePolicy accepts limits, rejects empty/typo/window-without-cap", () => {
  assert.ok(validatePolicy({ limits: [{ tool: "search_*", maxCalls: 30, windowMs: 60000 }] }).limits);
  assert.ok(validatePolicy({ limits: [{ maxRepeats: 3 }] }).limits);
  for (const bad of [
    { limits: [] },
    { limits: [{ tool: "x" }] },
    { limits: [{ windowMs: 1000 }] },
    { limits: [{ maxCalls: 0 }] },
    { limits: [{ maxCalls: 1.5 }] },
    { limits: [{ maxCalls: 5, windowMs: 50 }] },
    { limits: [{ tool: "*/x", maxCalls: 5 }] },
    { limits: [{ maxCalls: 5, mxCalls: 6 }] },
  ]) assert.throws(() => validatePolicy(bad), PolicyError, JSON.stringify(bad));
});

test("sliding window: cap, denial does not consume, window recovers", () => {
  const limiter = new CallLimiter({ limits: [{ tool: "search", maxCalls: 2, windowMs: 1000 }] });
  const call = { tool: "search", args: { q: "a" } };
  assert.deepEqual(limiter.check(call, 0), []);
  assert.deepEqual(limiter.check({ tool: "other", args: {} }, 0), []); // unmatched tool
  assert.deepEqual(limiter.check(call, 100), []);
  const denied = limiter.check(call, 200);
  assert.match(denied[0]!, /rate limit/);
  assert.match(denied[0]!, /retry in ~800ms/);
  // Denied call was not counted: at t=1001 the t=0 call leaves the window.
  assert.deepEqual(limiter.check(call, 1001), []);
});

test("session budget and repeat circuit breaker", () => {
  const limiter = new CallLimiter({
    limits: [
      { maxSessionCalls: 3 },
      { tool: "read_file", maxRepeats: 2 },
    ],
  });
  const same = { tool: "read_file", args: { path: "a.md" } };
  assert.deepEqual(limiter.check(same, 0), []);
  assert.deepEqual(limiter.check({ tool: "read_file", args: { path: "b.md" } }, 0), []);
  assert.deepEqual(limiter.check(same, 0), []);
  // 4th call: session budget (3) trips; identical repeat would too.
  const denied = limiter.check(same, 0);
  assert.ok(denied.some((r) => /session budget/.test(r)), denied.join(";"));
  assert.ok(denied.some((r) => /circuit breaker/.test(r)), denied.join(";"));

  // Argument key order does not dodge the repeat fingerprint.
  const l2 = new CallLimiter({ limits: [{ maxRepeats: 1 }] });
  assert.deepEqual(l2.check({ tool: "t", args: { a: 1, b: 2 } }, 0), []);
  assert.match(l2.check({ tool: "t", args: { b: 2, a: 1 } }, 0)[0]!, /circuit breaker/);
  assert.deepEqual(l2.check({ tool: "t", args: { a: 1, b: 3 } }, 0), []);
});

// ------------------------------------------------------------ proxy e2e

interface Harness {
  send: (msg: unknown) => void;
  next: () => Promise<any>;
  serverLog: string;
  audit: string;
  close: () => Promise<number>;
}
function startProxy(policy: unknown, extraArgs: string[] = []): Harness {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-limits-"));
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
const callMsg = (id: number, path: string) => ({
  jsonrpc: "2.0", id, method: "tools/call",
  params: { name: "read_file", arguments: { path } },
});

test("proxy enforces repeat breaker: identical loop denied -32004, audited, not forwarded", async () => {
  const h = startProxy({ allowTools: ["read_file"], limits: [{ maxRepeats: 2 }] });
  h.send(callMsg(1, "a.md"));
  assert.match((await h.next()).result.content[0].text, /called read_file/);
  h.send(callMsg(2, "a.md"));
  assert.match((await h.next()).result.content[0].text, /called read_file/);
  h.send(callMsg(3, "a.md")); // the loop
  const denied = await h.next();
  assert.equal(denied.error.code, -32004);
  assert.match(denied.error.message, /circuit breaker/);
  h.send(callMsg(4, "b.md")); // different arguments still work
  assert.match((await h.next()).result.content[0].text, /called read_file/);
  assert.equal(await h.close(), 0);
  const forwarded = readFileSync(h.serverLog, "utf8").trim().split("\n");
  assert.equal(forwarded.length, 3, "denied repeat must never reach the server");
  const audit = readFileSync(h.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const limitDenials = audit.filter((a: any) => a.override === "limit-exceeded");
  assert.equal(limitDenials.length, 1);
  assert.equal(limitDenials[0].decision, "deny");
});

test("proxy shadow + limits forwards but audits the would-deny", async () => {
  const h = startProxy(
    { allowTools: ["read_file"], limits: [{ maxSessionCalls: 1 }] }, ["--shadow"]);
  h.send(callMsg(1, "a.md"));
  assert.match((await h.next()).result.content[0].text, /called read_file/);
  h.send(callMsg(2, "b.md"));
  assert.match((await h.next()).result.content[0].text, /called read_file/); // forwarded
  assert.equal(await h.close(), 0);
  const audit = readFileSync(h.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const would = audit.filter((a: any) => a.override === "limit-exceeded");
  assert.equal(would.length, 1);
  assert.equal(would[0].shadow, true);
});
