import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// dist/test/proxy.test.js -> repo root is two levels up
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

interface Harness {
  proc: ChildProcess;
  send: (msg: unknown) => void;
  next: () => Promise<any>;
  serverLog: string;
  audit: string;
  stderr: () => string;
  close: () => Promise<number>;
}

function startProxy(policy: unknown, extraArgs: string[] = []): Harness {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-proxy-"));
  const policyPath = join(dir, "policy.json");
  const serverLog = join(dir, "server.log");
  const audit = join(dir, "audit.jsonl");
  writeFileSync(policyPath, JSON.stringify(policy));
  const proc = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--audit", audit, ...extraArgs, "--",
     process.execPath, FAKE],
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, FAKE_SERVER_LOG: serverLog } });
  let buf = "";
  let err = "";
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
  proc.stderr!.setEncoding("utf8");
  proc.stderr!.on("data", (c: string) => { err += c; });
  return {
    proc, serverLog, audit,
    send: (msg) => proc.stdin!.write(JSON.stringify(msg) + "\n"),
    next: () => queue.length ? Promise.resolve(queue.shift())
      : new Promise((res, rej) => {
          const t = setTimeout(() => rej(new Error("timed out waiting for proxy response")), 5000);
          waiters.push((v) => { clearTimeout(t); res(v); });
        }),
    stderr: () => err,
    close: () => new Promise((res) => { proc.on("exit", (c) => res(c ?? -1)); proc.stdin!.end(); }),
  };
}

const POLICY = {
  allowTools: ["read_file", "write_file"],
  denyTools: ["exec_*"],
  confirmTools: ["write_file"],
  denyArgPatterns: ["\\.env"],
};
const call = (id: number, name: string, args: Record<string, unknown> = {}) =>
  ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

test("proxy forwards initialize and allowed calls, denies without forwarding", async () => {
  const h = startProxy(POLICY);
  h.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
  const init = await h.next();
  assert.equal(init.result.serverInfo.name, "fake-mcp-server");

  h.send(call(2, "read_file", { path: "a.ts" }));
  const ok = await h.next();
  assert.match(ok.result.content[0].text, /called read_file/);

  h.send(call(3, "exec_shell", { cmd: "rm -rf /" }));
  const denied = await h.next();
  assert.equal(denied.id, 3);
  assert.equal(denied.error.code, -32001);
  assert.equal(denied.error.data.decision, "deny");

  h.send(call(4, "read_file", { path: "config/.env" }));
  const argDenied = await h.next();
  assert.equal(argDenied.error.code, -32001);

  const code = await h.close();
  assert.equal(code, 0);
  const seen = readFileSync(h.serverLog, "utf8");
  assert.match(seen, /tools\/call:read_file/);
  assert.ok(!seen.includes("exec_shell"), "denied call must never reach the server");
  assert.equal(seen.match(/tools\/call/g)?.length, 1, "only the allowed call was forwarded");
  const audit = readFileSync(h.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(audit.map((a: any) => a.decision), ["allow", "deny", "deny"]);
});

test("proxy confirm defaults to refusal with explanation; --confirm-mode allow forwards", async () => {
  const h = startProxy(POLICY);
  h.send(call(1, "write_file", { path: "x.md" }));
  const refused = await h.next();
  assert.equal(refused.error.code, -32002);
  assert.match(refused.error.message, /--confirm-mode prompt/);
  await h.close();
  assert.ok(!existsSync(h.serverLog) || !readFileSync(h.serverLog, "utf8").includes("write_file"));

  const h2 = startProxy(POLICY, ["--confirm-mode", "allow"]);
  h2.send(call(1, "write_file", { path: "x.md" }));
  const ok = await h2.next();
  assert.match(ok.result.content[0].text, /called write_file/);
  await h2.close();
  const audit = JSON.parse(readFileSync(h2.audit, "utf8").trim());
  assert.equal(audit.override, "confirm-allowed");
  assert.match(h2.stderr(), /confirm-mode allow/);
});

test("proxy --dry-run forwards would-deny calls and tags the audit log", async () => {
  const h = startProxy(POLICY, ["--dry-run"]);
  h.send(call(1, "exec_shell", { cmd: "ls" }));
  const ok = await h.next();
  assert.match(ok.result.content[0].text, /called exec_shell/, "dry-run must not block");
  await h.close();
  const audit = JSON.parse(readFileSync(h.audit, "utf8").trim());
  assert.equal(audit.decision, "deny");
  assert.equal(audit.dryRun, true);
  assert.match(h.stderr(), /dry-run.*NOT enforced/);
});

test("proxy drops denied notifications silently and gates batch elements", async () => {
  const h = startProxy(POLICY);
  h.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "exec_shell", arguments: {} } });
  h.send([call(1, "exec_shell"), call(2, "read_file", { path: "a.ts" })]);
  const first = await h.next();
  const second = await h.next();
  const byId = Object.fromEntries([first, second].map((m) => [m.id, m]));
  assert.equal(byId[1].error.code, -32001, "denied call inside a batch is still denied");
  assert.match(byId[2].result.content[0].text, /called read_file/);
  await h.close();
  const seen = readFileSync(h.serverLog, "utf8");
  assert.ok(!seen.includes("exec_shell"));
});

test("proxy fails closed on unparseable input and bad server command", async () => {
  const h = startProxy(POLICY);
  h.proc.stdin!.write("this is not json\n");
  const err = await h.next();
  assert.equal(err.error.code, -32700);
  await h.close();

  const dir = mkdtempSync(join(tmpdir(), "gatepost-bad-"));
  const p = join(dir, "policy.json");
  writeFileSync(p, "{}");
  const proc = spawn(process.execPath,
    [CLI, "proxy", "--policy", p, "--", "definitely-not-a-real-command-xyz"],
    { stdio: ["pipe", "pipe", "pipe"] });
  const code = await new Promise<number>((res) => proc.on("exit", (c) => res(c ?? -1)));
  assert.equal(code, 127);
});

test("proxy --confirm-mode prompt without a terminal fails closed", async () => {
  // stdin/stdout are pipes; if this environment has a controlling
  // terminal the prompt simply times out (1s) — either way it denies.
  const h = startProxy(POLICY, ["--confirm-mode", "prompt", "--confirm-timeout", "1"]);
  h.send(call(1, "write_file", { path: "x.md" }));
  const refused = await h.next();
  assert.equal(refused.error.code, -32002);
  assert.match(refused.error.message, /not approved \((timeout|unavailable)\)/);
  await h.close();
  assert.ok(!existsSync(h.serverLog) || !readFileSync(h.serverLog, "utf8").includes("write_file"));
  const audit = JSON.parse(readFileSync(h.audit, "utf8").trim());
  assert.match(audit.override, /^confirm-(timeout|unavailable)$/);
});

test("proxy rejects non-object arguments and duplicate-key tricks", async () => {
  const h = startProxy(POLICY);
  h.send({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "read_file", arguments: "config/.env" } });
  const bad = await h.next();
  assert.equal(bad.error.code, -32602);
  // Duplicate "method" keys: JSON.parse keeps the last ("ping"), so the
  // proxy forwards the canonical re-serialization — a first-key-wins
  // server can no longer see a tools/call the proxy never gated.
  h.proc.stdin!.write('{"jsonrpc":"2.0","id":2,"method":"tools/call","method":"ping","params":{}}\n');
  const pong = await h.next();
  assert.equal(pong.id, 2);
  assert.deepEqual(pong.result, {});
  await h.close();
  const seen = existsSync(h.serverLog) ? readFileSync(h.serverLog, "utf8") : "";
  assert.ok(!seen.includes("tools/call"), "no ungated tools/call reached the server");
});

test("proxy logs server-initiated requests and forwards them byte-exact", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-rev-"));
  const policyPath = join(dir, "policy.json");
  const serverPath = join(dir, "server.mjs");
  writeFileSync(policyPath, JSON.stringify({ allowTools: ["read_file"] }));
  writeFileSync(serverPath, `
    import readline from "node:readline";
    const rl = readline.createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      const req = JSON.parse(line);
      if (req.method === "initialize") {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 99,
          method: "sampling/createMessage", params: { messages: [] } }) + "\\n");
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id,
          result: { protocolVersion: "2025-06-18", capabilities: {},
            serverInfo: { name: "rev", version: "0" } } }) + "\\n");
      }
    });
  `);
  const proc = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--", process.execPath, serverPath],
    { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  let err = "";
  proc.stdout!.setEncoding("utf8");
  proc.stdout!.on("data", (c: string) => { out += c; });
  proc.stderr!.setEncoding("utf8");
  proc.stderr!.on("data", (c: string) => { err += c; });
  proc.stdin!.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
  const deadline = Date.now() + 5000;
  while (!out.includes('"id":1') && Date.now() < deadline)
    await new Promise((r) => setTimeout(r, 25));
  proc.stdin!.end();
  await new Promise((r) => proc.on("exit", r));
  assert.ok(out.includes("sampling/createMessage"), "reverse request forwarded");
  assert.ok(err.includes('server-initiated request "sampling/createMessage"'), err);
});

test("proxy audits malformed tools/call refusals", async () => {
  const h = startProxy(POLICY);
  h.send({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: "not-an-object" } });
  const res = await h.next();
  assert.equal(res.error.code, -32602);
  h.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { arguments: {} } });
  const res2 = await h.next();
  assert.equal(res2.error.code, -32602);
  await h.close();
  const audit = readFileSync(h.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(audit.length, 2);
  assert.ok(audit.every((a) => a.decision === "deny" && a.override === "malformed-request"));
  assert.equal(audit[0].tool, "read_file");
});
