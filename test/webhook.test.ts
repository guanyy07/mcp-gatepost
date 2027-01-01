import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  evaluateCall, parseAuditLog, resolvePolicy, validatePolicy,
  verifyAuditChain, PolicyError, type Policy,
} from "../src/index.js";
import { runProxy } from "../src/proxy.js";
import { createWebhookConfirmer } from "../src/webhook.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

interface SeenRequest { headers: Record<string, string | string[] | undefined>; raw: string; body: any }
type Handler = (req: SeenRequest, res: any) => void;

/** Local approval endpoint with a switchable handler + request log. */
async function approvalServer(handler: Handler): Promise<{
  url: string; seen: SeenRequest[]; setHandler: (h: Handler) => void; close: () => Promise<void>;
}> {
  const seen: SeenRequest[] = [];
  let current = handler;
  const server: Server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      let body: any = null;
      try { body = JSON.parse(raw); } catch { /* recorded raw only */ }
      const seenReq = { headers: req.headers, raw, body };
      seen.push(seenReq);
      current(seenReq, res);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}/confirm`,
    seen,
    setHandler: (h) => { current = h; },
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  };
}

const json = (status: number, body: string, contentType = "application/json"): Handler =>
  (_req, res) => { res.writeHead(status, { "content-type": contentType }); res.end(body); };

const POLICY: Policy = { allowTools: ["write_file"], confirmTools: ["write_file"] };
const CALL = {
  tool: "write_file",
  args: { path: "notes.md", content: "private diary text", apiKey: "sk-live-secret-value-1234567890", count: 3 },
};
const verdict = () => evaluateCall(POLICY, CALL);

test("webhook approve: minimal body, no raw args, correlation id, audit detail", async () => {
  const ep = await approvalServer(json(200, `{"approved":true}`));
  try {
    const confirmer = createWebhookConfirmer({ url: ep.url }, { serverName: "filesystem" });
    const result = await confirmer(CALL, verdict());
    assert.equal(typeof result, "object");
    const { outcome, confirmAudit } = result as Exclude<typeof result, string>;
    assert.equal(outcome, "approved");
    assert.equal(confirmAudit?.channel, "webhook");
    assert.equal(confirmAudit?.status, 200);
    assert.ok(confirmAudit && confirmAudit.latencyMs >= 0);

    assert.equal(ep.seen.length, 1);
    const req = ep.seen[0];
    assert.equal(req.headers["content-type"], "application/json");
    assert.equal(req.headers["x-gatepost-request-id"], req.body.requestId);
    assert.equal(req.body.requestId, confirmAudit?.requestId);
    assert.equal(req.body.type, "mcp-gatepost.confirmation");
    assert.equal(req.body.version, 1);
    assert.equal(req.body.tool, "write_file");
    assert.equal(req.body.server, "filesystem");
    assert.deepEqual(req.body.reasons, [`tool "write_file" requires human confirmation`]);
    // Arguments: shape + hash of the redacted form only, never values.
    assert.equal(req.body.redactedArgs, undefined);
    assert.ok(!req.raw.includes("private diary"), "file content does not leave the machine");
    assert.ok(!req.raw.includes("sk-live-secret"), "secret values do not leave the machine");
    assert.ok(!req.raw.includes("notes.md"), "even innocuous values stay local by default");
    assert.equal(req.body.argsSummary.path.type, "string");
    assert.equal(req.body.argsSummary.apiKey.type, "string");
    assert.equal(req.body.argsSummary.count.type, "number");
    assert.equal(req.body.argsSha256, undefined,
      "no args hash: low-entropy args would be dictionary-confirmable");
    assert.equal(req.headers["x-gatepost-signature"], undefined, "no secretEnv, no signature");
  } finally { await ep.close(); }
});

test("webhook includeRedactedArgs: redacted args sent, secrets still redacted", async () => {
  const ep = await approvalServer(json(200, `{"approved":false}`));
  try {
    const confirmer = createWebhookConfirmer({ url: ep.url, includeRedactedArgs: true });
    const result = await confirmer(CALL, verdict()) as Exclude<Awaited<ReturnType<typeof confirmer>>, string>;
    assert.equal(result.outcome, "rejected");
    assert.equal(ep.seen[0].body.redactedArgs.path, "notes.md");
    assert.equal(ep.seen[0].body.redactedArgs.apiKey, "[REDACTED]");
    assert.ok(!ep.seen[0].raw.includes("sk-live-secret"));
  } finally { await ep.close(); }
});

test("webhook fail-closed: timeout, non-2xx, redirect, malformed bodies", async () => {
  const ep = await approvalServer(json(200, `{"approved":true}`));
  try {
    const confirmer = createWebhookConfirmer({ url: ep.url }, { timeoutMs: 300 });

    // Slow approver: timeout denies, and returns before the answer.
    ep.setHandler((_req, res) => {
      const t = setTimeout(() => { try { res.end(`{"approved":true}`); } catch { /* aborted */ } }, 2000);
      res.on("close", () => clearTimeout(t));
    });
    const started = Date.now();
    let r = await confirmer(CALL, verdict()) as any;
    assert.equal(r.outcome, "timeout");
    assert.equal(r.confirmAudit.detail, "timeout");
    assert.ok(Date.now() - started < 1500, "did not wait for the late approval");

    const bad: Array<[string, Handler, string]> = [
      ["500 with approved body", json(500, `{"approved":true}`), "http-status"],
      ["redirect to an approver", (_req, res) => {
        res.writeHead(302, { location: "/elsewhere", "content-type": "application/json" });
        res.end(`{"approved":true}`);
      }, "http-status"],
      ["wrong content type", json(200, `{"approved":true}`, "text/plain"), "invalid-response"],
      ["not JSON", json(200, "yes"), "invalid-response"],
      ["string boolean", json(200, `{"approved":"true"}`), "invalid-response"],
      ["extra key", json(200, `{"approved":true,"note":"ok"}`), "invalid-response"],
      ["missing key", json(200, `{}`), "invalid-response"],
      ["duplicate keys", json(200, `{"approved":false,"approved":true}`), "invalid-response"],
      ["array body", json(200, `[true]`), "invalid-response"],
      ["empty 204", json(204, ""), "invalid-response"],
      ["oversized body", json(200, `{"approved":true}${" ".repeat(20_000)}`), "invalid-response"],
    ];
    for (const [name, handler, detail] of bad) {
      ep.setHandler(handler);
      const before = ep.seen.length;
      r = await confirmer(CALL, verdict()) as any;
      assert.equal(r.outcome, "unavailable", name);
      assert.equal(r.confirmAudit.detail, detail, name);
      assert.equal(ep.seen.length, before + 1, `${name}: exactly one request (no redirect follow)`);
    }
  } finally { await ep.close(); }

  // Connection refused: unavailable, never an exception into the proxy.
  const dead = createWebhookConfirmer({ url: ep.url }, { timeoutMs: 1000 });
  const r = await dead(CALL, verdict()) as any;
  assert.equal(r.outcome, "unavailable");
  assert.equal(r.confirmAudit.detail, "network-error");
});

test("webhook HMAC: signature verifies, missing secret denies unsent", async () => {
  const ep = await approvalServer(json(200, `{"approved":true}`));
  try {
    const secret = "test-signing-secret-value";
    const confirmer = createWebhookConfirmer(
      { url: ep.url, secretEnv: "GATEPOST_WEBHOOK_SECRET" },
      { env: { GATEPOST_WEBHOOK_SECRET: secret } });
    const r = await confirmer(CALL, verdict()) as any;
    assert.equal(r.outcome, "approved");
    const req = ep.seen[0];
    const expected = "sha256=" + createHmac("sha256", secret)
      .update(`${req.headers["x-gatepost-timestamp"]}.${req.raw}`).digest("hex");
    assert.equal(req.headers["x-gatepost-signature"], expected);
    assert.ok(!req.raw.includes(secret), "secret itself is never sent");

    // Missing/empty secret: no request leaves, outcome unavailable.
    for (const env of [{}, { GATEPOST_WEBHOOK_SECRET: "" }]) {
      const logs: string[] = [];
      const noSecret = createWebhookConfirmer(
        { url: ep.url, secretEnv: "GATEPOST_WEBHOOK_SECRET" },
        { env, log: (m) => logs.push(m) });
      const before = ep.seen.length;
      const denied = await noSecret(CALL, verdict()) as any;
      assert.equal(denied.outcome, "unavailable");
      assert.equal(denied.confirmAudit.detail, "missing-secret");
      assert.equal(ep.seen.length, before, "nothing sent unsigned");
      assert.match(logs.join("\n"), /GATEPOST_WEBHOOK_SECRET/);
    }
  } finally { await ep.close(); }
});

test("confirmWebhook policy validation: URL guardrails and field shapes", () => {
  const ok = (url: string) =>
    validatePolicy({ confirmWebhook: { url } }).confirmWebhook?.url;
  assert.equal(ok("https://approvals.example.com/confirm"), "https://approvals.example.com/confirm");
  assert.equal(ok("http://127.0.0.1:8765/confirm"), "http://127.0.0.1:8765/confirm");
  assert.equal(ok("http://localhost:8765/confirm"), "http://localhost:8765/confirm");
  assert.equal(ok("http://[::1]:8765/confirm"), "http://[::1]:8765/confirm");
  assert.equal(ok("https://192.168.1.10/confirm"), "https://192.168.1.10/confirm",
    "LAN https is the operator's choice");

  const bad = (webhook: unknown, pattern: RegExp) =>
    assert.throws(() => validatePolicy({ confirmWebhook: webhook }),
      (e: unknown) => e instanceof PolicyError && pattern.test((e as Error).message));
  bad({ url: "ftp://example.com/confirm" }, /confirmWebhook\.url must use http or https/);
  bad({ url: "https://user:pass@example.com/confirm" }, /must not embed credentials/);
  bad({ url: "https://example.com/confirm#frag" }, /#fragment/);
  bad({ url: "http://approvals.example.com/confirm" }, /plain http is only allowed to loopback/);
  bad({ url: "http://192.168.1.10/confirm" }, /plain http is only allowed to loopback/);
  bad({ url: "http://0.0.0.0/confirm" }, /unspecified address/);
  bad({ url: "https://exa mple.com/confirm" }, /whitespace/);
  bad({ url: "not a url" }, /confirmWebhook\.url/);
  bad({}, /confirmWebhook\.url/);
  bad("https://example.com/confirm", /confirmWebhook must be an object/);
  bad({ url: "https://example.com/c", timeoutMs: 50 }, /timeoutMs must be an integer between 100 and 600000/);
  bad({ url: "https://example.com/c", timeoutMs: 1.5 }, /timeoutMs/);
  bad({ url: "https://example.com/c", secretEnv: "not a name" }, /secretEnv must be an environment variable name/);
  bad({ url: "https://example.com/c", includeRedactedArgs: "yes" }, /includeRedactedArgs must be true or false/);
  bad({ url: "https://example.com/c", urll: "x" }, /unknown key "urll"/);
  assert.throws(() => validatePolicy({ confirmWebhooks: {} }), /unknown key "confirmWebhooks"/);
});

test("confirmWebhook per-server: top level or section, never both", () => {
  const top: Policy = {
    confirmWebhook: { url: "https://approvals.example.com/all" },
    servers: { github: { allowTools: ["get_*"] } },
  };
  assert.equal(resolvePolicy(top, "github").confirmWebhook?.url,
    "https://approvals.example.com/all", "top-level endpoint serves every server");

  const section: Policy = {
    servers: {
      github: { confirmWebhook: { url: "https://approvals.example.com/github" } },
      files: {},
    },
  };
  assert.equal(resolvePolicy(section, "github").confirmWebhook?.url,
    "https://approvals.example.com/github");
  assert.equal(resolvePolicy(section, "files").confirmWebhook, undefined);

  assert.throws(() => validatePolicy({
    confirmWebhook: { url: "https://approvals.example.com/all" },
    servers: { github: { confirmWebhook: { url: "https://approvals.example.com/github" } } },
  }), /servers\.github\.confirmWebhook: set confirmWebhook either at the top level/);

  assert.throws(() => validatePolicy({
    servers: { github: { confirmWebhook: { url: "http://example.com/c" } } },
  }), /servers\.github\.confirmWebhook\.url plain http is only allowed to loopback/);
});

/** Drive runProxy with one write_file call; returns messages + logs. */
async function proxyCall(opts: {
  policy: Policy; confirmMode?: "deny" | "webhook"; shadow?: boolean;
}): Promise<{ code: number; messages: any[]; logs: string[]; auditPath: string; serverLog: string }> {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-webhook-"));
  const serverLog = join(dir, "server.log");
  const auditPath = join(dir, "audit.jsonl");
  process.env.FAKE_SERVER_LOG = serverLog;
  const input = new PassThrough();
  const output = new PassThrough();
  const messages: any[] = [];
  let buf = "";
  output.setEncoding("utf8");
  output.on("data", (c: string) => {
    buf += c;
    let i: number;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (line.trim()) messages.push(JSON.parse(line));
    }
  });
  const logs: string[] = [];
  const done = runProxy({
    policy: opts.policy, command: process.execPath, args: [FAKE],
    confirmMode: opts.confirmMode, shadow: opts.shadow,
    auditPath, input, output, log: (m) => logs.push(m),
  });
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "write_file", arguments: CALL.args } }) + "\n");
  input.end();
  const code = await done;
  delete process.env.FAKE_SERVER_LOG;
  return { code, messages, logs, auditPath, serverLog };
}

test("proxy webhook mode: approve forwards, audit carries channel not URL/secret", async () => {
  const ep = await approvalServer(json(200, `{"approved":true}`));
  try {
    process.env.GATEPOST_WEBHOOK_SECRET = "proxy-test-secret";
    // Path + query carry would-be credentials: they must not reach the audit log.
    const policy: Policy = { ...POLICY, confirmWebhook: {
      url: `${ep.url}-SECRET-PATH?token=SECRET-QUERY`,
      secretEnv: "GATEPOST_WEBHOOK_SECRET",
    } };
    const { code, messages, auditPath } = await proxyCall({ policy, confirmMode: "webhook" });
    assert.equal(code, 0);
    assert.match(messages[0].result.content[0].text, /called write_file/);
    const rawAudit = readFileSync(auditPath, "utf8");
    const entries = parseAuditLog(rawAudit);
    assert.equal(entries[0].override, "confirm-approved");
    assert.equal(entries[0].confirm?.channel, "webhook");
    assert.equal(entries[0].confirm?.outcome, "approved");
    assert.equal(entries[0].confirm?.requestId, ep.seen[0].body.requestId);
    assert.equal(verifyAuditChain(entries), -1, "confirm detail is inside the hash chain");
    assert.ok(!rawAudit.includes("SECRET-PATH"), "webhook URL path not audited");
    assert.ok(!rawAudit.includes("SECRET-QUERY"), "webhook URL query not audited");
    assert.ok(!rawAudit.includes("proxy-test-secret"), "signing secret not audited");
  } finally {
    delete process.env.GATEPOST_WEBHOOK_SECRET;
    await ep.close();
  }
});

test("proxy webhook mode: rejection denies; shadow and deny mode never call", async () => {
  const ep = await approvalServer(json(200, `{"approved":false}`));
  try {
    const policy: Policy = { ...POLICY, confirmWebhook: { url: ep.url } };
    const rejected = await proxyCall({ policy, confirmMode: "webhook" });
    assert.equal(rejected.messages[0].error.code, -32002);
    assert.equal(rejected.messages[0].error.data.confirmOutcome, "rejected");
    assert.equal(rejected.messages[0].error.data.confirmChannel, "webhook");
    assert.equal(parseAuditLog(readFileSync(rejected.auditPath, "utf8"))[0].override,
      "confirm-rejected");
    assert.ok(!existsSync(rejected.serverLog) ||
      !readFileSync(rejected.serverLog, "utf8").includes("tools/call"),
      "rejected call never reached the server");

    const before = ep.seen.length;
    const shadow = await proxyCall({ policy, confirmMode: "webhook", shadow: true });
    assert.match(shadow.messages[0].result.content[0].text, /called write_file/,
      "shadow forwards like every shadow decision");
    assert.equal(ep.seen.length, before, "shadow sends no approval requests");

    const denied = await proxyCall({ policy, confirmMode: "deny" });
    assert.equal(denied.messages[0].error.code, -32002);
    assert.equal(ep.seen.length, before, "deny mode does not use the webhook");
    assert.match(denied.logs.join("\n"), /confirmWebhook but --confirm-mode is "deny"/,
      "unused webhook is announced, not silent");
  } finally { await ep.close(); }
});

test("proxy webhook mode without confirmWebhook refuses to start", async () => {
  const { code, logs, serverLog } = await proxyCall({ policy: POLICY, confirmMode: "webhook" });
  assert.equal(code, 2);
  assert.match(logs.join("\n"), /--confirm-mode webhook requires "confirmWebhook"/);
  assert.ok(!existsSync(serverLog), "server never spawned");
});

test("cli --confirm-mode webhook end to end; bad mode rejected", async () => {
  const ep = await approvalServer(json(200, `{"approved":true}`));
  const dir = mkdtempSync(join(tmpdir(), "gatepost-webhook-cli-"));
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify({ ...POLICY, confirmWebhook: { url: ep.url } }));
  try {
    const child = spawn(process.execPath,
      [CLI, "proxy", "--policy", policyPath, "--confirm-mode", "webhook", "--",
       process.execPath, FAKE],
      { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    const answered = new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer; got: ${out}`)), 10_000);
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (c: string) => {
        out += c;
        const line = out.split("\n").find((l) => l.trim());
        if (line) { clearTimeout(timer); resolve(JSON.parse(line)); }
      });
      child.on("error", reject);
    });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call",
      params: { name: "write_file", arguments: { path: "x.md" } } }) + "\n");
    const msg = await answered;
    assert.equal(msg.id, 7);
    assert.match(msg.result.content[0].text, /called write_file/);
    assert.equal(ep.seen.length, 1);
    child.stdin.end();
    const code = await new Promise<number | null>((r) => child.on("exit", r));
    assert.equal(code, 0);

    const bad = spawn(process.execPath,
      [CLI, "proxy", "--policy", policyPath, "--confirm-mode", "carrier-pigeon", "--",
       process.execPath, FAKE], { stdio: ["ignore", "ignore", "pipe"] });
    let err = "";
    bad.stderr.setEncoding("utf8");
    bad.stderr.on("data", (c: string) => { err += c; });
    assert.equal(await new Promise<number | null>((r) => bad.on("exit", r)), 2);
    assert.match(err, /--confirm-mode must be "deny", "prompt", "webhook", "os-dialog" or "allow"/);
  } finally { await ep.close(); }
});
