import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  BUILTIN_RESPONSE_RULES, inspectToolError, inspectToolResult, parseAuditLog,
  responseActionFor,
  validatePolicy, verifyAuditChain, PolicyError, type Policy,
} from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

// Obvious fakes: sequential digits/letters that satisfy credential
// shapes without being credentials.
const FAKE_AWS = "AKIA1234567890ABCDEF";
const FAKE_GH = "ghp_1234567890abcdefghij1234";
const textResult = (text: string) => ({ content: [{ type: "text", text }] });
const redact: Policy = { responseInspection: true };

// ------------------------------------------------------------ validation

test("validatePolicy accepts responseInspection forms, rejects typos", () => {
  assert.ok(validatePolicy({ responseInspection: true }));
  assert.ok(validatePolicy({ responseInspection: false }));
  assert.ok(validatePolicy({ responseInspection: { action: "block" } }));
  assert.ok(validatePolicy({ responseInspection: {
    action: "audit", maxTextChars: 1000, onOversize: "truncate",
    patterns: [{ name: "internal-id", pattern: "INT-\\d+", flags: "i" }],
    tools: [{ tool: "read_*", action: "block" }, { tool: "mint_token", action: "off" }],
  } }));
  // Global off with a per-tool opt-in is meaningful.
  assert.ok(validatePolicy({ responseInspection: {
    action: "off", tools: [{ tool: "read_*", action: "redact" }] } }));
  for (const bad of [
    { responseInspection: "redact" },
    { responseInspection: { action: "delete" } },
    { responseInspection: { actoin: "redact" } },
    { responseInspection: { builtin: "yes" } },
    { responseInspection: { maxTextChars: 0 } },
    { responseInspection: { maxTextChars: 1.5 } },
    { responseInspection: { onOversize: "drop" } },
    { responseInspection: { patterns: [] } },
    { responseInspection: { patterns: [{ name: "Bad Name", pattern: "x" }] } },
    { responseInspection: { patterns: [{ name: "aws-access-key", pattern: "x" }] } },
    { responseInspection: { patterns: [{ name: "oversize", pattern: "x" }] } },
    { responseInspection: { patterns: [{ name: "a", pattern: "(" }] } },
    { responseInspection: { patterns: [{ name: "a", pattern: "(x+)+$" }] } },
    { responseInspection: { patterns: [{ name: "a", pattern: "x", flags: "g" }] } },
    { responseInspection: { patterns: [{ name: "a", pattern: "x" }, { name: "a", pattern: "y" }] } },
    { responseInspection: { builtin: false } }, // inspects nothing
    { responseInspection: { tools: [] } },
    { responseInspection: { tools: [{ action: "block" }] } },
    { responseInspection: { tools: [{ tool: "*/x", action: "block" }] } },
    { responseInspection: { tools: [{ tool: "a", action: "block" }, { tool: "a", action: "audit" }] } },
    { responseInspection: { tools: [{ tool: "a", tools: [] }] } },
  ]) assert.throws(() => validatePolicy(bad), PolicyError, JSON.stringify(bad));
});

// ------------------------------------------------------------ core actions

test("no config = untouched response (back compat), off per tool likewise", () => {
  const result = textResult(`key ${FAKE_AWS}`);
  for (const policy of [{}, { responseInspection: false }] as Policy[]) {
    const r = inspectToolResult(policy, "read_file", result);
    assert.equal(r.action, "off");
    assert.equal(r.result, result, "same reference: byte-for-byte pass-through");
    assert.deepEqual(r.findings, []);
  }
  const off = inspectToolResult(
    { responseInspection: { tools: [{ tool: "mint_token", action: "off" }] } },
    "mint_token", result);
  assert.equal(off.result, result);
  assert.equal(responseActionFor(redact, "anything"), "redact");
  assert.equal(responseActionFor({}, "anything"), "off");
});

test("redact replaces matches, counts findings, never mutates input", () => {
  const result = textResult(`aws=${FAKE_AWS} again ${FAKE_AWS} gh=${FAKE_GH} region=eu`);
  const r = inspectToolResult(redact, "read_file", result);
  assert.equal(r.changed, true);
  assert.equal(r.blocked, false);
  const text = (r.result as any).content[0].text as string;
  assert.ok(!text.includes(FAKE_AWS) && !text.includes(FAKE_GH), text);
  assert.match(text, /\[REDACTED:aws-access-key\]/);
  assert.match(text, /\[REDACTED:github-token\]/);
  assert.match(text, /region=eu/, "non-secret text survives");
  assert.deepEqual(r.findings, [
    { rule: "aws-access-key", count: 2 },
    { rule: "github-token", count: 1 },
  ]);
  assert.ok(result.content[0]!.text.includes(FAKE_AWS), "input untouched");
});

test("block refuses whole response; audit forwards but reports identical findings", () => {
  const result = textResult(`key ${FAKE_AWS}`);
  const blocked = inspectToolResult(
    { responseInspection: { action: "block" } }, "read_file", result);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.result, result, "original withheld by proxy, not rewritten");

  const audited = inspectToolResult(
    { responseInspection: { action: "audit" } }, "read_file", result);
  assert.equal(audited.blocked, false);
  assert.equal(audited.changed, false);
  assert.equal(audited.result, result);
  assert.deepEqual(audited.findings, blocked.findings,
    "audit-mode tuning must predict block/redact findings");

  const clean = inspectToolResult(
    { responseInspection: { action: "block" } }, "read_file", textResult("all good"));
  assert.equal(clean.blocked, false);
  assert.deepEqual(clean.findings, []);
});

test("per-tool rules override globals; custom patterns accumulate", () => {
  const policy: Policy = { responseInspection: {
    action: "redact",
    patterns: [{ name: "internal-id", pattern: "INT-\\d+" }],
    tools: [
      { tool: "read_*", action: "block" },
      { tool: "get_public_*", action: "audit" },
      { tool: "mint_token", action: "off" },
    ],
  } };
  const result = textResult(`key ${FAKE_AWS} ref INT-42`);
  assert.equal(inspectToolResult(policy, "read_file", result).blocked, true);
  const pub = inspectToolResult(policy, "get_public_status", result);
  assert.equal(pub.action, "audit");
  assert.equal(pub.changed, false);
  assert.equal(inspectToolResult(policy, "mint_token", result).action, "off");
  const other = inspectToolResult(policy, "search_code", result);
  const text = (other.result as any).content[0].text as string;
  assert.match(text, /\[REDACTED:aws-access-key\]/);
  assert.match(text, /\[REDACTED:internal-id\]/, "global custom pattern applies");
});

test("structuredContent, resource text and resource_link are inspected; binary is skipped", () => {
  const result = {
    content: [
      { type: "resource", resource: { uri: "file:///app.conf", text: `k=${FAKE_AWS}` } },
      { type: "resource_link", uri: `https://x.example/cb?access_token=abc123secretvalue`,
        name: "link", description: "plain" },
      { type: "image", data: FAKE_AWS, mimeType: "image/png" },
      { type: "audio", data: FAKE_GH, mimeType: "audio/wav" },
      { type: "resource", resource: { uri: "file:///bin", blob: FAKE_AWS } },
    ],
    structuredContent: {
      nested: { list: [`token ${FAKE_GH}`, 42, true] },
      [FAKE_AWS]: "secret-shaped key",
      count: 3,
    },
    _meta: { untouched: FAKE_AWS },
  };
  const r = inspectToolResult(redact, "read_file", result);
  const out = r.result as any;
  assert.match(out.content[0].resource.text, /\[REDACTED:aws-access-key\]/);
  assert.match(out.content[1].uri, /access_token=\[REDACTED:url-query-token\]/);
  assert.equal(out.content[2].data, FAKE_AWS, "image base64 never scanned");
  assert.equal(out.content[3].data, FAKE_GH, "audio base64 never scanned");
  assert.equal(out.content[4].resource.blob, FAKE_AWS, "resource blob never scanned");
  assert.ok(r.binaryBytes > 0, "skipped binary is sized for audit");
  assert.match(out.structuredContent.nested.list[0], /\[REDACTED:github-token\]/);
  assert.equal(out.structuredContent.nested.list[1], 42);
  assert.ok(!JSON.stringify(out.structuredContent).includes(FAKE_AWS),
    "structured keys redacted too");
  assert.equal(out._meta.untouched, FAKE_AWS, "_meta is out of scope (documented)");
});

test("custom patterns: flags, whole-match replacement, unusable fails closed", () => {
  const policy: Policy = { responseInspection: { builtin: false, patterns: [
    { name: "ticket", pattern: "ticket-(\\d+)", flags: "i" },
  ] } };
  const r = inspectToolResult(policy, "search", textResult("see TICKET-123 and ticket-9"));
  const text = (r.result as any).content[0].text as string;
  assert.equal(text, "see [REDACTED:ticket] and [REDACTED:ticket]",
    "capture groups are not substituted back");
  assert.deepEqual(r.findings, [{ rule: "ticket", count: 2 }]);

  // Library callers bypassing validatePolicy: error, never throw/hang.
  for (const pattern of ["(", "(a+)+$"]) {
    const bad: Policy = { responseInspection: { patterns: [{ name: "x", pattern }] } };
    const res = inspectToolResult(bad, "t", textResult("hello"));
    assert.equal(res.blocked, true, pattern);
    assert.match(res.errors[0]!, /unusable/);
    const auditBad = inspectToolResult(
      { responseInspection: { action: "audit", patterns: [{ name: "x", pattern }] } },
      "t", textResult("hello"));
    assert.equal(auditBad.blocked, false, "audit mode reports, forwards");
    assert.equal(auditBad.errors.length, 1);
  }
});

test("oversize: truncate with marker, block, audit; audit+truncate does not redact", () => {
  const big = textResult("y".repeat(500));
  const trunc = inspectToolResult(
    { responseInspection: { maxTextChars: 100 } }, "read_file", big);
  const text = (trunc.result as any).content[0].text as string;
  assert.match(text, /\[truncated by mcp-gatepost: 400 chars omitted\]$/);
  assert.equal(trunc.truncatedChars, 400);
  assert.deepEqual(trunc.findings, [{ rule: "oversize", count: 1 }]);

  const blocked = inspectToolResult(
    { responseInspection: { maxTextChars: 100, onOversize: "block" } },
    "read_file", big);
  assert.equal(blocked.blocked, true);

  const audited = inspectToolResult(
    { responseInspection: { action: "audit", maxTextChars: 100 } },
    "read_file", big);
  assert.equal(audited.changed, false, "audit action defaults oversize to audit");
  assert.deepEqual(audited.findings, [{ rule: "oversize", count: 1 }]);

  // Explicit truncate under audit cuts the original; it must not
  // smuggle in redaction the operator did not ask for.
  const auditTrunc = inspectToolResult(
    { responseInspection: { action: "audit", maxTextChars: 100, onOversize: "truncate" } },
    "read_file", textResult(`${FAKE_AWS} ${"y".repeat(500)}`));
  const at = (auditTrunc.result as any).content[0].text as string;
  assert.match(at, /truncated by mcp-gatepost/);
  assert.ok(at.includes(FAKE_AWS), "audit mode forwards original text");
  assert.ok(!at.includes("[REDACTED"), "no silent redaction in audit mode");
});

test("error responses are inspected like results (message, data, keys)", () => {
  // Regression: JSON-RPC errors used to bypass response inspection
  // entirely, so a tool could leak a credential by failing — clients
  // surface error.message to the model just like result text.
  const error = {
    code: -32603,
    message: `upstream failed with key ${FAKE_AWS}`,
    data: { detail: `deploy token ${FAKE_GH}`, [FAKE_AWS]: "secret-shaped key",
            retryable: false },
  };
  const r = inspectToolError(redact, "read_file", error);
  assert.equal(r.changed, true);
  assert.equal(r.blocked, false);
  const out = r.error as any;
  assert.equal(out.code, -32603, "error shape/code preserved");
  assert.match(out.message, /\[REDACTED:aws-access-key\]/);
  assert.match(out.data.detail, /\[REDACTED:github-token\]/);
  assert.equal(out.data.retryable, false);
  assert.ok(!JSON.stringify(out).includes(FAKE_AWS) &&
            !JSON.stringify(out).includes(FAKE_GH), JSON.stringify(out));
  assert.deepEqual(r.findings, [
    { rule: "aws-access-key", count: 2 },
    { rule: "github-token", count: 1 },
  ]);
  assert.ok(error.message.includes(FAKE_AWS), "input untouched");

  const blocked = inspectToolError(
    { responseInspection: { action: "block" } }, "read_file", error);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.error, error, "original withheld by proxy, not rewritten");

  const audited = inspectToolError(
    { responseInspection: { action: "audit" } }, "read_file", error);
  assert.equal(audited.blocked, false);
  assert.equal(audited.changed, false);
  assert.equal(audited.error, error);
  assert.deepEqual(audited.findings, blocked.findings,
    "audit-mode tuning must predict block/redact findings for errors too");

  for (const policy of [{}, { responseInspection: false }] as Policy[]) {
    const off = inspectToolError(policy, "read_file", error);
    assert.equal(off.action, "off");
    assert.equal(off.error, error, "no config = untouched error (back compat)");
    assert.deepEqual(off.findings, []);
  }
  const perToolOff = inspectToolError(
    { responseInspection: { tools: [{ tool: "mint_token", action: "off" }] } },
    "mint_token", error);
  assert.equal(perToolOff.error, error, "per-tool off covers errors too");

  // Malformed (non-object) errors and unscannable nesting fail closed
  // under redact, exactly like malformed/unscannable results.
  const bare = inspectToolError(redact, "read_file", `failed: ${FAKE_AWS}`);
  assert.match(bare.error as string, /\[REDACTED:aws-access-key\]/);
  let deep: Record<string, unknown> = { leaf: "x" };
  for (let i = 0; i < 60; i++) deep = { nested: deep };
  const unscannable = inspectToolError(redact, "read_file",
    { code: -32603, message: "boom", data: deep });
  assert.equal(unscannable.scanTruncated, true);
  assert.equal(unscannable.blocked, true);
});

test("unscannable structuredContent fails closed under redact, not audit", () => {
  let deep: Record<string, unknown> = { leaf: "x" };
  for (let i = 0; i < 60; i++) deep = { nested: deep };
  const result = { content: [], structuredContent: deep };
  const r = inspectToolResult(redact, "read_file", result);
  assert.equal(r.scanTruncated, true);
  assert.equal(r.blocked, true);
  const a = inspectToolResult(
    { responseInspection: { action: "audit" } }, "read_file", result);
  assert.equal(a.scanTruncated, true);
  assert.equal(a.blocked, false);
});

// ------------------------------------------------- built-in rule coverage

test("every built-in rule fires on its credential shape", () => {
  const jwt = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ sub: "1234567890" })).toString("base64url"),
    "fakeSignature1234567890",
  ].join(".");
  const pemBody = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".repeat(2);
  const cases: Array<[string, string]> = [
    ["private-key", `-----BEGIN RSA PRIVATE KEY-----\n${pemBody}\n-----END RSA PRIVATE KEY-----`],
    ["bearer-token", "Authorization: Bearer abcdef1234567890ABCDEF"],
    ["stripe-secret-key", "sk_live_1234567890abcdef"],
    ["api-key", "sk-1234567890abcdefghij1234"],
    ["github-token", FAKE_GH],
    ["github-token", "github_pat_1234567890abcdefghij1234"],
    ["gitlab-token", "glpat-1234567890abcdefghij"],
    ["slack-token", "xoxb-1234567890-abcd"],
    ["aws-access-key", FAKE_AWS],
    ["aws-access-key", "ASIA1234567890ABCDEF"],
    ["google-api-key", "AIza1234567890abcdefghijklmnopqrstuvwxy"],
    ["npm-token", "npm_1234567890abcdefghijklmnopqrstuvwxyz"],
    ["huggingface-token", "hf_1234567890abcdefghijklmnopqrstuvwx"],
    ["jwt", jwt],
    ["url-query-token", "https://api.example.com/cb?access_token=abc123secretvalue&next=/home"],
    ["url-credentials", "postgres://app:hunter2pass@db:5432/prod"],
  ];
  for (const [rule, sample] of cases) {
    const r = inspectToolResult(redact, "read_file", textResult(`x ${sample} y`));
    assert.ok(r.findings.some((f) => f.rule === rule),
      `${rule} should fire on its shape, got ${JSON.stringify(r.findings)}`);
    assert.ok(!(r.result as any).content[0].text.includes(sample.split(" ").pop()!),
      `${rule} sample must not survive redaction`);
  }
  assert.deepEqual([...BUILTIN_RESPONSE_RULES].sort(),
    [...new Set(cases.map(([rule]) => rule))].sort(),
    "test table covers exactly the advertised built-in rules");
});

test("near-miss lookalikes do not fire (false-positive control)", () => {
  const innocent = [
    "id 550e8400-e29b-41d4-a716-446655440000",               // UUID
    "commit da39a3ee5e6b4b0d3255bfef95601890afd80709",       // git SHA-1
    "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "aws example AKIAIOSFODNN7EXAMPLE from the docs",         // documented example
    "set sk-your-api-key-here in the config",                 // placeholder
    "sk-xxxxxxxxxxxxxxxxxxxx",                                // filler run
    "ghp_000000000000000000000000",                           // filler run
    "Bearer authentication is required",                      // prose
    "bearer certificates were issued",                        // prose
    "password: string; tokenCount: number",                   // type annotations
    "publishable key pk_live_1234567890abcdef",               // public by design
    "eyJub3QganNvbiBoZXJl1234.eyJhbHNvIG5vdCBqc29u1234.fakesignature123",
    "short AKIA123 and long AKIA1234567890ABCDEFG",           // wrong lengths
    "npm_short and hf_short",                                 // wrong lengths
    "https://user:xxxxxxxxxxxx@example.com/",                // placeholder password
    "the monkey keyboard max_tokens author fields",           // sensitive-ish words
  ];
  for (const sample of innocent) {
    const r = inspectToolResult(redact, "read_file", textResult(sample));
    assert.deepEqual(r.findings, [], `should not fire: ${sample}`);
    assert.equal(r.changed, false, sample);
  }
});

// ------------------------------------------------------------ proxy e2e

interface Harness {
  send: (msg: unknown) => void;
  next: () => Promise<any>;
  audit: string;
  stderr: () => string;
  close: () => Promise<number>;
}
function startProxy(policy: unknown, extraArgs: string[] = []): Harness {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-response-"));
  const policyPath = join(dir, "policy.json");
  const audit = join(dir, "audit.jsonl");
  writeFileSync(policyPath, JSON.stringify(policy));
  const proc: ChildProcess = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--audit", audit, ...extraArgs, "--",
     process.execPath, FAKE],
    { stdio: ["pipe", "pipe", "pipe"] });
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
    audit,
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
const callFixture = (id: number, name: string, fixture: string) => ({
  jsonrpc: "2.0", id, method: "tools/call",
  params: { name, arguments: { fixture } },
});
const readAudit = (path: string) =>
  readFileSync(path, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));

test("proxy redacts leaked secrets end-to-end and audits findings without the secret", async () => {
  const h = startProxy({
    allowTools: ["read_file"],
    responseInspection: { action: "redact",
      patterns: [{ name: "region", pattern: "region=[a-z0-9-]+" }] },
  });
  h.send(callFixture(1, "read_file", "leak-text"));
  const res = await h.next();
  const text = res.result.content[0].text as string;
  assert.ok(!text.includes(FAKE_AWS) && !text.includes(FAKE_GH), text);
  assert.match(text, /\[REDACTED:aws-access-key\]/);
  assert.match(text, /\[REDACTED:github-token\]/);
  assert.match(text, /\[REDACTED:region\]/, "custom pattern applied in proxy");
  assert.equal(await h.close(), 0);

  const rawAudit = readFileSync(h.audit, "utf8");
  assert.ok(!rawAudit.includes(FAKE_AWS) && !rawAudit.includes(FAKE_GH),
    "audit log must never contain the matched secret");
  const entries = readAudit(h.audit);
  const inspection = entries.find((e: any) => e.override === "response-redacted");
  assert.ok(inspection, JSON.stringify(entries));
  assert.equal(inspection.tool, "read_file");
  assert.equal(inspection.decision, "allow");
  assert.deepEqual(inspection.findings, [
    { rule: "aws-access-key", count: 1 },
    { rule: "github-token", count: 1 },
    { rule: "region", count: 1 },
  ]);
  assert.equal(verifyAuditChain(parseAuditLog(rawAudit)), -1, "hash chain intact");
  assert.deepEqual(parseAuditLog(rawAudit).find(
    (e) => e.override === "response-redacted")?.findings, inspection.findings,
    "parseAuditLog preserves findings");
});

test("proxy block replaces response with -32005; per-tool rule beats global", async () => {
  const h = startProxy({
    allowTools: ["read_file", "search_code"],
    responseInspection: { action: "redact",
      tools: [{ tool: "read_*", action: "block" }] },
  });
  h.send(callFixture(1, "read_file", "leak-text"));
  const blocked = await h.next();
  assert.equal(blocked.id, 1);
  assert.equal(blocked.error.code, -32005);
  assert.ok(!JSON.stringify(blocked).includes(FAKE_AWS));
  assert.deepEqual(blocked.error.data.findings, [
    { rule: "aws-access-key", count: 1 },
    { rule: "github-token", count: 1 },
  ]);
  h.send(callFixture(2, "search_code", "leak-text"));
  const redacted = await h.next();
  assert.match(redacted.result.content[0].text, /\[REDACTED:aws-access-key\]/,
    "non-matching tool still gets global redact");
  assert.equal(await h.close(), 0);
  const entries = readAudit(h.audit);
  const block = entries.find((e: any) => e.override === "response-blocked");
  assert.equal(block.decision, "deny");
  assert.equal(block.tool, "read_file");
});

test("proxy audit mode and shadow forward original; structured/resource/error redacted; binary untouched", async () => {
  const auditMode = startProxy({
    allowTools: ["read_file"], responseInspection: { action: "audit" } });
  auditMode.send(callFixture(1, "read_file", "leak-text"));
  const seen = await auditMode.next();
  assert.ok(seen.result.content[0].text.includes(FAKE_AWS),
    "audit mode forwards the original response");
  assert.equal(await auditMode.close(), 0);
  assert.ok(readAudit(auditMode.audit).some(
    (e: any) => e.override === "response-audit"));

  const shadow = startProxy({
    allowTools: ["read_file"], responseInspection: { action: "block" } },
    ["--shadow"]);
  shadow.send(callFixture(1, "read_file", "leak-text"));
  const shadowSeen = await shadow.next();
  assert.ok(shadowSeen.result.content[0].text.includes(FAKE_AWS),
    "shadow never enforces, including response block");
  assert.equal(await shadow.close(), 0);
  const shadowEntry = readAudit(shadow.audit).find(
    (e: any) => e.override === "response-blocked");
  assert.equal(shadowEntry.shadow, true);
  assert.equal(shadowEntry.decision, "deny", "would-block recorded");

  const h = startProxy({ allowTools: ["read_file"], responseInspection: true });
  h.send(callFixture(1, "read_file", "leak-structured"));
  const structured = await h.next();
  assert.match(structured.result.structuredContent.note, /\[REDACTED:aws-access-key\]/);
  h.send(callFixture(2, "read_file", "leak-resource"));
  const resource = await h.next();
  assert.match(resource.result.content[0].resource.text, /\[REDACTED:github-token\]/);
  h.send(callFixture(3, "read_file", "binary"));
  const binary = await h.next();
  assert.equal(binary.result.content[0].data, FAKE_AWS, "binary payload unscanned");
  h.send(callFixture(4, "read_file", "error"));
  const error = await h.next();
  assert.equal(error.error.code, -32603, "redacted error keeps its code/shape");
  assert.match(error.error.message, /\[REDACTED:aws-access-key\]/);
  assert.match(error.error.data.detail, /\[REDACTED:github-token\]/,
    "error.data is inspected, not just error.message");
  assert.ok(!JSON.stringify(error).includes(FAKE_AWS) &&
            !JSON.stringify(error).includes(FAKE_GH),
    "JSON-RPC error responses must not bypass response inspection");
  assert.equal(await h.close(), 0);
  const rawAudit = readFileSync(h.audit, "utf8");
  assert.ok(!rawAudit.includes(FAKE_AWS) && !rawAudit.includes(FAKE_GH),
    "audit log must never contain the matched secret");
  const errorEntry = readAudit(h.audit)
    .filter((e: any) => e.override === "response-redacted").at(-1);
  assert.deepEqual(errorEntry.findings, [
    { rule: "aws-access-key", count: 1 },
    { rule: "github-token", count: 1 },
  ]);
});

test("proxy block/audit/shadow apply to error responses too", async () => {
  const block = startProxy({
    allowTools: ["read_file"], responseInspection: { action: "block" } });
  block.send(callFixture(1, "read_file", "error"));
  const blocked = await block.next();
  assert.equal(blocked.error.code, -32005,
    "block refuses a secret-bearing error response like a result");
  assert.ok(!JSON.stringify(blocked).includes(FAKE_AWS) &&
            !JSON.stringify(blocked).includes(FAKE_GH));
  assert.deepEqual(blocked.error.data.findings, [
    { rule: "aws-access-key", count: 1 },
    { rule: "github-token", count: 1 },
  ]);
  assert.equal(await block.close(), 0);
  const blockEntry = readAudit(block.audit)
    .find((e: any) => e.override === "response-blocked");
  assert.equal(blockEntry.decision, "deny");

  const auditMode = startProxy({
    allowTools: ["read_file"], responseInspection: { action: "audit" } });
  auditMode.send(callFixture(1, "read_file", "error"));
  const seen = await auditMode.next();
  assert.ok(seen.error.message.includes(FAKE_AWS),
    "audit mode forwards the original error, findings recorded");
  assert.equal(await auditMode.close(), 0);
  assert.ok(readAudit(auditMode.audit).some(
    (e: any) => e.override === "response-audit"));

  const shadow = startProxy({
    allowTools: ["read_file"], responseInspection: { action: "block" } },
    ["--shadow"]);
  shadow.send(callFixture(1, "read_file", "error"));
  const shadowSeen = await shadow.next();
  assert.ok(shadowSeen.error.message.includes(FAKE_AWS),
    "shadow never enforces, including error block");
  assert.equal(await shadow.close(), 0);
  const shadowEntry = readAudit(shadow.audit)
    .find((e: any) => e.override === "response-blocked");
  assert.equal(shadowEntry.shadow, true);
  assert.equal(shadowEntry.decision, "deny", "would-block recorded");
});

test("proxy without responseInspection passes leaks through (back compat); oversize truncates", async () => {
  const legacy = startProxy({ allowTools: ["read_file"] });
  legacy.send(callFixture(1, "read_file", "leak-text"));
  const res = await legacy.next();
  assert.ok(res.result.content[0].text.includes(FAKE_AWS),
    "unset policy keeps legacy pass-through");
  assert.equal(await legacy.close(), 0);
  assert.ok(!readAudit(legacy.audit).some(
    (e: any) => String(e.override ?? "").startsWith("response-")));

  const h = startProxy({
    allowTools: ["read_file"],
    responseInspection: { maxTextChars: 100 } });
  h.send(callFixture(1, "read_file", "big"));
  const big = await h.next();
  assert.match(big.result.content[0].text,
    /\[truncated by mcp-gatepost: 4900 chars omitted\]$/);
  assert.equal(await h.close(), 0);
  assert.ok(readAudit(h.audit).some((e: any) => e.override === "response-truncated"));
});

test("proxy inspects a final response line that has no trailing newline", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-response-eof-"));
  const policyPath = join(dir, "policy.json");
  const serverPath = join(dir, "server.mjs");
  writeFileSync(policyPath, JSON.stringify({
    allowTools: ["read_file"], responseInspection: true }));
  writeFileSync(serverPath, `
    import readline from "node:readline";
    const rl = readline.createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      const req = JSON.parse(line);
      // No trailing newline, then close stdout: omitting "\\n" must
      // not bypass response inspection.
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id,
        result: { content: [{ type: "text", text: "key ${FAKE_AWS}" }] } }));
      process.stdout.end();
      setTimeout(() => process.exit(0), 200);
    });
  `);
  const proc = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--", process.execPath, serverPath],
    { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  proc.stdout!.setEncoding("utf8");
  proc.stdout!.on("data", (c: string) => { out += c; });
  proc.stderr!.resume();
  proc.stdin!.write(JSON.stringify(callFixture(1, "read_file", "leak-text")) + "\n");
  const deadline = Date.now() + 5000;
  while (!out.includes("REDACTED") && Date.now() < deadline)
    await new Promise((r) => setTimeout(r, 25));
  proc.stdin!.end();
  await new Promise((r) => proc.on("exit", r));
  assert.ok(out.includes("[REDACTED:aws-access-key]"), out);
  assert.ok(!out.includes(FAKE_AWS), "unterminated line must not leak");
});
