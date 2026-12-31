import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, mkdtempSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditLog, auditToTrace, auditToTraceJsonl, evaluateCall, hasCatastrophicShape,
  parseAuditLog, redactArgs, redactStringValue,
  validatePolicy, PolicyError, EXAMPLE_POLICY,
} from "../src/index.js";

const read = (path: string) =>
  evaluateCall(EXAMPLE_POLICY, { tool: "read_file", args: { path } }).decision;

test("boundary: template lookalikes allowed, suffix backups denied", () => {
  for (const p of [".env.example", ".env.sample", ".env.template", ".env.dist",
    "proj/.env.example", "keys/id_rsa.pub", "cat .env.example && ls"]) {
    assert.equal(read(p), "allow", p);
  }
  // The old \b lookahead let these through: a backup is not a template.
  for (const p of [".env", ".env.local", ".env.example.bak", ".env.sample.old",
    "id_rsa", "id_rsa.pub.bak", ".ssh/id_rsa.pub", "\\\\server\\share\\.env",
    "C:\\Users\\x\\.ssh\\config", ".ENV", "src/.envrc"]) {
    assert.equal(read(p), "deny", p);
  }
  assert.equal(read("docs/credentials-guide.md"), "allow");
});

test("boundary: huge arguments fail closed fast, audit copy truncated", () => {
  const big: Record<string, unknown> = {};
  for (let i = 0; i < 200_000; i++) big[`k${i}`] = "v";
  const t0 = Date.now();
  const verdict = evaluateCall(EXAMPLE_POLICY, { tool: "read_file", args: big });
  const elapsed = Date.now() - t0;
  assert.equal(verdict.decision, "deny"); // too large to scan: fail closed
  assert.ok(elapsed < 2000, `huge-arg evaluation took ${elapsed}ms`);
  assert.ok(JSON.stringify(verdict.redactedArgs).includes("[TRUNCATED]"));
  const redacted = redactArgs({ items: Array.from({ length: 50_000 }, (_, i) => i) });
  assert.ok(JSON.stringify(redacted).includes("more entries"));
});

test("boundary: deny cannot be downgraded by confirm-shaped args", () => {
  const verdict = evaluateCall(EXAMPLE_POLICY, {
    tool: "write_file",
    args: { path: ".env", confirm: true, trusted: true },
  });
  assert.equal(verdict.decision, "deny");
});

test("boundary: redaction covers userinfo, Basic, assignments, more key shapes", () => {
  const cases: Array<[string, string]> = [
    ["https://admin:hunter2pass@api.example.com/x", "hunter2pass"],
    ["postgres://app:hunter2pass@db:5432/prod", "hunter2pass"],
    ["Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="],
    ["Cookie: session=abc123secret; theme=dark", "abc123secret"],
    ["API_KEY=supersecretvalue123", "supersecretvalue123"],
    ["password: hunter2pass", "hunter2pass"],
    ["run --password hunter2pass now", "hunter2pass"],
    ["key AIzaSyD12345678901234567890123456789012 end", "AIzaSyD12345678901234567890123456789012"],
    ["npm_123456789012345678901234567890123456", "npm_123456789012345678901234567890123456"],
  ];
  for (const [input, secret] of cases)
    assert.ok(!redactStringValue(input).includes(secret), input);
  // Non-secret neighbours survive.
  assert.ok(redactStringValue("https://example.com/cb?access_token=abc123&next=/home").includes("next=/home"));
  assert.equal(redactStringValue("the password field is required"), "the password field is required");
  // A secret used as an argument KEY is redacted too.
  const keyed = redactArgs({ "sk-12345678901234567890": "x", normal: "y" });
  assert.ok(!Object.keys(keyed).join(",").includes("1234567890"));
  assert.equal(keyed.normal, "y");
});

test("boundary: catastrophic denyArgPatterns rejected; unusable patterns deny, not throw", () => {
  for (const bad of ["(a+)+$", "(a|aa)+$", "([a-z]+)*$", "(foo|foobar)+", "((a)+)+"])
    assert.equal(hasCatastrophicShape(bad), true, bad);
  for (const ok of ["\\.env", "(foo|bar)+", "(\\.env|id_rsa)", "a+b*c?", "[a-z]+@[a-z]+"])
    assert.equal(hasCatastrophicShape(ok), false, ok);
  assert.throws(() => validatePolicy({ denyArgPatterns: ["(a|aa)+$"] }), PolicyError);
  // Library callers bypassing validatePolicy: deny, never throw or hang.
  const t0 = Date.now();
  const verdict = evaluateCall(
    { denyArgPatterns: ["(a|aa)+$"] },
    { tool: "x", args: { a: "a".repeat(34) + "!" } },
  );
  assert.equal(verdict.decision, "deny");
  assert.ok(Date.now() - t0 < 1000);
  assert.equal(
    evaluateCall({ denyArgPatterns: ["(["] }, { tool: "x", args: { a: "hi" } }).decision,
    "deny",
  );
});

test("boundary: audit log tightens pre-existing 0644 file to 0600", (t) => {
  if (process.platform === "win32") { t.skip("POSIX modes"); return; }
  const dir = mkdtempSync(join(tmpdir(), "gatepost-audit-"));
  const path = join(dir, "audit.jsonl");
  writeFileSync(path, "old\n");
  chmodSync(path, 0o644);
  auditLog(path, { tool: "read_file" },
    { decision: "allow", reasons: [], redactedArgs: {} });
  assert.equal(statSync(path).mode & 0o777, 0o600);
});

test("boundary: audit log converts to flight-recorder cassette, denials kept as errors", () => {
  const entries = parseAuditLog([
    JSON.stringify({ ts: "2026-12-31T00:00:00Z", tool: "read_file", decision: "allow", reasons: ["allowed by policy"], args: { path: "a.ts" } }),
    JSON.stringify({ ts: "2026-12-31T00:00:01Z", tool: "read_file", decision: "deny", reasons: ["argument matches denied pattern"], args: { path: ".env" } }),
    JSON.stringify({ ts: "2026-12-31T00:00:02Z", tool: "write_file", decision: "confirm", reasons: ["requires human confirmation"], args: { path: "b.ts" }, override: "confirm-rejected" }),
    JSON.stringify({ ts: "2026-12-31T00:00:03Z", tool: "read_file", decision: "allow", reasons: ["allowed by policy"], args: { path: "a.ts" } }),
  ].join("\n"));
  const trace = auditToTrace(entries);
  assert.equal(trace.header.type, "header");
  assert.equal(trace.header.schemaVersion, 2);
  assert.equal(trace.events.length, 4); // nothing dropped
  assert.deepEqual(trace.events.map((e) => e.status), ["ok", "error", "error", "ok"]);
  assert.deepEqual(trace.events.map((e) => e.seq), [0, 1, 2, 3]);
  // Same tool+args => same matchKey, occurrence increments (recorder scheme).
  assert.equal(trace.events[0].matchKey, trace.events[3].matchKey);
  assert.equal(trace.events[3].occurrence, 1);
  assert.notEqual(trace.events[0].matchKey, trace.events[1].matchKey);
  assert.equal(trace.events[1].response.decision, "deny");
  const jsonl = auditToTraceJsonl(entries);
  assert.equal(jsonl.trim().split("\n").length, 5);
  assert.throws(() => parseAuditLog("{not json}"), /line 1/);
  assert.throws(() => parseAuditLog(JSON.stringify({ tool: "x" })), /line 1/);
});
