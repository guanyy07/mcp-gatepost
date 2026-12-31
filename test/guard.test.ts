import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  auditLog, evaluateCall, redactArgs, validatePolicy, PolicyError, EXAMPLE_POLICY,
} from "../src/index.js";

test("allowlist is least-privilege by default", () => {
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "read_file", args: { path: "a.ts" } }).decision, "allow");
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "unknown_tool" }).decision, "deny");
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "search_code" }).decision, "allow");
  assert.equal(evaluateCall({ allowTools: [] }, { tool: "read_file" }).decision, "deny");
});

test("deny list wins over allowlist and confirm", () => {
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "exec_shell" }).decision, "deny");
  assert.equal(evaluateCall(
    { allowTools: ["delete_*"], denyTools: ["delete_all"], confirmTools: ["delete_*"] },
    { tool: "delete_all" }).decision, "deny");
});

test("secret paths in arguments are denied even for allowed tools", () => {
  const v = evaluateCall(EXAMPLE_POLICY, { tool: "read_file", args: { path: "/home/u/.ssh/id_rsa" } });
  assert.equal(v.decision, "deny");
  // nested args are scanned too
  assert.equal(evaluateCall(EXAMPLE_POLICY,
    { tool: "read_file", args: { opts: { paths: ["ok.txt", "config/.env"] } } }).decision, "deny");
});

test("confirm tools need a human (and must pass the allowlist first)", () => {
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "write_file" }).decision, "confirm");
  assert.equal(evaluateCall({ confirmTools: ["write_*"] }, { tool: "write_file" }).decision, "confirm");
  assert.equal(evaluateCall({ allowTools: ["read_*"], confirmTools: ["write_*"] },
    { tool: "write_file" }).decision, "deny");
});

test("tool matching is case-sensitive, trailing glob only", () => {
  assert.equal(evaluateCall({ allowTools: ["read_*"] }, { tool: "Read_file" }).decision, "deny");
  assert.equal(evaluateCall({ allowTools: ["*"] }, { tool: "anything" }).decision, "allow");
});

test("secrets are redacted in verdicts and audit logs", () => {
  const redacted = redactArgs({ apiKey: "sk-123", nested: { password: "p" }, ok: 1 });
  assert.equal(redacted.apiKey, "[REDACTED]");
  assert.equal((redacted.nested as Record<string, unknown>).password, "[REDACTED]");
  assert.equal(redacted.ok, 1);
  const dir = mkdtempSync(join(tmpdir(), "gatepost-"));
  const log = join(dir, "audit.jsonl");
  const call = { tool: "read_file", args: { token: "abc-secret" } };
  auditLog(log, call, evaluateCall(EXAMPLE_POLICY, call), { dryRun: true });
  const text = readFileSync(log, "utf8");
  assert.ok(!text.includes("abc-secret"));
  assert.equal(JSON.parse(text).dryRun, true);
});

test("validatePolicy accepts a good policy and the example", () => {
  assert.deepEqual(validatePolicy(EXAMPLE_POLICY), EXAMPLE_POLICY);
  assert.deepEqual(validatePolicy({}), {});
});

test("validatePolicy reports friendly, located problems", () => {
  const bad: Array<[unknown, RegExp]> = [
    [null, /must be a JSON object/],
    [[], /must be a JSON object/],
    [{ allowTool: ["read_file"] }, /unknown key "allowTool"/],
    [{ allowTools: "read_*" }, /allowTools must be an array/],
    [{ denyTools: [123] }, /denyTools\[0\] must be a string/],
    [{ denyTools: [""] }, /must not be empty/],
    [{ denyTools: [" exec_*"] }, /whitespace/],
    [{ denyTools: ["*_delete"] }, /only a single trailing/],
    [{ denyTools: ["read**me"] }, /only a single trailing/],
    [{ denyArgPatterns: ["(unclosed"] }, /not a valid regex/],
    [{ denyArgPatterns: ["(?i)secret"] }, /not a valid regex/],
  ];
  for (const [input, pattern] of bad) {
    assert.throws(() => validatePolicy(input),
      (e: unknown) => e instanceof PolicyError && pattern.test((e as Error).message),
      `expected ${pattern} for ${JSON.stringify(input)}`);
  }
});

test("validatePolicy collects multiple problems at once", () => {
  try {
    validatePolicy({ allowTools: "x", bogus: 1, denyArgPatterns: ["("] });
    assert.fail("should throw");
  } catch (e) {
    assert.ok(e instanceof PolicyError);
    assert.equal((e as PolicyError).problems.length, 3);
  }
});
