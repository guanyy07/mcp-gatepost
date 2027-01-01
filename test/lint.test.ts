import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { lintPolicy, PolicyError, type Policy } from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const run = (args: string[]) =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

const codes = (policy: Policy) => lintPolicy(policy).findings.map((f) => f.code);
const has = (policy: Policy, code: string) => codes(policy).includes(code);
/** A policy with no findings, to isolate the rule under test. */
const clean: Policy = {
  allowTools: ["read_file", "write_file"],
  confirmTools: ["write_file"],
  responseInspection: true,
};

test("lint: a clean policy has no findings", () => {
  const result = lintPolicy(clean);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.summary, { error: 0, warn: 0, info: 0, total: 0 });
});

test("lint: empty policy is called out as allow-all", () => {
  const result = lintPolicy({});
  const empty = result.findings.find((f) => f.code === "empty-policy");
  assert.equal(empty?.severity, "warn");
  assert.match(empty!.message, /allow-all/);
  assert.ok(has({}, "no-allowlist"));
  assert.equal(result.summary.warn, 2);
  assert.equal(result.summary.total, result.findings.length);
});

test("lint: missing allowTools warns, present allowTools does not", () => {
  assert.ok(has({ denyTools: ["exec_*"], responseInspection: true }, "no-allowlist"));
  assert.ok(!has(clean, "no-allowlist"));
  // An empty allowlist is deny-all, not a missing allowlist.
  assert.ok(!has({ allowTools: [], responseInspection: true }, "no-allowlist"));
  assert.ok(!has({ allowTools: [], responseInspection: true }, "empty-policy"));
});

test("lint: broad allow patterns warn, narrow ones do not", () => {
  for (const entry of ["*", "r*", "re*"])
    assert.ok(has({ allowTools: [entry], responseInspection: true },
      "broad-allow-pattern"), entry);
  for (const entry of ["read_*", "get_*", "read_file"])
    assert.ok(!has({ allowTools: [entry], responseInspection: true },
      "broad-allow-pattern"), entry);
  const finding = lintPolicy({ allowTools: ["*"] }).findings
    .find((f) => f.code === "broad-allow-pattern");
  assert.equal(finding?.severity, "warn");
  assert.equal(finding?.field, "allowTools");
  assert.equal(finding?.tool, "*");
});

test("lint: allow entry fully covered by deny warns; carve-outs do not", () => {
  const base = { responseInspection: true as const };
  assert.ok(has({ ...base, allowTools: ["write_file"], denyTools: ["write_file"] },
    "allow-entry-denied"));
  assert.ok(has({ ...base, allowTools: ["write_file"], denyTools: ["write_*"] },
    "allow-entry-denied"));
  assert.ok(has({ ...base, allowTools: ["write_*"], denyTools: ["write_*"] },
    "allow-entry-denied"));
  assert.ok(has({ ...base, allowTools: ["write_*"], denyTools: ["w*"] },
    "allow-entry-denied"));
  // Partial overlap is a deliberate carve-out: the rest still runs.
  assert.ok(!has({ ...base, allowTools: ["read_*"], denyTools: ["read_secret"] },
    "allow-entry-denied"));
  assert.ok(!has({ ...base, allowTools: ["read_*"], denyTools: ["exec_*"] },
    "allow-entry-denied"));
  // Duplicate entries report once.
  const dup = lintPolicy({ ...base, allowTools: ["write_file", "write_file"],
    denyTools: ["write_file"] });
  assert.equal(dup.findings.filter((f) => f.code === "allow-entry-denied").length, 1);
});

test("lint: confirm entry fully covered by deny warns; carve-outs do not", () => {
  const base = { allowTools: ["write_*", "read_*"], responseInspection: true as const };
  assert.ok(has({ ...base, confirmTools: ["write_file"], denyTools: ["write_*"] },
    "confirm-entry-denied"));
  assert.ok(has({ ...base, confirmTools: ["write_*"], denyTools: ["write_*"] },
    "confirm-entry-denied"));
  assert.ok(!has({ ...base, confirmTools: ["write_*"], denyTools: ["write_secret"] },
    "confirm-entry-denied"));
});

test("lint: confirm outside the allowlist warns, glob-aware", () => {
  const base = { responseInspection: true as const };
  assert.ok(has({ ...base, allowTools: ["read_*"], confirmTools: ["write_file"] },
    "confirm-not-allowlisted"));
  assert.ok(has({ ...base, allowTools: ["read_*"], confirmTools: ["write_*"] },
    "confirm-not-allowlisted"));
  assert.ok(has({ ...base, allowTools: [], confirmTools: ["write_file"] },
    "confirm-not-allowlisted"));
  // Covered by an allow glob: not a string-equality check.
  assert.ok(!has({ ...base, allowTools: ["write_*"], confirmTools: ["write_file"] },
    "confirm-not-allowlisted"));
  // Partially covered: some confirm tools are reachable.
  assert.ok(!has({ ...base, allowTools: ["write_file"], confirmTools: ["write_*"] },
    "confirm-not-allowlisted"));
  // Without an allowlist, confirm is reachable (no-allowlist warns instead).
  assert.ok(!has({ ...base, confirmTools: ["write_file"] },
    "confirm-not-allowlisted"));
});

test("lint: unreachable argConstraints warn, reachable ones do not", () => {
  const constraint = (tool?: string) => [{
    ...(tool ? { tool } : {}), arg: "path", allowPaths: ["src"],
  }];
  const base = { responseInspection: true as const };
  // Target denied outright.
  assert.ok(has({ ...base, allowTools: ["read_*", "write_file"],
    denyTools: ["write_file"], argConstraints: constraint("write_file") },
    "unreachable-arg-constraint"));
  // Target not on the allowlist.
  assert.ok(has({ ...base, allowTools: ["read_*"],
    argConstraints: constraint("delete_file") }, "unreachable-arg-constraint"));
  // Only allowlisted match is denied (allow exact + deny exact vs glob target).
  assert.ok(has({ ...base, allowTools: ["read_file"], denyTools: ["read_file"],
    argConstraints: constraint("read_*") }, "unreachable-arg-constraint"));
  // Applies to every tool, but the allowlist denies everything.
  assert.ok(has({ ...base, allowTools: [], argConstraints: constraint() },
    "unreachable-arg-constraint"));
  // Reachable: glob target, partial deny carve-out.
  assert.ok(!has({ ...base, allowTools: ["read_*"], denyTools: ["read_secret"],
    argConstraints: constraint("read_*") }, "unreachable-arg-constraint"));
  // Reachable: no allowlist, deny covers only part of the target glob.
  assert.ok(!has({ ...base, denyTools: ["read_secret"],
    argConstraints: constraint("read_*") }, "unreachable-arg-constraint"));
  // Reachable: every-tool constraint with tools allowed.
  assert.ok(!has({ ...base, allowTools: ["read_file"],
    argConstraints: constraint() }, "unreachable-arg-constraint"));
  const finding = lintPolicy({ ...base, allowTools: ["read_*"],
    argConstraints: constraint("delete_file") }).findings
    .find((f) => f.code === "unreachable-arg-constraint");
  assert.equal(finding?.field, "argConstraints[0].tool");
  assert.equal(finding?.tool, "delete_file");
  assert.match(finding!.message, /allowTools/);
});

test("lint: unreachable limits warn, reachable ones do not", () => {
  const base = { responseInspection: true as const };
  assert.ok(has({ ...base, allowTools: ["read_*"],
    limits: [{ tool: "delete_*", maxSessionCalls: 5 }] }, "unreachable-limit"));
  assert.ok(has({ ...base, allowTools: ["read_*", "search_*"],
    denyTools: ["search_*"], limits: [{ tool: "search_*", maxCalls: 5 }] },
    "unreachable-limit"));
  assert.ok(has({ ...base, allowTools: [], limits: [{ maxSessionCalls: 5 }] },
    "unreachable-limit"));
  assert.ok(!has({ ...base, allowTools: ["search_*"], denyTools: ["search_secret"],
    limits: [{ tool: "search_*", maxCalls: 5 }] }, "unreachable-limit"));
  assert.ok(!has({ ...base, allowTools: ["read_file"],
    limits: [{ maxSessionCalls: 5 }] }, "unreachable-limit"));
  // A confirm tool can still hit its limit after approval.
  assert.ok(!has({ ...base, allowTools: ["write_file"],
    confirmTools: ["write_file"],
    limits: [{ tool: "write_file", maxSessionCalls: 5 }] }, "unreachable-limit"));
});

test("lint: onToolDrift warn with pins warns", () => {
  const base = { allowTools: ["read_file"], responseInspection: true as const };
  const pin = "a".repeat(64);
  assert.ok(has({ ...base, onToolDrift: "warn", pinnedTools: { read_file: pin } },
    "tool-drift-warn"));
  assert.ok(has({ ...base, onToolDrift: "warn", pinnedToolsListHash: pin },
    "tool-drift-warn"));
  assert.ok(!has({ ...base, onToolDrift: "warn" }, "tool-drift-warn"));
  assert.ok(!has({ ...base, onToolDrift: "warn", pinnedTools: {} },
    "tool-drift-warn"));
  assert.ok(!has({ ...base, onToolDrift: "deny", pinnedTools: { read_file: pin } },
    "tool-drift-warn"));
  assert.ok(!has({ ...base, pinnedTools: { read_file: pin } }, "tool-drift-warn"));
});

test("lint: response inspection off / audit-only is info", () => {
  const base = { allowTools: ["read_file"] };
  const off = lintPolicy(base).findings
    .find((f) => f.code === "response-inspection-off");
  assert.equal(off?.severity, "info");
  assert.ok(has({ ...base, responseInspection: false }, "response-inspection-off"));
  assert.ok(has({ ...base, responseInspection: { action: "off" } },
    "response-inspection-off"));
  assert.ok(has({ ...base, responseInspection: { action: "audit" } },
    "response-inspection-audit-only"));
  assert.ok(has({ ...base, responseInspection: {
    action: "off", tools: [{ tool: "read_*", action: "audit" }] } },
    "response-inspection-audit-only"));
  assert.ok(!has({ ...base, responseInspection: true },
    "response-inspection-off"));
  assert.ok(!has({ ...base, responseInspection: {} }, "response-inspection-off"));
  assert.ok(!has({ ...base, responseInspection: { action: "redact" } },
    "response-inspection-audit-only"));
  // A per-tool enforcing rule means it is not audit-only overall.
  assert.ok(!has({ ...base, responseInspection: {
    action: "audit", tools: [{ tool: "read_*", action: "block" }] } },
    "response-inspection-audit-only"));
  assert.ok(!has({ ...base, responseInspection: {
    action: "off", tools: [{ tool: "read_*", action: "redact" }] } },
    "response-inspection-off"));
});

test("lint: confirmWebhook http is info and never echoes the URL", () => {
  const base = { ...clean };
  const http = lintPolicy({ ...base,
    confirmWebhook: { url: "http://127.0.0.1:8765/secret-path" } }).findings
    .find((f) => f.code === "confirm-webhook-http");
  assert.equal(http?.severity, "info");
  assert.equal(http?.field, "confirmWebhook.url");
  assert.ok(!http!.message.includes("secret-path"));
  assert.ok(!has({ ...base,
    confirmWebhook: { url: "https://approvals.example.com/confirm" } },
    "confirm-webhook-http"));
  // Webhook with nothing to confirm can never fire.
  assert.ok(has({ allowTools: ["read_file"], responseInspection: true,
    confirmWebhook: { url: "https://approvals.example.com/confirm" } },
    "confirm-webhook-unused"));
  assert.ok(!has({ ...base,
    confirmWebhook: { url: "https://approvals.example.com/confirm" } },
    "confirm-webhook-unused"));
});

test("lint: allowMethods without tools/call warns", () => {
  const base = { ...clean };
  assert.ok(has({ ...base, allowMethods: ["initialize", "tools/list"] },
    "allow-methods-excludes-tools-call"));
  assert.ok(!has({ ...base, allowMethods: ["initialize", "tools/*"] },
    "allow-methods-excludes-tools-call"));
  assert.ok(!has(base, "allow-methods-excludes-tools-call"));
});

test("lint: invalid and unresolved policies throw like the engine", () => {
  assert.throws(() => lintPolicy({ allowTool: ["read_file"] } as Policy),
    PolicyError);
  assert.throws(() => lintPolicy({
    allowTools: ["read_*"],
    servers: { github: { allowTools: ["read_*"] } },
  }), /resolvePolicy/);
});

function writePolicy(dir: string, name: string, policy: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, typeof policy === "string" ? policy : JSON.stringify(policy));
  return path;
}

test("cli lint: clean, warn, strict, and info-only exit codes", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-lint-"));
  const cleanPath = writePolicy(dir, "clean.json", clean);
  const ok = run(["lint", cleanPath]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /no findings/);
  assert.equal(run(["lint", cleanPath, "--strict"]).status, 0);

  const warnPath = writePolicy(dir, "warn.json",
    { denyTools: ["exec_*"], responseInspection: true });
  const warn = run(["lint", warnPath]);
  assert.equal(warn.status, 0, warn.stderr);
  assert.match(warn.stdout, /warn \[no-allowlist\] allowTools:/);
  assert.equal(run(["lint", warnPath, "--strict"]).status, 1);

  // Info alone never fails, even under --strict.
  const infoPath = writePolicy(dir, "info.json", { allowTools: ["read_file"] });
  assert.equal(run(["lint", infoPath, "--strict"]).status, 0);

  const emptyPath = writePolicy(dir, "empty.json", {});
  assert.equal(run(["lint", emptyPath]).status, 0);
  assert.equal(run(["lint", emptyPath, "--strict"]).status, 1);
  assert.match(run(["lint", emptyPath]).stdout, /empty-policy/);
});

test("cli lint: --json structure is stable", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-lint-"));
  const path = writePolicy(dir, "p.json", {
    allowTools: ["read_*", "write_file"], denyTools: ["write_file"],
  });
  const res = run(["lint", path, "--json"]);
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.deepEqual(Object.keys(parsed), ["findings", "summary"]);
  assert.deepEqual(parsed.summary, { error: 0, warn: 1, info: 1, total: 2 });
  const finding = parsed.findings.find(
    (f: { code: string }) => f.code === "allow-entry-denied");
  assert.equal(finding.severity, "warn");
  assert.equal(finding.field, "allowTools");
  assert.equal(finding.tool, "write_file");
  assert.equal(typeof finding.message, "string");
  assert.equal(run(["lint", path, "--json", "--strict"]).status, 1);
});

test("cli lint: policy errors exit 2, same as check", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-lint-"));
  assert.equal(run(["lint", join(dir, "missing.json")]).status, 2);
  const badJson = writePolicy(dir, "bad.json", "not json");
  const bad = run(["lint", badJson]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /not valid JSON/);
  const typo = writePolicy(dir, "typo.json", { allowTool: ["read_file"] });
  const typoRes = run(["lint", typo]);
  assert.equal(typoRes.status, 2);
  assert.match(typoRes.stderr, /unknown key "allowTool"/);
  const dup = writePolicy(dir, "dup.json",
    '{"allowTools":["read_file"],"allowTools":["write_file"]}');
  assert.equal(run(["lint", dup]).status, 2);
  assert.equal(run(["lint"]).status, 2);
  const good = writePolicy(dir, "good.json", clean);
  assert.equal(run(["lint", good, "--bogus"]).status, 2);
  assert.equal(run(["lint", good, "extra"]).status, 2);
  assert.equal(run(["lint", good, "--server-name"]).status, 2);
  assert.equal(run(["lint", good, "--server-name", "a", "--server-name", "b"]).status, 2);
});

test("cli lint: --server-name lints the merged effective policy", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-lint-"));
  const path = writePolicy(dir, "multi.json", {
    allowTools: ["read_*", "write_file"],
    responseInspection: true,
    servers: {
      filesystem: { confirmTools: ["write_file"] },
      github: { confirmTools: ["delete_file"] },
    },
  });
  // No name: refuse, never silently lint only the shared defaults.
  const unnamed = run(["lint", path]);
  assert.equal(unnamed.status, 2);
  assert.match(unnamed.stderr, /--server-name/);
  assert.equal(run(["lint", path, "--server-name", "nope"]).status, 2);
  // Merged filesystem policy is clean; merged github policy is not.
  assert.equal(run(["lint", path, "--server-name", "filesystem"]).status, 0);
  assert.match(run(["lint", path, "--server-name", "filesystem"]).stdout,
    /no findings/);
  const github = run(["lint", path, "--server-name", "github"]);
  assert.equal(github.status, 0, github.stderr);
  assert.match(github.stdout, /confirm-not-allowlisted/);
  assert.equal(run(["lint", path, "--server-name", "github", "--strict"]).status, 1);
  // A name for a flat policy is an error, as with check/proxy.
  const flat = writePolicy(dir, "flat.json", clean);
  assert.equal(run(["lint", flat, "--server-name", "filesystem"]).status, 2);
});

test("cli lint: help documents the command", () => {
  assert.match(run(["--help"]).stdout,
    /mcp-gatepost lint <policy\.json> \[--server-name <name>\] \[--json\] \[--strict\]/);
});
