import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const run = (args: string[], opts: { cwd?: string; input?: string } = {}) =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...opts });

test("cli --help and --version", () => {
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /mcp-gatepost proxy/);
  assert.match(run(["--version"]).stdout, /^\d+\.\d+\.\d+/);
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  assert.equal(run(["--version"]).stdout.trim(), pkg.version, "CLI version matches package.json");
  assert.equal(run(["nonsense"]).status, 2);
});

test("cli init writes policy and refuses to overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-cli-"));
  assert.equal(run(["init"], { cwd: dir }).status, 0);
  const path = join(dir, "mcp-gatepost.policy.json");
  assert.ok(existsSync(path));
  assert.ok(JSON.parse(readFileSync(path, "utf8")).allowTools);
  assert.equal(run(["init"], { cwd: dir }).status, 2);
  assert.equal(run(["init", "--force"], { cwd: dir }).status, 0);
});

test("cli check: file, stdin, exit codes, audit", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-check-"));
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({
    allowTools: ["read_file", "write_file"], confirmTools: ["write_file"],
    denyArgPatterns: ["\\.env"],
  }));
  const callFile = join(dir, "call.json");
  writeFileSync(callFile, JSON.stringify({ tool: "read_file", args: { path: "a.ts" } }));
  const ok = run(["check", policy, callFile]);
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).decision, "allow");

  const denied = run(["check", policy, "-"],
    { input: JSON.stringify({ tool: "read_file", args: { path: ".env" } }) });
  assert.equal(denied.status, 1);
  assert.equal(JSON.parse(denied.stdout).decision, "deny");

  const confirm = run(["check", policy, "-"], { input: JSON.stringify({ tool: "write_file" }) });
  assert.equal(confirm.status, 3);

  const audit = join(dir, "audit.jsonl");
  execFileSync(process.execPath, [CLI, "check", policy, callFile, "--audit", audit]);
  assert.equal(JSON.parse(readFileSync(audit, "utf8")).decision, "allow");
});

test("cli check: friendly errors for bad policy / missing files", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-err-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, JSON.stringify({ allowTool: ["read_file"] }));
  const r = run(["check", bad, "-"], { input: "{}" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown key "allowTool"/);
  assert.equal(run(["check", join(dir, "nope.json"), "-"], { input: "{}" }).status, 2);
  const good = join(dir, "good.json");
  writeFileSync(good, "{}");
  const badCall = run(["check", good, "-"], { input: "not json" });
  assert.equal(badCall.status, 2);
  assert.match(badCall.stderr, /not valid JSON/);
});

test("cli check/init reject unknown flags instead of ignoring them", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-cli-"));
  const policy = join(dir, "p.json");
  const call = join(dir, "c.json");
  writeFileSync(policy, JSON.stringify({ allowTools: ["read_file"] }));
  writeFileSync(call, JSON.stringify({ tool: "read_file", args: {} }));
  assert.equal(run(["check", policy, call]).status, 0);
  assert.equal(run(["check", policy, call, "--bogus"]).status, 2);
  assert.equal(run(["check", policy, call, "extra"]).status, 2);
  assert.equal(run(["init", join(dir, "x.json"), "--bogus"]).status, 2);
});

test("cli audit-trace converts audit JSONL to cassette JSONL", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-cli-"));
  const audit = join(dir, "audit.jsonl");
  writeFileSync(audit, [
    JSON.stringify({ ts: "2026-12-31T00:00:00Z", tool: "read_file", decision: "allow", reasons: [], args: { path: "a.ts" } }),
    JSON.stringify({ ts: "2026-12-31T00:00:01Z", tool: "exec_shell", decision: "deny", reasons: ["deny list"], args: {} }),
  ].join("\n") + "\n");
  const res = run(["audit-trace", audit]);
  assert.equal(res.status, 0, res.stderr);
  const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines[0].type, "header");
  assert.equal(lines[0].schemaVersion, 2);
  assert.deepEqual(lines.slice(1).map((e) => e.status), ["ok", "error"]);
  assert.equal(run(["audit-trace", audit, "--bogus"]).status, 2);
  assert.equal(run(["audit-trace", join(dir, "missing.jsonl")]).status, 2);
});
