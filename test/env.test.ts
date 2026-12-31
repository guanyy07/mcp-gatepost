import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { buildChildEnv } from "../src/proxy.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");

test("buildChildEnv keeps baseline + allowlisted, drops parent secrets", () => {
  const src = { PATH: "/bin", HOME: "/home/x", GITHUB_TOKEN: "t", AWS_SECRET_ACCESS_KEY: "s", MY_FLAG: "1" };
  assert.deepEqual(buildChildEnv(["MY_FLAG"], src),
    { PATH: "/bin", HOME: "/home/x", MY_FLAG: "1" });
  assert.deepEqual(buildChildEnv([], src), { PATH: "/bin", HOME: "/home/x" });
  // Allowlisted but unset stays unset (no empty-string invention).
  assert.deepEqual(buildChildEnv(["NOPE"], src), { PATH: "/bin", HOME: "/home/x" });
});

test("buildChildEnv rejects malformed names instead of silently dropping", () => {
  for (const bad of ["1ABC", "A B", "A=B", "", "A-B"])
    assert.throws(() => buildChildEnv([bad], {}), /invalid environment variable name/);
});

function runProxyCli(extraArgs: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-env-"));
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ allowTools: ["read_file"] }));
  const printEnv = "process.stderr.write(Object.keys(process.env).sort().join(','))";
  return spawnSync(process.execPath,
    [CLI, "proxy", "--policy", policy, ...extraArgs, "--",
     process.execPath, "-e", printEnv],
    { input: "", encoding: "utf8", timeout: 15000,
      env: { ...process.env, GATEPOST_TEST_SECRET: "shh", GATEPOST_TEST_OK: "yes" } });
}

test("proxy --env-allow: child sees named var, not other parent secrets", () => {
  const r = runProxyCli(["--env-allow", "GATEPOST_TEST_OK"]);
  assert.match(r.stderr, /GATEPOST_TEST_OK/);
  assert.doesNotMatch(r.stderr, /GATEPOST_TEST_SECRET/);
  assert.match(r.stderr, /PATH/);
});

test("proxy --env-minimal: baseline only", () => {
  const r = runProxyCli(["--env-minimal"]);
  assert.doesNotMatch(r.stderr, /GATEPOST_TEST_OK|GATEPOST_TEST_SECRET/);
  assert.match(r.stderr, /PATH/);
});

test("proxy without env flags keeps legacy full inheritance", () => {
  const r = runProxyCli([]);
  assert.match(r.stderr, /GATEPOST_TEST_SECRET/);
});

test("proxy --env-allow with a bad name fails closed (exit 2, no server start)", () => {
  const r = runProxyCli(["--env-allow", "NOT A NAME"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /invalid environment variable name/);
});
