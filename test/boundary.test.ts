import assert from "node:assert/strict";
import test from "node:test";
import { evaluateCall, redactArgs, EXAMPLE_POLICY } from "../src/index.js";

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
