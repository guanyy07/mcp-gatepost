// Reproducible demo against the committed examples (no server needed
// for `check`; the proxy path is covered by the test suite).
// Run: npm run demo
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";

const cases = [
  ["examples/call.read.json", 0, "allow"],
  ["examples/call.denied.json", 1, "deny"],
  ["examples/call.confirm.json", 3, "confirm"],
];
for (const [file, expectedExit, expectedDecision] of cases) {
  let stdout = "", exit = 0;
  try {
    stdout = execFileSync(process.execPath,
      ["dist/src/cli.js", "check", "examples/policy.json", file], { encoding: "utf8" });
  } catch (err) { stdout = err.stdout; exit = err.status; }
  const verdict = JSON.parse(stdout);
  assert.equal(exit, expectedExit, file);
  assert.equal(verdict.decision, expectedDecision, file);
  console.log(`$ mcp-gatepost check examples/policy.json ${file}  # exit ${exit}`);
  console.log(stdout.trim());
}
console.log("demo ok: allow / deny / confirm all match the documented exit codes");
