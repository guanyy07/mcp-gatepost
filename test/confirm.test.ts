import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runProxy } from "../src/proxy.js";
import type { ConfirmOutcome } from "../src/confirm.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");
const POLICY = { allowTools: ["read_file", "write_file"], confirmTools: ["write_file"] };

// Drive runProxy in-process with an injected confirmer: approve, reject,
// and verify prompts serialize (a second call waits for the first answer).
test("injected confirmer: approve forwards, reject denies, prompts serialize", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-confirm-"));
  const serverLog = join(dir, "server.log");
  const audit = join(dir, "audit.jsonl");
  process.env.FAKE_SERVER_LOG = serverLog;

  const { PassThrough } = await import("node:stream");
  const input = new PassThrough();
  const output = new PassThrough();
  let outBuf = "";
  const messages: any[] = [];
  output.setEncoding("utf8");
  output.on("data", (c: string) => {
    outBuf += c;
    let i: number;
    while ((i = outBuf.indexOf("\n")) !== -1) {
      const line = outBuf.slice(0, i); outBuf = outBuf.slice(i + 1);
      if (line.trim()) messages.push(JSON.parse(line));
    }
  });

  const outcomes: ConfirmOutcome[] = ["approved", "rejected"];
  const asked: string[] = [];
  let concurrent = 0;
  let maxConcurrent = 0;
  const done = runProxy({
    policy: POLICY, command: process.execPath, args: [FAKE],
    auditPath: audit, input, output, log: () => {},
    confirmer: async (call) => {
      concurrent += 1; maxConcurrent = Math.max(maxConcurrent, concurrent);
      asked.push(call.tool);
      await new Promise((r) => setTimeout(r, 30));
      concurrent -= 1;
      return outcomes.shift()!;
    },
  });

  const call = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call",
    params: { name: "write_file", arguments: { path: `f${id}.md` } } }) + "\n";
  input.write(call(1));
  input.write(call(2)); // must queue behind the first prompt
  input.end();
  const code = await done;
  assert.equal(code, 0);
  assert.deepEqual(asked, ["write_file", "write_file"]);
  assert.equal(maxConcurrent, 1, "prompts never overlap");
  const byId = Object.fromEntries(messages.map((m) => [m.id, m]));
  assert.match(byId[1].result.content[0].text, /called write_file/);
  assert.equal(byId[2].error.code, -32002);
  assert.equal(byId[2].error.data.confirmOutcome, "rejected");
  const entries = readFileSync(audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(entries.map((e: any) => e.override), ["confirm-approved", "confirm-rejected"]);
  const seen = readFileSync(serverLog, "utf8");
  assert.equal(seen.match(/tools\/call/g)?.length, 1, "only the approved call was forwarded");
  delete process.env.FAKE_SERVER_LOG;
});
