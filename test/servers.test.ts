import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  auditLog, auditToTrace, CallLimiter, evaluateCall, inspectToolResult,
  isMethodAllowed, parseAuditLog, parsePolicyJson, resolvePolicy,
  responseInspectionEnabled, validatePolicy, verifyAuditChain,
  PolicyError, type Policy,
} from "../src/index.js";
import { runProxy } from "../src/proxy.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

const MULTI: Policy = {
  allowTools: ["read_*", "list_*", "write_file", "create_issue", "get_*"],
  denyTools: ["exec_*"],
  confirmTools: ["write_file"],
  denyArgPatterns: ["\\.env"],
  redactKeys: ["sessionId"],
  servers: {
    filesystem: { allowTools: ["read_*", "list_*", "write_file"] },
    github: {
      allowTools: ["get_*", "list_*", "create_issue"],
      denyTools: ["merge_*"],
      confirmTools: ["create_issue"],
      denyArgPatterns: ["id_rsa"],
      redactKeys: ["installationId"],
    },
  },
};

test("resolvePolicy merges fail-closed: ceiling intersection, restriction unions", () => {
  const fs = resolvePolicy(MULTI, "filesystem");
  assert.deepEqual(new Set(fs.allowTools), new Set(["read_*", "list_*", "write_file"]));
  assert.equal(fs.servers, undefined);
  assert.equal(evaluateCall(fs, { tool: "read_file" }).decision, "allow");
  assert.equal(evaluateCall(fs, { tool: "write_file" }).decision, "confirm");
  assert.equal(evaluateCall(fs, { tool: "create_issue" }).decision, "deny",
    "a tool only the other server may use is denied here");
  assert.equal(evaluateCall(fs, { tool: "exec_shell" }).decision, "deny");

  const gh = resolvePolicy(MULTI, "github");
  assert.equal(evaluateCall(gh, { tool: "get_issue" }).decision, "allow");
  assert.equal(evaluateCall(gh, { tool: "write_file" }).decision, "deny");
  assert.equal(evaluateCall(gh, { tool: "create_issue" }).decision, "confirm",
    "section confirmTools apply");
  assert.equal(evaluateCall(gh, { tool: "exec_shell" }).decision, "deny",
    "top-level denyTools survive a section that sets its own denyTools (union, not replace)");
  assert.equal(evaluateCall(gh, { tool: "merge_pull_request" }).decision, "deny",
    "section denyTools apply too");
  assert.equal(evaluateCall(gh, { tool: "get_file", args: { path: "x/.env" } }).decision, "deny",
    "top-level denyArgPatterns survive (union)");
  assert.equal(evaluateCall(gh, { tool: "get_file", args: { path: "id_rsa" } }).decision, "deny",
    "section denyArgPatterns apply");
  const redacted = evaluateCall(gh, {
    tool: "get_issue", args: { sessionId: "s1", installationId: "i1", plain: "p" },
  }).redactedArgs;
  assert.equal(redacted.sessionId, "[REDACTED]", "top-level redactKeys survive (union)");
  assert.equal(redacted.installationId, "[REDACTED]", "section redactKeys apply");
  assert.equal(redacted.plain, "p");
});

test("resolvePolicy: allowMethods intersection, empty allowlist, glob ceiling", () => {
  const p: Policy = {
    allowMethods: ["initialize", "tools/call", "resources/*"],
    servers: { gh: { allowMethods: ["initialize", "tools/call", "resources/read"] } },
  };
  const gh = resolvePolicy(p, "gh");
  assert.equal(isMethodAllowed(gh, "resources/read"), true);
  assert.equal(isMethodAllowed(gh, "resources/list"), false,
    "section narrows the top-level resources/* ceiling");
  assert.equal(isMethodAllowed(gh, "prompts/get"), false);

  const star = resolvePolicy(
    { allowTools: ["*"], servers: { a: { allowTools: ["read_*"] } } }, "a");
  assert.deepEqual(star.allowTools, ["read_*"]);
  const exact = resolvePolicy(
    { allowTools: ["read_*", "list_directory"],
      servers: { a: { allowTools: ["read_file", "list_directory"] } } }, "a");
  assert.deepEqual(new Set(exact.allowTools), new Set(["read_file", "list_directory"]));
  const none = resolvePolicy(
    { allowTools: ["read_*"], servers: { a: { allowTools: [] } } }, "a");
  assert.deepEqual(none.allowTools, [], "explicit empty section allowlist denies everything");
  assert.equal(evaluateCall(none, { tool: "read_file" }).decision, "deny");
  // Section-only allowlist (no top ceiling) applies as written.
  const sectionOnly = resolvePolicy({ servers: { a: { allowTools: ["read_*"] } } }, "a");
  assert.equal(evaluateCall(sectionOnly, { tool: "write_file" }).decision, "deny");
  // Empty section inherits the shared defaults wholesale.
  const inherited = resolvePolicy(
    { allowTools: ["read_*"], denyTools: ["exec_*"], servers: { a: {} } }, "a");
  assert.deepEqual(inherited.allowTools, ["read_*"]);
  assert.deepEqual(inherited.denyTools, ["exec_*"]);
});

test("resolvePolicy: constraints and limits concatenate, pins merge, drift stricter wins", () => {
  const p: Policy = {
    argConstraints: [{ tool: "read_*", arg: "path", required: true, allowPaths: ["src"] }],
    limits: [{ maxSessionCalls: 2 }],
    pinnedTools: { read_file: HASH_A },
    onToolDrift: "warn",
    servers: {
      a: {
        argConstraints: [{ tool: "search_*", arg: "query", allowPatterns: ["^[a-z]+$"] }],
        limits: [{ tool: "search_*", maxSessionCalls: 1 }],
        pinnedTools: { search_files: HASH_B },
        onToolDrift: "deny",
      },
    },
  };
  const a = resolvePolicy(p, "a");
  assert.equal(a.argConstraints?.length, 2);
  assert.equal(evaluateCall(a, { tool: "read_file", args: { path: "etc/passwd" } }).decision, "deny",
    "top-level constraint still applies");
  assert.equal(evaluateCall(a, { tool: "search_files", args: { query: "abc123" } }).decision, "deny",
    "section constraint applies");
  assert.equal(evaluateCall(a, { tool: "search_files", args: { query: "hello" } }).decision, "allow");
  assert.equal(a.limits?.length, 2);
  const limiter = new CallLimiter(a);
  assert.deepEqual(limiter.check({ tool: "search_files", args: { query: "x" } }), []);
  assert.ok(limiter.check({ tool: "search_files", args: { query: "y" } }).length > 0,
    "section session cap (1) bites before the top-level cap (2)");
  assert.deepEqual(a.pinnedTools, { read_file: HASH_A, search_files: HASH_B });
  assert.equal(a.onToolDrift, "deny", "stricter drift mode wins");
  const warnSection = resolvePolicy(
    { onToolDrift: "deny", servers: { a: { onToolDrift: "warn" } } }, "a");
  assert.equal(warnSection.onToolDrift, "deny", "a section cannot weaken drift handling");
});

test("resolvePolicy: responseInspection from either side, never both", () => {
  const leak = { content: [{ type: "text", text: `key AKIA${"1234567890ABCDEF"} end` }] };
  const topOnly = resolvePolicy(
    { responseInspection: { action: "block" }, servers: { a: {} } }, "a");
  assert.equal(inspectToolResult(topOnly, "read_file", leak).blocked, true);
  const sectionOnly = resolvePolicy(
    { servers: { a: { responseInspection: { action: "block" } } } }, "a");
  assert.equal(inspectToolResult(sectionOnly, "read_file", leak).blocked, true);
  assert.throws(
    () => validatePolicy({
      responseInspection: true,
      servers: { a: { responseInspection: { action: "audit" } } },
    }),
    (e: unknown) => e instanceof PolicyError &&
      /servers\.a\.responseInspection: set responseInspection either/.test(e.message),
    "setting it in both places is refused, not silently merged");
  assert.throws(
    () => validatePolicy({
      responseInspection: { action: "block" },
      servers: { a: { responseInspection: false } },
    }),
    PolicyError, "a section cannot switch off top-level inspection");
});

test("validatePolicy: a section cannot widen the top-level ceiling", () => {
  for (const bad of [
    { allowTools: ["read_*"], servers: { a: { allowTools: ["write_file"] } } },
    { allowTools: ["read_*"], servers: { a: { allowTools: ["read_*", "write_*"] } } },
    { allowTools: ["list_directory"], servers: { a: { allowTools: ["list_*"] } } },
    { allowTools: [], servers: { a: { allowTools: ["read_file"] } } },
    { allowMethods: ["tools/call"], servers: { a: { allowMethods: ["resources/read"] } } },
  ]) {
    assert.throws(() => validatePolicy(bad),
      (e: unknown) => e instanceof PolicyError && /is not covered by top-level/.test(e.message),
      JSON.stringify(bad));
  }
  // Covered entries (exact under glob, narrower glob) are fine.
  assert.ok(validatePolicy(
    { allowTools: ["read_*"], servers: { a: { allowTools: ["read_file", "read_text_*"] } } }));
});

test("validatePolicy: pin conflicts between top level and section are errors", () => {
  assert.throws(() => validatePolicy({
    pinnedTools: { read_file: HASH_A },
    servers: { a: { pinnedTools: { read_file: HASH_B } } },
  }), /servers\.a\.pinnedTools\["read_file"\] conflicts/);
  assert.ok(validatePolicy({
    pinnedTools: { read_file: HASH_A },
    servers: { a: { pinnedTools: { read_file: HASH_A } } },
  }), "agreeing pins are fine");
  assert.throws(() => validatePolicy({
    pinnedToolsListHash: HASH_A,
    servers: { a: { pinnedToolsListHash: HASH_B } },
  }), /pinnedToolsListHash conflicts/);
});

test("selection is strict: unnamed, unknown, and flat-policy names all fail closed", () => {
  assert.throws(() => resolvePolicy(MULTI),
    (e: unknown) => e instanceof PolicyError &&
      /defines per-server sections \("filesystem", "github"\)/.test(e.message));
  assert.throws(() => resolvePolicy(MULTI, "githb"),
    /unknown server "githb".*refusing to fall back/);
  assert.throws(() => resolvePolicy(MULTI, "GitHub"), /unknown server/,
    "names are case-sensitive");
  assert.throws(() => resolvePolicy({ allowTools: ["read_*"] }, "github"),
    /defines no "servers" sections/);
  for (const bad of ["", " github", "github ", "-github", "a\nb", "a\tb", "x".repeat(129), "a\u202eb"]) {
    assert.throws(() => resolvePolicy(MULTI, bad), /invalid server name/, JSON.stringify(bad));
  }
});

test("validatePolicy: malformed servers sections fail with located paths", () => {
  for (const [bad, pattern] of [
    [{ servers: [] }, /servers must be an object/],
    [{ servers: null }, /servers must be an object/],
    [{ servers: "github" }, /servers must be an object/],
    [{ servers: {} }, /servers must not be empty/],
    [{ servers: { github: ["read_*"] } }, /servers\.github must be an object/],
    [{ servers: { github: null } }, /servers\.github must be an object/],
    [{ servers: { "": {} } }, /invalid server name/],
    [{ servers: { " github": {} } }, /invalid server name/],
    [{ servers: { github: { servers: { x: {} } } } }, /nested per-server sections/],
    [{ servers: { github: { allowTool: ["read_*"] } } }, /servers\.github: unknown key "allowTool"/],
    [{ servers: { github: { denyTools: ["ok", 42] } } }, /servers\.github\.denyTools\[1\] must be a string/],
    [{ servers: { github: { onToolDrift: "shrug" } } }, /servers\.github\.onToolDrift must be/],
    [{ servers: { "my server": { denyTools: [42] } } }, /servers\["my server"\]\.denyTools\[0\]/],
    [{ allowTool: [], servers: { github: {} } }, /unknown key "allowTool" \(known keys:.*servers\)/],
  ] as Array<[unknown, RegExp]>) {
    assert.throws(() => validatePolicy(bad),
      (e: unknown) => e instanceof PolicyError && pattern.test(e.message),
      `${JSON.stringify(bad)} should match ${pattern}`);
  }
  // Every problem is listed in one pass, top level and sections alike.
  try {
    validatePolicy({ denyTools: [1], servers: { a: { denyTools: [2] }, b: { denyTools: [3] } } });
    assert.fail("should throw");
  } catch (e) {
    assert.ok(e instanceof PolicyError);
    assert.equal(e.problems.length, 3);
  }
});

test("server names that shadow Object.prototype still resolve exactly", () => {
  const p = validatePolicy(parsePolicyJson(
    '{"allowTools":["read_*","write_file"],"servers":{' +
    '"__proto__":{"allowTools":["read_*"]},' +
    '"constructor":{"allowTools":["write_file"]},' +
    '"toString":{}}}'));
  assert.deepEqual(resolvePolicy(p, "__proto__").allowTools, ["read_*"]);
  assert.deepEqual(resolvePolicy(p, "constructor").allowTools, ["write_file"]);
  assert.deepEqual(resolvePolicy(p, "toString").allowTools, ["read_*", "write_file"]);
  assert.throws(() => resolvePolicy(p, "hasOwnProperty"), /unknown server/);
  assert.throws(() => resolvePolicy(p, "valueOf"), /unknown server/);
});

test("unresolved multi-server policies are refused by every library entry point", () => {
  for (const fn of [
    () => evaluateCall(MULTI, { tool: "read_file" }),
    () => isMethodAllowed(MULTI, "tools/call"),
    () => new CallLimiter(MULTI),
    () => inspectToolResult(MULTI, "read_file", { content: [] }),
    () => responseInspectionEnabled(MULTI),
  ]) {
    assert.throws(fn, (e: unknown) => e instanceof PolicyError &&
      /resolvePolicy\(policy, serverName\) first/.test(e.message));
  }
});

test("backwards compatibility: flat policies resolve and evaluate unchanged", () => {
  const flat: Policy = { allowTools: ["read_*"], denyTools: ["exec_*"] };
  assert.deepEqual(resolvePolicy(flat), flat);
  assert.equal(evaluateCall(resolvePolicy(flat), { tool: "read_file" }).decision, "allow");
  assert.deepEqual(validatePolicy({ allowTools: ["read_*"] }), { allowTools: ["read_*"] });
  // Resolving does not mutate the input, and the result is independent.
  const before = JSON.stringify(MULTI);
  const gh = resolvePolicy(MULTI, "github");
  gh.allowTools!.push("exec_*");
  gh.denyTools!.length = 0;
  assert.equal(JSON.stringify(MULTI), before);
});

test("parsePolicyJson rejects duplicate keys that JSON.parse would silently drop", () => {
  for (const [text, pattern] of [
    ['{"allowTools":["read_*"],"allowTools":["*"]}', /duplicate key "allowTools" at the top level/],
    ['{"servers":{"github":{"allowTools":["get_*"]},"github":{"allowTools":["*"]}}}',
     /duplicate key "github" at servers/],
    ['{"servers":{"github":{"denyTools":[],"denyTools":[]}}}',
     /duplicate key "denyTools" at servers\.github/],
    ['{"servers":{"github":{},"gith\\u0075b":{}}}', /duplicate key "github"/],
    ['{"limits":[{"maxCalls":1,"maxCalls":999}]}', /duplicate key "maxCalls" at limits\[0\]/],
  ] as Array<[string, RegExp]>) {
    assert.throws(() => parsePolicyJson(text),
      (e: unknown) => e instanceof PolicyError && pattern.test(e.message), text);
  }
  // Same key in different objects, and brace/quote-laden strings, are fine.
  assert.ok(parsePolicyJson(
    '{"servers":{"a":{"allowTools":["read_*"]},"b":{"allowTools":["get_*"]}},' +
    '"denyArgPatterns":["{\\"servers\\":{}}","\\\\u0022"]}'));
  assert.throws(() => parsePolicyJson("{not json"), /not valid JSON/);
  assert.deepEqual(parsePolicyJson('{"a":[1,{"b":"} ] \\""},null,true]}'),
    { a: [1, { b: '} ] "' }, null, true] });
});

test("audit entries carry the server name; legacy entries are unchanged", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-"));
  const audit = join(dir, "audit.jsonl");
  const verdict = evaluateCall({ allowTools: ["read_*"] }, { tool: "read_file", args: {} });
  auditLog(audit, { tool: "read_file", args: {} }, verdict, { server: "github" });
  auditLog(audit, { tool: "read_file", args: {} }, verdict);
  const entries = parseAuditLog(readFileSync(audit, "utf8"));
  assert.equal(entries[0].server, "github");
  assert.equal("server" in entries[1], false, "no server name given -> no field, as before");
  assert.equal(verifyAuditChain(entries), -1, "server is inside the hash chain");
  const tampered = entries.map((e) => ({ ...e }));
  tampered[0].server = "filesystem";
  assert.equal(verifyAuditChain(tampered), 0, "rewriting the server breaks the chain");
  const trace = auditToTrace(entries);
  assert.equal(trace.events[0].response.server, "github");
  assert.equal(trace.events[1].response.server, undefined);
});

test("bundled multi-server example resolves to two different policies", () => {
  const p = validatePolicy(parsePolicyJson(
    readFileSync(join(ROOT, "examples", "policy.multi-server.json"), "utf8")));
  const fs = resolvePolicy(p, "filesystem");
  const gh = resolvePolicy(p, "github");
  assert.equal(evaluateCall(fs, { tool: "write_file", args: { path: "x" } }).decision, "confirm");
  assert.equal(evaluateCall(gh, { tool: "write_file", args: { path: "x" } }).decision, "deny");
  assert.equal(evaluateCall(gh, { tool: "create_issue", args: {} }).decision, "confirm");
  assert.equal(evaluateCall(fs, { tool: "create_issue", args: {} }).decision, "deny");
  for (const policy of [fs, gh]) {
    assert.equal(evaluateCall(policy, { tool: "exec_shell" }).decision, "deny");
    assert.equal(evaluateCall(policy, { tool: "get_file_contents", args: { path: ".env" } }).decision,
      "deny", "shared .env pattern applies on both");
  }
  assert.equal(isMethodAllowed(fs, "resources/read"), true);
  assert.equal(isMethodAllowed(gh, "resources/read"), false);
});

// ------------------------------------------------------------- CLI / proxy

const runCli = (args: string[], opts: { input?: string; env?: NodeJS.ProcessEnv } = {}) =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 15000, ...opts });

let policySeq = 0;
function writePolicy(dir: string, policy: unknown): string {
  const path = join(dir, `policy-${policySeq++}.json`);
  writeFileSync(path, typeof policy === "string" ? policy : JSON.stringify(policy));
  return path;
}

test("cli check --server-name selects the section; selection errors exit 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-cli-"));
  const policy = writePolicy(dir, MULTI);
  const check = (args: string[], call: unknown) =>
    runCli(["check", policy, "-", ...args], { input: JSON.stringify(call) });

  assert.equal(check(["--server-name", "filesystem"], { tool: "read_file" }).status, 0);
  assert.equal(check(["--server-name", "filesystem"], { tool: "create_issue" }).status, 1);
  assert.equal(check(["--server-name", "github"], { tool: "create_issue" }).status, 3);
  assert.equal(check(["--server-name", "github"], { tool: "exec_shell" }).status, 1);

  const unnamed = check([], { tool: "read_file" });
  assert.equal(unnamed.status, 2);
  assert.match(unnamed.stderr, /select one with --server-name/);
  const unknown = check(["--server-name", "githb"], { tool: "read_file" });
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown server "githb"/);
  assert.equal(check(["--server-name", "github", "--server-name", "filesystem"],
    { tool: "read_file" }).status, 2, "repeated --server-name is an error");

  const flat = writePolicy(dir, { allowTools: ["read_*"] });
  const flatNamed = runCli(["check", flat, "-", "--server-name", "github"],
    { input: JSON.stringify({ tool: "read_file" }) });
  assert.equal(flatNamed.status, 2);
  assert.match(flatNamed.stderr, /defines no "servers" sections/);

  const dup = writePolicy(dir,
    '{"servers":{"github":{"allowTools":["get_*"]},"github":{"allowTools":["*"]}}}');
  const dupRes = runCli(["check", dup, "-", "--server-name", "github"],
    { input: JSON.stringify({ tool: "get_issue" }) });
  assert.equal(dupRes.status, 2);
  assert.match(dupRes.stderr, /duplicate key "github"/);

  const audit = join(dir, "audit.jsonl");
  assert.equal(check(["--server-name", "github", "--audit", audit],
    { tool: "get_issue" }).status, 0);
  assert.equal(JSON.parse(readFileSync(audit, "utf8")).server, "github");
});

interface Harness {
  send: (msg: unknown) => void;
  next: () => Promise<any>;
  serverLog: string;
  audit: string;
  close: () => Promise<number>;
}

function startProxy(policyPath: string, extraArgs: string[]): Harness {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-proxy-"));
  const serverLog = join(dir, "server.log");
  const audit = join(dir, "audit.jsonl");
  const proc: ChildProcess = spawn(process.execPath,
    [CLI, "proxy", "--policy", policyPath, "--audit", audit, ...extraArgs, "--",
     process.execPath, FAKE],
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, FAKE_SERVER_LOG: serverLog } });
  let buf = "";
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
  return {
    serverLog, audit,
    send: (msg) => proc.stdin!.write(JSON.stringify(msg) + "\n"),
    next: () => queue.length ? Promise.resolve(queue.shift())
      : new Promise((res, rej) => {
          const t = setTimeout(() => rej(new Error("timed out waiting for proxy response")), 5000);
          waiters.push((v) => { clearTimeout(t); res(v); });
        }),
    close: () => new Promise((res) => { proc.on("exit", (c) => res(c ?? -1)); proc.stdin!.end(); }),
  };
}

const rpcCall = (id: number, name: string) =>
  ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });

test("proxy enforces the selected section and tags audit entries per server", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-e2e-"));
  const policy = writePolicy(dir, MULTI);

  const gh = startProxy(policy, ["--server-name", "github"]);
  gh.send(rpcCall(1, "get_issue"));
  assert.match((await gh.next()).result.content[0].text, /called get_issue/);
  gh.send(rpcCall(2, "write_file"));
  assert.equal((await gh.next()).error.code, -32001,
    "write_file is not in the github section");
  gh.send(rpcCall(3, "exec_shell"));
  assert.equal((await gh.next()).error.code, -32001, "top-level deny still applies");
  assert.equal(await gh.close(), 0);
  const ghSeen = readFileSync(gh.serverLog, "utf8");
  assert.ok(ghSeen.includes("tools/call:get_issue"));
  assert.ok(!ghSeen.includes("write_file") && !ghSeen.includes("exec_shell"),
    "denied calls never reach the server");
  const ghAudit = readFileSync(gh.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(ghAudit.map((a: any) => a.server), ["github", "github", "github"]);
  assert.deepEqual(ghAudit.map((a: any) => a.decision), ["allow", "deny", "deny"]);

  const fs = startProxy(policy, ["--server-name", "filesystem"]);
  fs.send(rpcCall(1, "write_file"));
  assert.equal((await fs.next()).error.code, -32002,
    "same call is a confirm (not a policy deny) under the filesystem section");
  assert.equal(await fs.close(), 0);
  const fsAudit = readFileSync(fs.audit, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(fsAudit.map((a: any) => [a.server, a.decision]), [["filesystem", "confirm"]]);
});

test("proxy refuses to start on unknown/unnamed server and never spawns the server", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-refuse-"));
  const policy = writePolicy(dir, MULTI);
  for (const extra of [["--server-name", "githb"], []]) {
    const serverLog = join(dir, `server-${extra.length}.log`);
    const res = runCli(
      ["proxy", "--policy", policy, ...extra, "--", process.execPath, FAKE],
      { input: "", env: { ...process.env, FAKE_SERVER_LOG: serverLog } });
    assert.equal(res.status, 2, res.stderr);
    assert.equal(existsSync(serverLog), false, "server command must not start");
  }
});

test("proxy with a flat policy and no name writes legacy audit entries (no server field)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-legacy-"));
  const policy = writePolicy(dir, { allowTools: ["read_*"] });
  const h = startProxy(policy, []);
  h.send(rpcCall(1, "read_file"));
  assert.match((await h.next()).result.content[0].text, /called read_file/);
  assert.equal(await h.close(), 0);
  const entry = JSON.parse(readFileSync(h.audit, "utf8").trim());
  assert.equal("server" in entry, false);
});

test("runProxy library: unresolved sections refuse, flat policy + name tags audit", async () => {
  const logs: string[] = [];
  const refused = await runProxy({
    policy: MULTI, command: process.execPath, args: [FAKE],
    input: new PassThrough(), output: new PassThrough(),
    log: (m) => logs.push(m),
  });
  assert.equal(refused, 2);
  assert.match(logs.join("\n"), /select one with --server-name/);

  const dir = mkdtempSync(join(tmpdir(), "gatepost-servers-lib-"));
  const audit = join(dir, "audit.jsonl");
  const input = new PassThrough();
  const output = new PassThrough();
  output.resume();
  const done = runProxy({
    policy: MULTI, serverName: "github",
    command: process.execPath, args: [FAKE],
    input, output, auditPath: audit, log: () => {},
  });
  input.write(JSON.stringify(rpcCall(1, "get_issue")) + "\n");
  input.end();
  assert.equal(await done, 0);
  assert.equal(JSON.parse(readFileSync(audit, "utf8").trim()).server, "github");
});
