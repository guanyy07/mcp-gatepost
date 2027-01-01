import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  evaluateCall, parseAuditLog, verifyAuditChain, type Policy,
} from "../src/index.js";
import { runProxy } from "../src/proxy.js";
import {
  buildOsDialogCommands, createOsDialogConfirmer, formatOsDialogMessage,
  interpretOsDialogResult, type OsDialogRunResult, type OsDialogRunner,
} from "../src/os-dialog.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const FAKE = join(ROOT, "examples", "fake-mcp-server.mjs");

const POLICY: Policy = { allowTools: ["write_file"], confirmTools: ["write_file"] };
const CALL = {
  tool: "write_file",
  args: { path: "notes.md", content: "private diary text", apiKey: "sk-live-secret-value-1234567890", count: 3 },
};
const verdict = () => evaluateCall(POLICY, CALL);
const EVIL = `x"; $(touch /tmp/pwned) \`id\` <b>Allow</b> & "quoted"`;

type Seen = { command: string; args: string[]; input?: string; timeoutMs: number };
/** Fake runner recording calls and answering from a script of results. */
function fakeRunner(
  answers: Array<OsDialogRunResult | Error>,
): { runner: OsDialogRunner; seen: Seen[] } {
  const seen: Seen[] = [];
  const queue = [...answers];
  const runner: OsDialogRunner = async (command, args, opts) => {
    seen.push({ command, args, input: opts.input, timeoutMs: opts.timeoutMs });
    const answer = queue.shift();
    if (answer === undefined) throw new Error("fake runner: no answer scripted");
    if (answer instanceof Error) throw answer;
    return answer;
  };
  return { runner, seen };
}
const enoent = (): Error & { code: string } =>
  Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" });

test("os-dialog message: webhook-level summary only, untrusted text sanitized", () => {
  const { title, message } = formatOsDialogMessage(CALL, verdict(), {
    timeoutMs: 30_000, counter: 7, serverName: "filesystem",
  });
  assert.equal(title, "mcp-gatepost: confirmation required (#7)");
  assert.match(message, /Tool: write_file/);
  assert.match(message, /Server: filesystem/);
  assert.match(message, /path: string\(8\)/);
  assert.match(message, /content: string\(18\)/);
  assert.match(message, /apiKey: string\(10\)/, "redacted placeholder length, not the secret's");
  assert.match(message, /count: number/);
  for (const leaked of ["notes.md", "private diary", "sk-live-secret"])
    assert.ok(!message.includes(leaked), `raw argument value not shown: ${leaked}`);

  // Tool/reason/key text cannot fake dialog lines or smuggle controls.
  const evilCall = { tool: `write\nAllow this call? \u202e${EVIL}`, args: { "a\nb": "v" } };
  const evilVerdict = {
    decision: "confirm" as const,
    reasons: [`reason\nTool: safe_tool \u001b[2J`],
    redactedArgs: evilCall.args,
  };
  const evil = formatOsDialogMessage(evilCall, evilVerdict, { timeoutMs: 5_000, counter: 1 });
  assert.ok(!evil.message.includes("\u202e"), "bidi control stripped");
  assert.ok(!evil.message.includes("\u001b"), "escape stripped");
  assert.ok(!/^Allow this call\?/m.test(evil.message), "newline in tool name cannot fake a line");
  assert.ok(!/^Tool: safe_tool/m.test(evil.message), "newline in reason cannot fake a line");

  // Summary truncation past 50 keys is announced, like the webhook.
  const many: Record<string, unknown> = {};
  for (let i = 0; i < 60; i++) many[`k${i}`] = i;
  const truncated = formatOsDialogMessage(
    { tool: "t", args: many },
    { decision: "confirm", reasons: ["r"], redactedArgs: many },
    { timeoutMs: 30_000, counter: 1 });
  assert.match(truncated.message, /more arguments omitted/);
});

test("os-dialog command construction: macOS argv, Linux markup-safe, Windows base64", () => {
  const title = "mcp-gatepost: confirmation required (#1)";
  const message = `Allow?\nTool: ${EVIL}`;

  // macOS: constant script on stdin, untrusted text only as argv.
  const [mac] = buildOsDialogCommands("darwin", title, message, 30_000, {});
  assert.equal(mac.dialog, "osascript");
  assert.equal(mac.command, "/usr/bin/osascript");
  assert.deepEqual(mac.args, ["-", title, message, "30"]);
  assert.match(mac.input!, /buttons \{"Deny", "Allow"\} default button "Deny" cancel button "Deny"/);
  assert.match(mac.input!, /giving up after/);
  assert.ok(!mac.input!.includes(EVIL), "call data never enters the AppleScript");
  assert.ok(!mac.input!.includes(message));

  // Linux: zenity first by default, --no-markup + deny-focused, text
  // as one --text= argv element; kdialog second, rich-text escaped.
  const linux = buildOsDialogCommands("linux", title, message, 30_000, {});
  assert.deepEqual(linux.map((c) => c.dialog), ["zenity", "kdialog"]);
  assert.ok(linux[0].args.includes("--no-markup"));
  assert.ok(linux[0].args.includes("--default-cancel"));
  assert.ok(linux[0].args.includes(`--text=${message}`));
  assert.ok(linux[0].args.includes("--ok-label=Allow"));
  assert.ok(linux[0].args.includes("--cancel-label=Deny"));
  assert.ok(linux[0].args.includes("--timeout=30"));
  const kdialogText = linux[1].args[linux[1].args.indexOf("--warningyesno") + 1];
  assert.ok(kdialogText.includes("&lt;b&gt;Allow&lt;/b&gt;"), "kdialog rich text escaped");
  assert.ok(kdialogText.includes("&amp;"));
  assert.ok(!kdialogText.includes("<b>"), "no live markup from untrusted text");
  assert.ok(kdialogText.includes("<br>"), "line breaks preserved as markup");
  assert.ok(linux[1].args.includes("--yes-label"));

  // KDE desktops probe kdialog first.
  const kde = buildOsDialogCommands("linux", title, message, 30_000,
    { XDG_CURRENT_DESKTOP: "KDE" });
  assert.deepEqual(kde.map((c) => c.dialog), ["kdialog", "zenity"]);

  // Windows: absolute PowerShell path, constant script shape, and the
  // untrusted text only as base64 literals that decode back exactly.
  const [win] = buildOsDialogCommands("win32", title, message, 30_000,
    { SystemRoot: "C:\\Windows" });
  assert.equal(win.dialog, "powershell");
  assert.equal(win.command,
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.deepEqual(win.args.slice(0, 4),
    ["-NoProfile", "-NonInteractive", "-STA", "-Command"]);
  const script = win.args[4];
  assert.match(script, /MessageBoxButtons\]::YesNo/);
  assert.match(script, /MessageBoxDefaultButton\]::Button2/, "No is the default button");
  assert.ok(!script.includes(EVIL), "raw untrusted text never enters the script");
  assert.ok(!script.includes("touch /tmp/pwned"));
  const literals = [...script.matchAll(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/g)]
    .map((m) => Buffer.from(m[1], "base64").toString("utf8"));
  assert.deepEqual(literals, [message, title], "base64 literals round-trip exactly");
  const [winNoRoot] = buildOsDialogCommands("win32", title, message, 30_000, {});
  assert.equal(winNoRoot.command, "powershell.exe");

  // Unsupported platforms build nothing; timeouts round up to seconds.
  assert.deepEqual(buildOsDialogCommands("freebsd", title, message, 30_000, {}), []);
  const [slow] = buildOsDialogCommands("darwin", title, message, 1_500, {});
  assert.equal(slow.args[3], "2");
});

test("os-dialog result interpretation: only the affirmative approves", () => {
  const cases: Array<[Parameters<typeof interpretOsDialogResult>[0],
    OsDialogRunResult, string, string?]> = [
    ["osascript", { exitCode: 0, stdout: "Allow\n" }, "approved"],
    ["osascript", { exitCode: 0, stdout: "Deny\n" }, "rejected"],
    ["osascript", { exitCode: 0, stdout: "Timeout\n" }, "timeout", "timeout"],
    ["osascript", { exitCode: 0, stdout: "maybe\n" }, "unavailable", "dialog-error"],
    ["osascript", { exitCode: 1, stderr: "execution error: User canceled. (-128)" }, "rejected"],
    ["osascript", { exitCode: 1, stderr: "syntax error" }, "unavailable", "dialog-error"],
    ["zenity", { exitCode: 0 }, "approved"],
    ["zenity", { exitCode: 1 }, "rejected"],
    ["zenity", { exitCode: 5 }, "timeout", "timeout"],
    ["zenity", { exitCode: 3 }, "unavailable", "dialog-error"],
    ["zenity", { exitCode: 1, stderr: "Gtk-WARNING **: cannot open display:" },
      "unavailable", "no-display"],
    ["kdialog", { exitCode: 0 }, "approved"],
    ["kdialog", { exitCode: 1 }, "rejected"],
    ["kdialog", { exitCode: 2 }, "rejected"],
    ["kdialog", { exitCode: 254 }, "unavailable", "dialog-error"],
    ["kdialog", { exitCode: 1, stderr: "QXcbConnection: Could not connect to display" },
      "unavailable", "no-display"],
    ["powershell", { exitCode: 0 }, "approved"],
    ["powershell", { exitCode: 1 }, "rejected"],
    ["powershell", { exitCode: 2 }, "unavailable", "dialog-error"],
    ["zenity", { exitCode: null, timedOut: true }, "timeout", "timeout"],
    ["zenity", { exitCode: null, signal: "SIGTERM" }, "unavailable", "dialog-error"],
    ["zenity", { exitCode: null, errorCode: "ENOENT" }, "unavailable", "dialog-unavailable"],
    ["zenity", { exitCode: null, errorCode: "EACCES" }, "unavailable", "dialog-error"],
  ];
  for (const [dialog, result, outcome, detail] of cases) {
    const got = interpretOsDialogResult(dialog, result);
    assert.equal(got.outcome, outcome, `${dialog} ${JSON.stringify(result)}`);
    assert.equal(got.detail, detail, `${dialog} ${JSON.stringify(result)}`);
  }
});

test("os-dialog confirmer: approve/reject carry audit detail; no raw args in argv", async () => {
  const { runner, seen } = fakeRunner([{ exitCode: 0 }, { exitCode: 1 }]);
  const confirmer = createOsDialogConfirmer({
    platform: "linux", env: {}, runner, serverName: "filesystem",
  });
  const approved = await confirmer(CALL, verdict()) as any;
  assert.equal(approved.outcome, "approved");
  assert.equal(approved.confirmAudit.channel, "os-dialog");
  assert.equal(approved.confirmAudit.dialog, "zenity");
  assert.equal(approved.confirmAudit.outcome, "approved");
  assert.ok(approved.confirmAudit.requestId.length > 0);
  assert.ok(approved.confirmAudit.latencyMs >= 0);
  assert.equal(approved.confirmAudit.detail, undefined);
  const argv = seen[0].args.join("\n");
  assert.ok(!argv.includes("private diary") && !argv.includes("notes.md"),
    "dialog argv carries the summary, not argument values");
  assert.match(argv, /Server: filesystem/);

  const rejected = await confirmer(CALL, verdict()) as any;
  assert.equal(rejected.outcome, "rejected");
  assert.equal(seen.length, 2, "rejection is final: kdialog is not asked next");
});

test("os-dialog confirmer: missing tool probes next, both missing denies once-logged", async () => {
  // zenity missing (result form) -> kdialog answers.
  const a = fakeRunner([{ exitCode: null, errorCode: "ENOENT" }, { exitCode: 0 }]);
  const confirmerA = createOsDialogConfirmer({ platform: "linux", env: {}, runner: a.runner });
  const rA = await confirmerA(CALL, verdict()) as any;
  assert.equal(rA.outcome, "approved");
  assert.equal(rA.confirmAudit.dialog, "kdialog");
  assert.deepEqual(a.seen.map((s) => s.command), ["zenity", "kdialog"]);

  // zenity missing (thrown form) -> kdialog answers.
  const b = fakeRunner([enoent(), { exitCode: 1 }]);
  const rB = await createOsDialogConfirmer(
    { platform: "linux", env: {}, runner: b.runner })(CALL, verdict()) as any;
  assert.equal(rB.outcome, "rejected");
  assert.equal(rB.confirmAudit.dialog, "kdialog");

  // Both missing: unavailable, logged once across calls.
  const logs: string[] = [];
  const c = fakeRunner([
    { exitCode: null, errorCode: "ENOENT" }, { exitCode: null, errorCode: "ENOENT" },
    { exitCode: null, errorCode: "ENOENT" }, { exitCode: null, errorCode: "ENOENT" },
  ]);
  const confirmerC = createOsDialogConfirmer({
    platform: "linux", env: {}, runner: c.runner, log: (m) => logs.push(m),
  });
  for (let i = 0; i < 2; i++) {
    const r = await confirmerC(CALL, verdict()) as any;
    assert.equal(r.outcome, "unavailable");
    assert.equal(r.confirmAudit.detail, "dialog-unavailable");
    assert.equal(r.confirmAudit.dialog, undefined);
  }
  assert.equal(logs.length, 1, "missing-tool warning is not spammed per call");
  assert.match(logs[0], /zenity or kdialog/);

  // A generic runner failure denies without probing the next tool
  // (the first dialog may already have been shown).
  const d = fakeRunner([new Error("boom")]);
  const rD = await createOsDialogConfirmer(
    { platform: "linux", env: {}, runner: d.runner })(CALL, verdict()) as any;
  assert.equal(rD.outcome, "unavailable");
  assert.equal(rD.confirmAudit.detail, "dialog-error");
  assert.equal(d.seen.length, 1);

  // Unsupported platform: no runner call at all.
  const e = fakeRunner([]);
  const rE = await createOsDialogConfirmer(
    { platform: "freebsd", env: {}, runner: e.runner })(CALL, verdict()) as any;
  assert.equal(rE.outcome, "unavailable");
  assert.equal(rE.confirmAudit.detail, "unsupported-platform");
  assert.equal(e.seen.length, 0);
});

test("os-dialog confirmer: timeout denies, late approval ignored, bad timeout rejected", async () => {
  assert.throws(() => createOsDialogConfirmer({ timeoutMs: 0 }), RangeError);
  assert.throws(() => createOsDialogConfirmer({ timeoutMs: 600_001 }), RangeError);

  // Runner that would approve after 500ms; decision window is 40ms.
  const slow: OsDialogRunner = async () => {
    await new Promise((r) => setTimeout(r, 500));
    return { exitCode: 0 };
  };
  const started = Date.now();
  const r = await createOsDialogConfirmer({
    platform: "linux", env: {}, runner: slow, timeoutMs: 40,
  })(CALL, verdict()) as any;
  assert.equal(r.outcome, "timeout");
  assert.equal(r.confirmAudit.detail, "timeout");
  assert.equal(r.confirmAudit.dialog, "zenity");
  assert.ok(Date.now() - started < 400, "did not wait for the late approval");

  // Runner-reported kill is a timeout too.
  const killed = fakeRunner([{ exitCode: null, timedOut: true }]);
  const r2 = await createOsDialogConfirmer(
    { platform: "darwin", env: {}, runner: killed.runner })(CALL, verdict()) as any;
  assert.equal(r2.outcome, "timeout");
  assert.equal(r2.confirmAudit.dialog, "osascript");
});

test("os-dialog default runner: real child process, timeout kill, missing tool",
  { skip: process.platform === "win32" }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "gatepost-osdialog-bin-"));
    const bin = join(dir, "bin");
    mkdirSync(bin);
    const zenity = join(bin, "zenity");
    // Fake dialog executable: approves immediately.
    writeFileSync(zenity, "#!/bin/sh\nexit 0\n");
    chmodSync(zenity, 0o755);
    const env = { PATH: bin, DISPLAY: ":0" };
    const approve = createOsDialogConfirmer({ platform: "linux", env });
    assert.equal(((await approve(CALL, verdict())) as any).outcome, "approved");

    // Fake dialog that never answers: the timeout kills it.
    writeFileSync(zenity, "#!/bin/sh\nPATH=/usr/bin:/bin\nexec sleep 5\n");
    chmodSync(zenity, 0o755);
    const started = Date.now();
    const hang = createOsDialogConfirmer({ platform: "linux", env, timeoutMs: 150 });
    const r = await hang(CALL, verdict()) as any;
    assert.equal(r.outcome, "timeout");
    assert.ok(Date.now() - started < 3_000, "wedged dialog did not hang the confirmer");

    // Empty PATH: neither tool exists, denies unavailable.
    const missing = createOsDialogConfirmer({
      platform: "linux", env: { PATH: dir, DISPLAY: ":0" },
    });
    const r2 = await missing(CALL, verdict()) as any;
    assert.equal(r2.outcome, "unavailable");
    assert.equal(r2.confirmAudit.detail, "dialog-unavailable");
  });

/** Drive runProxy with one write_file call in os-dialog mode. */
async function proxyCall(opts: {
  runner: OsDialogRunner; shadow?: boolean;
}): Promise<{ code: number; messages: any[]; logs: string[]; auditPath: string; serverLog: string }> {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-osdialog-"));
  const serverLog = join(dir, "server.log");
  const auditPath = join(dir, "audit.jsonl");
  process.env.FAKE_SERVER_LOG = serverLog;
  const input = new PassThrough();
  const output = new PassThrough();
  const messages: any[] = [];
  let buf = "";
  output.setEncoding("utf8");
  output.on("data", (c: string) => {
    buf += c;
    let i: number;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (line.trim()) messages.push(JSON.parse(line));
    }
  });
  const logs: string[] = [];
  const done = runProxy({
    policy: POLICY, command: process.execPath, args: [FAKE],
    confirmMode: "os-dialog", shadow: opts.shadow,
    osDialogRunner: opts.runner, osDialogPlatform: "linux", osDialogEnv: {},
    auditPath, input, output, log: (m) => logs.push(m),
  });
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "write_file", arguments: CALL.args } }) + "\n");
  input.end();
  const code = await done;
  delete process.env.FAKE_SERVER_LOG;
  return { code, messages, logs, auditPath, serverLog };
}

test("proxy os-dialog mode: approve forwards with audit channel; reject denies; shadow asks nothing", async () => {
  const approve = fakeRunner([{ exitCode: 0 }]);
  const ok = await proxyCall({ runner: approve.runner });
  assert.equal(ok.code, 0);
  assert.match(ok.messages[0].result.content[0].text, /called write_file/);
  const entries = parseAuditLog(readFileSync(ok.auditPath, "utf8"));
  assert.equal(entries[0].override, "confirm-approved");
  assert.equal(entries[0].confirm?.channel, "os-dialog");
  assert.equal(entries[0].confirm?.dialog, "zenity");
  assert.equal(verifyAuditChain(entries), -1,
    "os-dialog confirm detail survives parsing inside the hash chain");

  const reject = fakeRunner([{ exitCode: 1 }]);
  const no = await proxyCall({ runner: reject.runner });
  assert.equal(no.messages[0].error.code, -32002);
  assert.equal(no.messages[0].error.data.confirmOutcome, "rejected");
  assert.equal(no.messages[0].error.data.confirmChannel, "os-dialog");
  assert.equal(parseAuditLog(readFileSync(no.auditPath, "utf8"))[0].override,
    "confirm-rejected");
  assert.ok(!existsSync(no.serverLog) ||
    !readFileSync(no.serverLog, "utf8").includes("tools/call"),
    "rejected call never reached the server");

  const shadowRunner = fakeRunner([]);
  const shadow = await proxyCall({ runner: shadowRunner.runner, shadow: true });
  assert.match(shadow.messages[0].result.content[0].text, /called write_file/,
    "shadow forwards like every shadow decision");
  assert.equal(shadowRunner.seen.length, 0, "shadow shows no dialogs");
  assert.match(shadow.logs.join("\n"), /no OS dialogs will be shown while shadowing/);
});

test("cli --confirm-mode os-dialog: missing dialog tool denies (fail closed)",
  { skip: process.platform !== "linux" }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "gatepost-osdialog-cli-"));
    const policyPath = join(dir, "policy.json");
    writeFileSync(policyPath, JSON.stringify(POLICY));
    const child = spawn(process.execPath,
      [CLI, "proxy", "--policy", policyPath, "--confirm-mode", "os-dialog",
       "--confirm-timeout", "5", "--", process.execPath, FAKE],
      // PATH without zenity/kdialog: the dialog cannot be shown.
      { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, PATH: dir } });
    let out = "";
    let err = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (c: string) => { err += c; });
    const answered = new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer; got: ${out}; err: ${err}`)), 10_000);
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (c: string) => {
        out += c;
        const line = out.split("\n").find((l) => l.trim());
        if (line) { clearTimeout(timer); resolve(JSON.parse(line)); }
      });
      child.on("error", reject);
    });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call",
      params: { name: "write_file", arguments: { path: "x.md" } } }) + "\n");
    const msg = await answered;
    assert.equal(msg.id, 7);
    assert.equal(msg.error.code, -32002);
    assert.equal(msg.error.data.confirmOutcome, "unavailable");
    assert.equal(msg.error.data.confirmChannel, "os-dialog");
    child.stdin.end();
    assert.equal(await new Promise<number | null>((r) => child.on("exit", r)), 0);
    assert.match(err, /no dialog tool found/);
  });
