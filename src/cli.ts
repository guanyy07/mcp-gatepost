#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import {
  auditLog, auditToTraceJsonl, ensureAuditFile, evaluateCall, fingerprintTools,
  lintPolicy, parseAuditLog, parsePolicyJson, renderLintGithubAnnotations,
  renderLintGithubErrorAnnotation, resolvePolicy, validatePolicy,
  verifyAuditChain, PolicyError, EXAMPLE_POLICY,
  type McpToolDef, type Policy, type PolicyLintResult, type ToolCall,
} from "./index.js";
import { runProxy } from "./proxy.js";
import {
  buildAuditReport, formatAuditReport, parseAuditLogLenient,
  renderAuditReportHtml, type AuditReportOptions,
} from "./report.js";

const VERSION = "1.1.0";
const HELP = `mcp-gatepost ${VERSION} — local least-privilege policy + audit proxy for MCP tool calls

Usage:
  mcp-gatepost init [path] [--force]
      Write an example policy (default: mcp-gatepost.policy.json).

  mcp-gatepost check <policy.json> <call.json | -> [--audit audit.jsonl]
                   [--server-name <name>]
      Evaluate one call: {"tool":"read_file","args":{"path":"src/a.ts"}}
      Use "-" to read the call JSON from stdin.
      Exit codes: 0 allow, 1 deny, 3 confirm, 2 usage/policy error.

  mcp-gatepost lint <policy.json> [--server-name <name>] [--json] [--strict]
                   [--format text|github]
      Statically lint a policy for legal-but-dangerous or contradictory
      settings (no allowlist, allow/confirm entries shadowed by deny,
      unreachable argConstraints/limits, drift only warned about,
      response inspection off/audit-only, ...). Read-only: no server
      is started, no network request is made. A multi-server policy
      requires --server-name and lints the merged effective policy.
      --format github prints GitHub Actions annotations instead of
      text (error -> ::error, warn -> ::warning, info -> ::notice,
      at most 10 per severity plus a summary; input errors become
      ::error) so findings land in the Actions log / PR checks UI;
      pass a repo-relative policy path to attach them to the file.
      --json and --format are mutually exclusive.
      Exit codes: 0 no findings / info only (warnings too, unless
      --strict), 1 error findings or warnings under --strict (use in
      CI), 2 usage/policy error.

  mcp-gatepost proxy --policy <policy.json> [options] -- <server command...>
      Sit between an MCP client (stdio) and a server command, enforcing
      the policy on every tools/call. Options:
        --audit <file>          append redacted audit entries (JSONL)
        --shadow                audit-only rollout: forward everything,
                                audit what would be denied/confirmed and
                                any tools/list drift (alias: --dry-run)
        --confirm-mode <mode>   deny (default) | prompt | webhook | os-dialog | allow
                                "prompt" asks a human on the controlling
                                terminal (/dev/tty); timeout or no terminal
                                denies. "webhook" POSTs to the policy's
                                confirmWebhook URL (GUI clients with no
                                terminal) and forwards only on an explicit
                                {"approved":true} response; timeout,
                                non-2xx, or a malformed response denies.
                                "os-dialog" shows a native OS dialog
                                (macOS osascript, Linux zenity/kdialog,
                                Windows PowerShell/WinForms) for GUI
                                clients; only the affirmative button
                                forwards — denial, close, timeout, a
                                missing dialog tool, or no display
                                denies. "allow" forwards without asking.
        --confirm-timeout <s>   seconds to wait for an answer (default 30;
                                overrides confirmWebhook.timeoutMs)
        --env-allow <names>     comma-separated env vars the server child
                                may inherit (repeatable). With this (or
                                --env-minimal) the child gets only a small
                                baseline (PATH/HOME/locale/temp/Windows
                                system vars) plus the named vars — parent
                                secrets are NOT inherited. Without it the
                                child inherits the full environment.
        --env-minimal           baseline-only child environment
        --server-name <name>    select this server's section from a
                                multi-server policy ("servers": {...}).
                                Required when the policy has sections;
                                unknown names refuse to start. Audit
                                entries are tagged with the name.
      Policy fields beyond the tool allowlist (see README): limits
      (call budgets), allowMethods, argConstraints, pinnedTools
      (rug-pull fingerprints), responseInspection — inspect
      tools/call output for leaked credentials (redact/block/audit,
      per-tool rules; unset = pass-through) — and confirmWebhook
      (out-of-band approval endpoint for --confirm-mode webhook).

  mcp-gatepost fingerprint <tools.json | ->
      Fingerprint a tools/list result ({"tools":[...]}, a bare array, or a
      JSON-RPC response). Prints {"hash", "tools"} — paste "tools" into the
      policy as pinnedTools (and/or "hash" as pinnedToolsListHash) so the
      proxy refuses a rug-pulled tool list — at the top level, or inside
      that server's "servers" section for a multi-server policy. Re-run
      and re-pin deliberately when a server legitimately updates its tools.
      A single page of a paginated list (carrying nextCursor) is refused:
      merge every page's "tools" first, or the pin covers only a subset.

  mcp-gatepost audit-verify <audit.jsonl | ->
      Verify the audit log hash chain. Exit 0 intact, 1 broken (prints the
      first broken line), 2 unreadable/invalid.

  mcp-gatepost audit-trace <audit.jsonl | -> [--out trace.jsonl]
      Convert an audit log to an agent-flight-recorder cassette (JSONL,
      schema v2) so it can be diffed with diffTraces/diffReport. Denied
      and unapproved-confirm calls become status:"error" events; nothing
      is dropped. Output goes to stdout unless --out is given.

  mcp-gatepost audit-report <audit.jsonl | -> [options]
      Replay an audit log as a human-readable report: decision
      timeline, per-tool/per-decision counts, deny-reason
      distribution, overrides, response findings, hash-chain state.
      Damaged/truncated lines are skipped and counted, never echoed.
      Only fields already in the log are shown, re-redacted first.
      Options:
        --since <ISO>       only entries at/after this instant
        --until <ISO>       only entries at/before this instant
        --tool <name|glob>  only this tool (trailing * glob, as in policies)
        --decision <d>      only allow | deny | confirm
        --server <name>     only entries tagged with this --server-name
        --limit <n>         timeline shows the most recent n matched
                            entries (statistics still cover all matched)
        --json              print the report as JSON instead of text
        --html <file>       also write a self-contained HTML report
                            (inline CSS, no scripts/external resources;
                            file created mode 0600)

  mcp-gatepost --help | --version
`;

function fail(message: string): never {
  process.stderr.write(`mcp-gatepost: ${message}\n`);
  process.exit(2);
}

/**
 * Load, validate and (when the policy has `servers` sections or a
 * name was given) resolve a policy file. Selection is strict: a
 * multi-server policy without --server-name, an unknown name, or a
 * name for a flat policy all refuse to start instead of silently
 * applying the shared defaults to the wrong server.
 */
function loadPolicy(
  path: string, serverName?: string,
  failWith: (message: string) => never = fail,
): Policy {
  let raw: string;
  try { raw = readFileSync(path, "utf8"); }
  catch (e) { failWith(`cannot read policy file "${path}": ${(e as Error).message}`); }
  try {
    const policy = validatePolicy(parsePolicyJson(raw!));
    return policy.servers !== undefined || serverName !== undefined
      ? resolvePolicy(policy, serverName)
      : policy;
  } catch (e) {
    if (e instanceof PolicyError) failWith(`${path}: ${e.message}`);
    throw e;
  }
}

/** Plain-text lint report (no colour, so it pipes and logs cleanly). */
function formatLintResult(result: PolicyLintResult): string {
  const { summary } = result;
  if (summary.total === 0) return "policy lint: no findings\n";
  const count = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const parts = [
    summary.error ? count(summary.error, "error") : "",
    summary.warn ? count(summary.warn, "warning") : "",
    summary.info ? `${summary.info} info` : "",
  ].filter(Boolean);
  const lines = [`policy lint: ${parts.join(", ")}`];
  for (const f of result.findings)
    lines.push(`${f.severity} [${f.code}]${f.field ? ` ${f.field}:` : ""} ${f.message}`);
  return lines.join("\n") + "\n";
}

/** flagValue, but a repeated flag is an error instead of first-wins. */
function singleFlagValue(
  args: string[], flag: string,
  failWith: (message: string) => never = fail,
): string | undefined {
  if (args.filter((a) => a === flag).length > 1)
    failWith(`${flag} may be given only once`);
  return flagValue(args, flag, failWith);
}

function flagValue(
  args: string[], flag: string,
  failWith: (message: string) => never = fail,
): string | undefined {
  const i = args.indexOf(flag);
  if (i === -1) return undefined;
  if (!args[i + 1] || args[i + 1].startsWith("--")) failWith(`${flag} requires a value`);
  return args[i + 1];
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(HELP);
    process.exit(cmd ? 0 : 2);
  }
  if (cmd === "--version" || cmd === "-v") { console.log(VERSION); return; }

  if (cmd === "init") {
    for (const a of args.slice(1))
      if (a.startsWith("--") && a !== "--force") fail(`unknown init option "${a}" (see --help)`);
    if (args.slice(1).filter((a) => !a.startsWith("--")).length > 1)
      fail("usage: mcp-gatepost init [path] [--force]");
    const path = args.find((a, i) => i > 0 && !a.startsWith("--")) ?? "mcp-gatepost.policy.json";
    if (existsSync(path) && !args.includes("--force")) {
      fail(`"${path}" already exists (use --force to overwrite)`);
    }
    writeFileSync(path, JSON.stringify(EXAMPLE_POLICY, null, 2) + "\n");
    console.log(`wrote ${path} — edit allowTools/confirmTools for your server, then:`);
    console.log(`  mcp-gatepost proxy --policy ${path} -- <your MCP server command>`);
    return;
  }

  if (cmd === "check") {
    const [, policyPath, callPath] = args;
    if (!policyPath || !callPath) fail("usage: mcp-gatepost check <policy.json> <call.json | -> [--audit audit.jsonl] [--server-name <name>]");
    // Strict: a typo'd flag must not be silently ignored.
    for (let i = 3; i < args.length; i++) {
      if (args[i] === "--audit" || args[i] === "--server-name") { i++; continue; }
      fail(`unknown check argument "${args[i]}" (usage: check <policy.json> <call.json | -> [--audit audit.jsonl] [--server-name <name>])`);
    }
    const serverName = singleFlagValue(args, "--server-name");
    const policy = loadPolicy(policyPath, serverName);
    let rawCall: string;
    if (callPath === "-") {
      rawCall = readFileSync(0, "utf8");
    } else {
      try { rawCall = readFileSync(callPath, "utf8"); }
      catch (e) { fail(`cannot read call file "${callPath}": ${(e as Error).message}`); }
    }
    let call: ToolCall;
    try { call = JSON.parse(rawCall!) as ToolCall; }
    catch (e) { fail(`call is not valid JSON: ${(e as Error).message}`); }
    if (!call! || typeof call!.tool !== "string" || call!.tool === "") {
      fail('call must look like {"tool":"read_file","args":{...}}');
    }
    if (call!.args !== undefined &&
        (typeof call!.args !== "object" || call!.args === null || Array.isArray(call!.args))) {
      fail('call "args" must be an object, e.g. {"tool":"read_file","args":{"path":"a.ts"}}');
    }
    const verdict = evaluateCall(policy, call!);
    const auditPath = flagValue(args, "--audit");
    if (auditPath) {
      try { auditLog(auditPath, call!, verdict, serverName ? { server: serverName } : {}); }
      catch (e) { fail(`cannot write audit log "${auditPath}": ${(e as Error).message}`); }
    }
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.decision === "deny" ? 1 : verdict.decision === "confirm" ? 3 : 0);
  }

  if (cmd === "lint") {
    const usage = "usage: mcp-gatepost lint <policy.json> [--server-name <name>] " +
      "[--json] [--strict] [--format text|github]";
    const [, policyPath] = args;
    if (!policyPath || policyPath.startsWith("--")) fail(usage);
    // Resolve --format first: once github output is established,
    // every later failure is reported as a ::error annotation (still
    // exit 2) so it lands in the Actions UI, not only in raw logs.
    // A bad/conflicting --format itself fails plainly on stderr —
    // the output format is exactly what is in dispute there.
    const format = singleFlagValue(args, "--format");
    if (format !== undefined && format !== "text" && format !== "github")
      fail(`--format must be "text" or "github", got "${format}"` +
        (format === "json" ? " (use --json for JSON output)" : ""));
    if (format !== undefined && args.includes("--json"))
      fail("--json and --format are mutually exclusive (pick one output format)");
    const lintFail = (message: string): never => {
      if (format !== "github") fail(message);
      process.stdout.write(
        renderLintGithubErrorAnnotation(message, { file: policyPath }) + "\n");
      process.exit(2);
    };
    // Strict: a typo'd flag must not be silently ignored.
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--server-name" || args[i] === "--format") { i++; continue; }
      if (args[i] === "--json" || args[i] === "--strict") continue;
      lintFail(`unknown lint argument "${args[i]}" (${usage})`);
    }
    const serverName = singleFlagValue(args, "--server-name", lintFail);
    // Same loading path as check: missing file, bad JSON, duplicate
    // keys, an illegal policy, or an unselected/unknown server all
    // fail with exit 2 before any linting happens.
    const policy = loadPolicy(policyPath, serverName, lintFail);
    const result = lintPolicy(policy);
    if (args.includes("--json")) {
      console.log(JSON.stringify(result, null, 2));
    } else if (format === "github") {
      process.stdout.write(
        renderLintGithubAnnotations(result, { file: policyPath }) + "\n");
    } else {
      process.stdout.write(formatLintResult(result));
    }
    const { summary } = result;
    process.exit(summary.error > 0 || (args.includes("--strict") && summary.warn > 0) ? 1 : 0);
  }

  if (cmd === "proxy") {
    const sep = args.indexOf("--");
    if (sep === -1 || sep === args.length - 1) {
      fail("usage: mcp-gatepost proxy --policy <policy.json> [options] -- <server command...>");
    }
    const opts = args.slice(1, sep);
    const serverCmd = args.slice(sep + 1);
    const policyPath = flagValue(opts, "--policy");
    if (!policyPath) fail("proxy requires --policy <policy.json>");
    const confirmMode = flagValue(opts, "--confirm-mode") ?? "deny";
    if (confirmMode !== "deny" && confirmMode !== "allow" &&
        confirmMode !== "prompt" && confirmMode !== "webhook" &&
        confirmMode !== "os-dialog") {
      fail(`--confirm-mode must be "deny", "prompt", "webhook", "os-dialog" or "allow", got "${confirmMode}"`);
    }
    const timeoutRaw = flagValue(opts, "--confirm-timeout");
    const confirmTimeoutMs = timeoutRaw === undefined ? undefined : Number(timeoutRaw) * 1000;
    if (confirmTimeoutMs !== undefined &&
        (!Number.isFinite(confirmTimeoutMs) || confirmTimeoutMs <= 0 || confirmTimeoutMs > 600_000)) {
      fail(`--confirm-timeout must be a number of seconds in (0, 600], got "${timeoutRaw}"`);
    }
    const known = new Set(["--policy", "--audit", "--confirm-mode", "--confirm-timeout", "--dry-run", "--shadow", "--env-allow", "--env-minimal", "--server-name"]);
    for (const a of opts) {
      if (a.startsWith("--") && !known.has(a)) fail(`unknown proxy option "${a}" (see --help)`);
    }
    const envAllow: string[] = [];
    let envRestricted = opts.includes("--env-minimal");
    for (let i = 0; i < opts.length; i++) {
      if (opts[i] !== "--env-allow") continue;
      const value = opts[i + 1];
      if (!value || value.startsWith("--")) fail("--env-allow requires a value (e.g. --env-allow GITHUB_TOKEN,HOME)");
      for (const name of value.split(",").map((n) => n.trim()).filter(Boolean)) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
          fail(`--env-allow: invalid environment variable name "${name}"`);
        envAllow.push(name);
      }
      envRestricted = true;
    }
    const serverName = singleFlagValue(opts, "--server-name");
    const policy = loadPolicy(policyPath!, serverName);
    const code = await runProxy({
      policy,
      serverName,
      command: serverCmd[0],
      args: serverCmd.slice(1),
      shadow: opts.includes("--shadow") || opts.includes("--dry-run"),
      confirmMode: confirmMode as "deny" | "allow" | "prompt" | "webhook" | "os-dialog",
      confirmTimeoutMs,
      auditPath: flagValue(opts, "--audit"),
      envAllow: envRestricted ? envAllow : undefined,
    });
    process.exit(code);
  }


  if (cmd === "fingerprint") {
    const [, toolsPath] = args;
    if (!toolsPath || args.length > 2)
      fail("usage: mcp-gatepost fingerprint <tools.json | ->");
    let raw: string;
    if (toolsPath === "-") raw = readFileSync(0, "utf8");
    else {
      try { raw = readFileSync(toolsPath, "utf8"); }
      catch (e) { fail(`cannot read tools file "${toolsPath}": ${(e as Error).message}`); }
    }
    let parsed: unknown;
    try { parsed = JSON.parse(raw!); }
    catch (e) { fail(`tools file is not valid JSON: ${(e as Error).message}`); }
    const tools = Array.isArray(parsed) ? parsed
      : (parsed as { tools?: unknown })?.tools ??
        (parsed as { result?: { tools?: unknown } })?.result?.tools;
    if (!Array.isArray(tools) || tools.some((t) => !t || typeof (t as McpToolDef).name !== "string" || (t as McpToolDef).name === ""))
      fail('expected {"tools":[{"name":...}, ...]}, a bare tool array, or a JSON-RPC tools/list response');
    // A page carrying nextCursor is a subset of the server's tools:
    // pinning it would make every other page look like drift (and leave
    // the unpinned tools unreviewed). Refuse rather than fingerprint a
    // partial list silently.
    const nextCursor = Array.isArray(parsed) ? undefined
      : (parsed as { nextCursor?: unknown })?.nextCursor ??
        (parsed as { result?: { nextCursor?: unknown } })?.result?.nextCursor;
    if (nextCursor !== undefined && nextCursor !== null)
      fail("this tools/list result is one page of a paginated list (it carries " +
        "nextCursor); fingerprinting it would pin only a subset of the server's " +
        "tools. Follow the cursor to collect every page, merge the \"tools\" " +
        'arrays into one {"tools":[...]} file, and fingerprint that.');
    const seenNames = new Set<string>();
    for (const t of tools as McpToolDef[]) {
      if (seenNames.has(t.name))
        fail(`duplicate tool name "${t.name}" in the tools list; which definition ` +
          "a client would adopt is undefined, so this list cannot be pinned as-is");
      seenNames.add(t.name);
    }
    console.log(JSON.stringify(fingerprintTools(tools as McpToolDef[]), null, 2));
    return;
  }

  if (cmd === "audit-verify") {
    const [, auditPath] = args;
    if (!auditPath || args.length > 2)
      fail("usage: mcp-gatepost audit-verify <audit.jsonl | ->");
    let raw: string;
    if (auditPath === "-") raw = readFileSync(0, "utf8");
    else {
      try { raw = readFileSync(auditPath, "utf8"); }
      catch (e) { fail(`cannot read audit log "${auditPath}": ${(e as Error).message}`); }
    }
    let entries;
    try { entries = parseAuditLog(raw!); }
    catch (e) { fail((e as Error).message); }
    const broken = verifyAuditChain(entries!);
    if (broken === -1) {
      console.log(`audit chain intact (${entries!.length} entries)`);
      return;
    }
    console.error(`mcp-gatepost: audit chain broken at entry ${broken + 1} of ${entries!.length} (edited, reordered, or truncated log?)`);
    process.exit(1);
  }

  if (cmd === "audit-trace") {
    const [, auditPath] = args;
    if (!auditPath) fail("usage: mcp-gatepost audit-trace <audit.jsonl | -> [--out trace.jsonl]");
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--out") { i++; continue; }
      fail(`unknown audit-trace argument "${args[i]}" (usage: audit-trace <audit.jsonl | -> [--out trace.jsonl])`);
    }
    let raw: string;
    if (auditPath === "-") {
      raw = readFileSync(0, "utf8");
    } else {
      try { raw = readFileSync(auditPath, "utf8"); }
      catch (e) { fail(`cannot read audit log "${auditPath}": ${(e as Error).message}`); }
    }
    let jsonl: string;
    try { jsonl = auditToTraceJsonl(parseAuditLog(raw!)); }
    catch (e) { fail((e as Error).message); }
    const outPath = flagValue(args, "--out");
    if (outPath) {
      try {
        ensureAuditFile(outPath); // 0600: trace carries redacted args
        writeFileSync(outPath, jsonl!);
      } catch (e) { fail(`cannot write trace "${outPath}": ${(e as Error).message}`); }
      console.log(`wrote ${outPath}`);
    } else {
      process.stdout.write(jsonl!);
    }
    return;
  }

  if (cmd === "audit-report") {
    const [, auditPath] = args;
    const usage = "usage: mcp-gatepost audit-report <audit.jsonl | -> " +
      "[--since ISO] [--until ISO] [--tool name|glob] [--decision allow|deny|confirm] " +
      "[--server name] [--limit n] [--json] [--html report.html]";
    if (!auditPath) fail(usage);
    const valueFlags = new Set(["--since", "--until", "--tool", "--decision", "--server", "--limit", "--html"]);
    for (let i = 2; i < args.length; i++) {
      if (valueFlags.has(args[i])) { i++; continue; }
      if (args[i] === "--json") continue;
      fail(`unknown audit-report argument "${args[i]}" (${usage})`);
    }
    const decision = singleFlagValue(args, "--decision");
    if (decision !== undefined &&
        decision !== "allow" && decision !== "deny" && decision !== "confirm")
      fail(`--decision must be "allow", "deny" or "confirm", got "${decision}"`);
    const limitRaw = singleFlagValue(args, "--limit");
    const limit = limitRaw === undefined ? undefined : Number(limitRaw);
    if (limit !== undefined && (!Number.isInteger(limit) || limit <= 0))
      fail(`--limit must be a positive integer, got "${limitRaw}"`);
    const opts: AuditReportOptions = {
      since: singleFlagValue(args, "--since"),
      until: singleFlagValue(args, "--until"),
      tool: singleFlagValue(args, "--tool"),
      decision: decision as AuditReportOptions["decision"],
      server: singleFlagValue(args, "--server"),
      limit,
    };
    let raw: string;
    if (auditPath === "-") {
      raw = readFileSync(0, "utf8");
    } else {
      try { raw = readFileSync(auditPath, "utf8"); }
      catch (e) { fail(`cannot read audit log "${auditPath}": ${(e as Error).message}`); }
    }
    let report;
    try { report = buildAuditReport(parseAuditLogLenient(raw!), opts); }
    catch (e) { fail((e as Error).message); }
    const htmlPath = singleFlagValue(args, "--html");
    if (htmlPath) {
      try {
        ensureAuditFile(htmlPath); // 0600: report carries redacted args
        writeFileSync(htmlPath, renderAuditReportHtml(report!));
      } catch (e) { fail(`cannot write HTML report "${htmlPath}": ${(e as Error).message}`); }
    }
    if (args.includes("--json")) {
      console.log(JSON.stringify(report!, null, 2));
    } else if (htmlPath) {
      console.log(`wrote ${htmlPath}`);
    } else {
      process.stdout.write(formatAuditReport(report!));
    }
    return;
  }

  fail(`unknown command "${cmd}" (see --help)`);
}

main().catch((e) => fail((e as Error).message));
