import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { auditLog } from "../src/index.js";
import {
  buildAuditReport, formatAuditReport, parseAuditLogLenient,
  renderAuditReportHtml,
} from "../src/report.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(ROOT, "dist", "src", "cli.js");
const run = (args: string[], opts: { input?: string } = {}) =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...opts });

const entry = (over: Record<string, unknown>) => JSON.stringify({
  ts: "2027-01-01T10:00:00.000Z", tool: "read_file", decision: "allow",
  reasons: ["allowed by policy"], args: { path: "src/a.ts" }, ...over,
});

/** Mixed decisions/servers/overrides/findings + damaged lines. */
const FIXTURE = [
  entry({}),
  entry({ ts: "2027-01-01T10:01:00.000Z", server: "filesystem" }),
  entry({
    ts: "2027-01-01T10:02:00.000Z", tool: "exec_shell", decision: "deny",
    reasons: ['tool "exec_shell" is on the deny list'], args: { cmd: "ls" },
    server: "filesystem",
  }),
  entry({
    ts: "2027-01-01T10:03:00.000Z", tool: "read_file", decision: "deny",
    reasons: ["argument matches denied pattern /\\.env/i"], args: { path: ".env" },
  }),
  entry({
    ts: "2027-01-01T10:04:00.000Z", tool: "write_file", decision: "confirm",
    reasons: ['tool "write_file" requires human confirmation'],
    args: { path: "notes.md" }, override: "confirm-approved", server: "filesystem",
  }),
  entry({
    ts: "2027-01-01T10:05:00.000Z", tool: "search_code", decision: "allow",
    reasons: ["allowed by policy"], args: { query: "token" },
    override: "response-redacted",
    findings: [{ rule: "github-token", count: 2 }, { rule: "jwt", count: 1 }],
  }),
  entry({
    ts: "2027-01-01T10:06:00.000Z", tool: "exec_shell", decision: "deny",
    reasons: ['tool "exec_shell" is on the deny list'], args: { cmd: "rm" },
    shadow: true, dryRun: true,
  }),
  "", // blank line: ignored, not counted as damaged
  '{"ts":"2027-01-01T10:07:00.000Z","tool":"read_fi', // truncated write
  JSON.stringify({ hello: "world" }), // valid JSON, not an audit entry
].join("\n") + "\n";

test("report: lenient parse skips damaged lines and counts them", () => {
  const parsed = parseAuditLogLenient(FIXTURE);
  assert.equal(parsed.entries.length, 7);
  assert.deepEqual(parsed.skipped, [
    { line: 9, reason: "invalid JSON" },
    { line: 10, reason: "not a gatepost audit entry" },
  ]);
  // Empty and blank-only logs are valid, empty reports.
  assert.deepEqual(parseAuditLogLenient(""), { entries: [], skipped: [] });
  assert.deepEqual(parseAuditLogLenient("\n\n"), { entries: [], skipped: [] });
});

test("report: aggregation over mixed decisions", () => {
  const report = buildAuditReport(parseAuditLogLenient(FIXTURE));
  assert.equal(report.totalEntries, 7);
  assert.equal(report.matchedEntries, 7);
  assert.equal(report.skippedLines.length, 2);
  assert.deepEqual(report.decisions, { allow: 3, deny: 3, confirm: 1 });
  assert.equal(report.shadowEntries, 1);
  assert.equal(report.chain.status, "unchained");
  assert.deepEqual(report.timeRange, {
    first: "2027-01-01T10:00:00.000Z", last: "2027-01-01T10:06:00.000Z",
  });
  // Most-called tool first; per-decision split.
  assert.deepEqual(report.byTool[0],
    { tool: "read_file", total: 3, allow: 2, deny: 1, confirm: 0 });
  assert.deepEqual(report.byServer,
    [{ server: "filesystem", total: 3, allow: 1, deny: 1, confirm: 1 }]);
  // Deny reasons: repeated reason first, confirm reasons excluded.
  assert.deepEqual(report.denyReasons, [
    { reason: 'tool "exec_shell" is on the deny list', count: 2 },
    { reason: "argument matches denied pattern /\\.env/i", count: 1 },
  ]);
  assert.deepEqual(report.overrides, [
    { override: "confirm-approved", count: 1 },
    { override: "response-redacted", count: 1 },
  ]);
  assert.deepEqual(report.findings, [
    { rule: "github-token", count: 2 }, { rule: "jwt", count: 1 },
  ]);
  // Timeline is chronological.
  assert.deepEqual(report.timeline.map((e) => e.ts),
    [...report.timeline.map((e) => e.ts)].sort());
  assert.equal(report.timelineTruncated, false);
});

test("report: time/tool/decision/server filters and limit", () => {
  const parsed = parseAuditLogLenient(FIXTURE);
  const windowed = buildAuditReport(parsed, {
    since: "2027-01-01T10:02:00.000Z", until: "2027-01-01T10:04:00.000Z",
  });
  assert.equal(windowed.matchedEntries, 3); // both bounds inclusive
  assert.deepEqual(windowed.decisions, { allow: 0, deny: 2, confirm: 1 });

  assert.equal(buildAuditReport(parsed, { tool: "read_*" }).matchedEntries, 3);
  assert.equal(buildAuditReport(parsed, { tool: "exec_shell" }).matchedEntries, 2);
  assert.equal(buildAuditReport(parsed, { decision: "deny" }).matchedEntries, 3);
  assert.equal(buildAuditReport(parsed, { server: "filesystem" }).matchedEntries, 3);
  assert.equal(buildAuditReport(parsed, { server: "github" }).matchedEntries, 0);

  // Limit caps the timeline (most recent), never the statistics.
  const limited = buildAuditReport(parsed, { limit: 2 });
  assert.equal(limited.matchedEntries, 7);
  assert.equal(limited.timeline.length, 2);
  assert.equal(limited.timelineTruncated, true);
  assert.equal(limited.timeline[1].ts, "2027-01-01T10:06:00.000Z");

  // Bad filter values are usage errors, not empty reports.
  assert.throws(() => buildAuditReport(parsed, { since: "yesterday-ish" }),
    /--since is not a valid ISO 8601/);
  assert.throws(() => buildAuditReport(parsed, {
    since: "2027-01-02T00:00:00Z", until: "2027-01-01T00:00:00Z",
  }), /--since is after --until/);
  assert.throws(() => buildAuditReport(parsed, { limit: 0 }), /--limit/);
});

test("report: entries without parseable timestamps", () => {
  const parsed = parseAuditLogLenient([
    entry({ ts: "not-a-date" }),
    entry({ ts: "2027-01-01T10:00:00.000Z" }),
  ].join("\n"));
  const all = buildAuditReport(parsed);
  assert.equal(all.timeline[1].ts, "not-a-date"); // sorts last
  assert.deepEqual(all.timeRange, {
    first: "2027-01-01T10:00:00.000Z", last: "2027-01-01T10:00:00.000Z",
  });
  // A time filter cannot prove the undated entry is in range: excluded.
  assert.equal(buildAuditReport(parsed,
    { since: "2027-01-01T00:00:00Z" }).matchedEntries, 1);
});

test("report: hash chain state is reported over the whole log", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-report-"));
  const path = join(dir, "audit.jsonl");
  const verdict = { decision: "allow" as const, reasons: ["allowed by policy"], redactedArgs: {} };
  auditLog(path, { tool: "read_file", args: {} }, verdict);
  auditLog(path, { tool: "read_file", args: {} }, verdict);
  const intact = buildAuditReport(parseAuditLogLenient(readFileSync(path, "utf8")));
  assert.deepEqual(intact.chain, { status: "intact" });

  // Edit the first entry: chain breaks, and a filter that hides the
  // edited entry must not make the report claim the chain is intact.
  const lines = readFileSync(path, "utf8").trim().split("\n");
  const first = JSON.parse(lines[0]);
  first.tool = "write_file";
  writeFileSync(path, [JSON.stringify(first), lines[1]].join("\n") + "\n");
  const broken = buildAuditReport(parseAuditLogLenient(readFileSync(path, "utf8")),
    { tool: "read_file" });
  assert.deepEqual(broken.chain, { status: "broken", brokenAtEntry: 1 });
});

test("report: display re-redacts args/reasons from an untrusted log", () => {
  // A hand-edited/legacy log carrying raw secrets: the viewer must
  // not echo them into text, JSON, or HTML.
  const secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
  const parsed = parseAuditLogLenient(entry({
    tool: "send_message", decision: "deny",
    reasons: [`blocked credential ${secret}`],
    args: { apiKey: "hunter2-hunter2", note: `key is ${secret}` },
  }));
  const report = buildAuditReport(parsed);
  for (const rendered of [
    formatAuditReport(report), JSON.stringify(report), renderAuditReportHtml(report),
  ]) {
    assert.ok(!rendered.includes(secret), "secret shape must not survive");
    assert.ok(!rendered.includes("hunter2-hunter2"), "sensitive key must not survive");
  }
});

test("report: text and HTML rendering", () => {
  const report = buildAuditReport(parseAuditLogLenient(FIXTURE));
  const text = formatAuditReport(report);
  assert.match(text, /Entries: 7 parsed, 7 matched, 2 damaged lines skipped \(lines 9, 10\)/);
  assert.match(text, /Decisions: allow 3 \(43%\) · deny 3 \(43%\) · confirm 1 \(14%\)/);
  assert.match(text, /By tool:/);
  assert.match(text, /2× tool "exec_shell" is on the deny list/);
  assert.match(text, /Timeline \(7 of 7 matched\):/);
  assert.match(text, /CONFIRM write_file/);
  assert.ok(!text.includes("read_fi\""), "damaged line content is never echoed");

  const html = renderAuditReportHtml(report);
  assert.match(html, /^<!DOCTYPE html>/);
  assert.match(html, /<h2>Timeline \(7 of 7 matched\)<\/h2>/);
  assert.ok(!/<script|src=|href=|@import|url\(/.test(html),
    "self-contained: no scripts or external resources");

  // Log-controlled strings are HTML-escaped, not markup.
  const evil = buildAuditReport(parseAuditLogLenient(entry({
    tool: "<script>alert(1)</script>", decision: "deny",
    reasons: ['<img src=x onerror="alert(2)">'], args: { path: "<b>x</b>" },
  })));
  const evilHtml = renderAuditReportHtml(evil);
  assert.ok(!evilHtml.includes("<script>alert(1)</script>"));
  assert.ok(!evilHtml.includes('<img src=x'));
  assert.match(evilHtml, /&lt;script&gt;/);

  // Empty log renders a zero report instead of crashing.
  const empty = buildAuditReport(parseAuditLogLenient(""));
  assert.match(formatAuditReport(empty), /Entries: 0 parsed, 0 matched/);
  assert.match(formatAuditReport(empty), /\(no entries\)/);
  assert.match(renderAuditReportHtml(empty), /\(no entries\)/);
});

test("cli audit-report: text, json, html, filters, errors", () => {
  const dir = mkdtempSync(join(tmpdir(), "gatepost-report-cli-"));
  const audit = join(dir, "audit.jsonl");
  writeFileSync(audit, FIXTURE);

  const text = run(["audit-report", audit]);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /mcp-gatepost audit report/);
  assert.match(text.stdout, /2 damaged lines skipped/);

  const json = run(["audit-report", audit, "--json", "--decision", "deny"]);
  assert.equal(json.status, 0, json.stderr);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.matchedEntries, 3);
  assert.equal(parsed.filters.decision, "deny");
  assert.equal(parsed.skippedLines.length, 2);

  const htmlPath = join(dir, "report.html");
  const html = run(["audit-report", audit, "--html", htmlPath, "--tool", "read_*"]);
  assert.equal(html.status, 0, html.stderr);
  assert.match(html.stdout, /wrote .*report\.html/);
  assert.match(readFileSync(htmlPath, "utf8"), /Timeline \(3 of 3 matched\)/);
  if (process.platform !== "win32")
    assert.equal(statSync(htmlPath).mode & 0o777, 0o600);

  // stdin, empty file, and usage errors.
  assert.equal(run(["audit-report", "-"], { input: FIXTURE }).status, 0);
  const emptyPath = join(dir, "empty.jsonl");
  writeFileSync(emptyPath, "");
  const empty = run(["audit-report", emptyPath]);
  assert.equal(empty.status, 0, empty.stderr);
  assert.match(empty.stdout, /Entries: 0 parsed, 0 matched/);
  assert.equal(run(["audit-report", join(dir, "missing.jsonl")]).status, 2);
  assert.equal(run(["audit-report", audit, "--bogus"]).status, 2);
  assert.equal(run(["audit-report", audit, "--decision", "maybe"]).status, 2);
  assert.equal(run(["audit-report", audit, "--limit", "0"]).status, 2);
  assert.equal(run(["audit-report", audit, "--limit", "two"]).status, 2);
  assert.equal(run(["audit-report", audit, "--since", "not-a-date"]).status, 2);
  assert.equal(run(["audit-report", audit, "--tool"]).status, 2);
  assert.equal(run(["audit-report"]).status, 2);
});
