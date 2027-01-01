import {
  parseAuditLog, redactArgs, redactStringValue, verifyAuditChain,
  type AuditEntry, type ConfirmAuditDetail, type Decision,
  type ResponseFinding,
} from "./index.js";

/**
 * Audit replay / report viewer: read a gatepost audit log back and
 * summarize what the checkpoint decided — timeline, per-tool and
 * per-decision counts, deny-reason distribution, overrides, response
 * findings, and the hash-chain state.
 *
 * The viewer only ever displays fields already in the log, and it
 * re-runs redaction over them before rendering: a gatepost-written
 * log never contains raw arguments or secrets, but a hand-edited or
 * legacy log might, and a report (especially the HTML one, which is
 * made to be shared) must not become the leak. Damaged or truncated
 * lines are skipped and counted, never echoed — their content is
 * exactly what cannot be trusted.
 */

export interface SkippedAuditLine {
  /** 1-based line number in the log file. */
  line: number;
  /** Why the line was skipped. Never includes the line's content. */
  reason: "invalid JSON" | "not a gatepost audit entry";
}

export interface ParsedAuditLog {
  entries: AuditEntry[];
  skipped: SkippedAuditLine[];
}

/**
 * Lenient audit-log parse for viewing: unlike `parseAuditLog`
 * (which throws, for `audit-verify`/`audit-trace` where a damaged
 * log must not pass silently), damaged lines are collected in
 * `skipped` so a report can show everything readable and say how
 * much was not. Blank lines are ignored, not counted.
 */
export function parseAuditLogLenient(text: string): ParsedAuditLog {
  const entries: AuditEntry[] = [];
  const skipped: SkippedAuditLine[] = [];
  text.split("\n").forEach((line, i) => {
    if (!line.trim()) return;
    try {
      entries.push(...parseAuditLog(line));
    } catch (e) {
      skipped.push({
        line: i + 1,
        reason: /invalid JSON/.test((e as Error).message)
          ? "invalid JSON"
          : "not a gatepost audit entry",
      });
    }
  });
  return { entries, skipped };
}

export interface AuditReportOptions {
  /** Only entries at/after this instant (ISO 8601). Inclusive. */
  since?: string;
  /** Only entries at/before this instant (ISO 8601). Inclusive. */
  until?: string;
  /** Tool filter: exact name or single trailing `*` glob, as in policies. */
  tool?: string;
  /** Only this decision. */
  decision?: Decision;
  /** Only entries tagged with this `--server-name`. */
  server?: string;
  /** Cap the timeline at the most recent N matched entries.
   *  Statistics always cover every matched entry. */
  limit?: number;
}

export interface AuditTimelineEntry {
  ts: string;
  tool: string;
  decision: Decision;
  server?: string;
  override?: string;
  /** True when shadow mode forwarded the call anyway. */
  shadow?: boolean;
  reasons: string[];
  /** Redacted arguments as recorded (re-redacted before display). */
  args: Record<string, unknown>;
  findings?: ResponseFinding[];
  confirm?: ConfirmAuditDetail;
}

export interface AuditReport {
  /** Entries successfully parsed from the log. */
  totalEntries: number;
  /** Damaged lines skipped while parsing (content never included). */
  skippedLines: SkippedAuditLine[];
  /** Entries matching the filters; statistics cover these. */
  matchedEntries: number;
  /** Filters that were applied, echoed for the reader. */
  filters: AuditReportOptions;
  /** Earliest/latest matched timestamps (ISO), when any parse. */
  timeRange: { first?: string; last?: string };
  /** Hash-chain state over ALL parsed entries (before filtering):
   *  a filtered view must not make a broken chain look intact. */
  chain: { status: "intact" | "broken" | "unchained"; brokenAtEntry?: number };
  decisions: Record<Decision, number>;
  byTool: { tool: string; total: number; allow: number; deny: number; confirm: number }[];
  /** Present only when matched entries carry server names. */
  byServer: { server: string; total: number; allow: number; deny: number; confirm: number }[];
  /** Deny-reason distribution, most frequent first. */
  denyReasons: { reason: string; count: number }[];
  /** Override distribution (`confirm-approved`, `limit-exceeded`, …). */
  overrides: { override: string; count: number }[];
  /** Response-inspection findings by rule, summed over matched entries. */
  findings: { rule: string; count: number }[];
  /** Matched entries recorded in shadow (audit-only) mode. */
  shadowEntries: number;
  /** Matched entries in chronological order (capped by `limit`). */
  timeline: AuditTimelineEntry[];
  /** True when `limit` cut the timeline short. */
  timelineTruncated: boolean;
}

function toolMatches(pattern: string, tool: string): boolean {
  return pattern.endsWith("*")
    ? tool.startsWith(pattern.slice(0, -1))
    : tool === pattern;
}

/** Display-safe copy of an entry: re-redact everything renderable. */
function sanitize(entry: AuditEntry): AuditTimelineEntry {
  return {
    ts: entry.ts,
    tool: redactStringValue(entry.tool),
    decision: entry.decision,
    ...(entry.server ? { server: redactStringValue(entry.server) } : {}),
    ...(entry.override ? { override: redactStringValue(entry.override) } : {}),
    ...(entry.shadow || entry.dryRun ? { shadow: true } : {}),
    reasons: entry.reasons.map(redactStringValue),
    args: redactArgs(entry.args),
    ...(entry.findings?.length ? { findings: entry.findings } : {}),
    ...(entry.confirm ? { confirm: entry.confirm } : {}),
  };
}

function countBy<T extends string>(values: Iterable<T>): { key: T; count: number }[] {
  const counts = new Map<T, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || (a.key < b.key ? -1 : 1));
}

/**
 * Build a report from parsed entries. Throws on an unparseable
 * `since`/`until` or a non-positive `limit` (usage errors the CLI
 * turns into exit 2). Entries whose timestamp does not parse are
 * excluded by a time filter (they cannot be shown to be inside the
 * range) and sort last in the timeline otherwise.
 */
export function buildAuditReport(
  parsed: ParsedAuditLog,
  opts: AuditReportOptions = {},
): AuditReport {
  const sinceMs = opts.since === undefined ? undefined : Date.parse(opts.since);
  const untilMs = opts.until === undefined ? undefined : Date.parse(opts.until);
  if (sinceMs !== undefined && Number.isNaN(sinceMs))
    throw new Error(`--since is not a valid ISO 8601 timestamp: "${opts.since}"`);
  if (untilMs !== undefined && Number.isNaN(untilMs))
    throw new Error(`--until is not a valid ISO 8601 timestamp: "${opts.until}"`);
  if (sinceMs !== undefined && untilMs !== undefined && sinceMs > untilMs)
    throw new Error("--since is after --until (empty time range)");
  if (opts.limit !== undefined && (!Number.isInteger(opts.limit) || opts.limit <= 0))
    throw new Error(`--limit must be a positive integer, got ${opts.limit}`);

  const matched = parsed.entries.filter((e) => {
    if (opts.tool !== undefined && !toolMatches(opts.tool, e.tool)) return false;
    if (opts.decision !== undefined && e.decision !== opts.decision) return false;
    if (opts.server !== undefined && e.server !== opts.server) return false;
    if (sinceMs !== undefined || untilMs !== undefined) {
      const t = Date.parse(e.ts);
      if (Number.isNaN(t)) return false;
      if (sinceMs !== undefined && t < sinceMs) return false;
      if (untilMs !== undefined && t > untilMs) return false;
    }
    return true;
  });

  // Chronological replay; unparseable timestamps last, original
  // order preserved within equal timestamps (stable sort).
  const chronological = [...matched].sort((a, b) => {
    const ta = Date.parse(a.ts), tb = Date.parse(b.ts);
    if (Number.isNaN(ta) && Number.isNaN(tb)) return 0;
    if (Number.isNaN(ta)) return 1;
    if (Number.isNaN(tb)) return -1;
    return ta - tb;
  });

  const decisions: Record<Decision, number> = { allow: 0, deny: 0, confirm: 0 };
  const toolStats = new Map<string, AuditReport["byTool"][number]>();
  const serverStats = new Map<string, AuditReport["byServer"][number]>();
  const findingCounts = new Map<string, number>();
  let shadowEntries = 0;
  for (const e of matched) {
    decisions[e.decision]++;
    const tool = redactStringValue(e.tool);
    const t = toolStats.get(tool) ??
      { tool, total: 0, allow: 0, deny: 0, confirm: 0 };
    t.total++; t[e.decision]++;
    toolStats.set(tool, t);
    if (e.server) {
      const server = redactStringValue(e.server);
      const s = serverStats.get(server) ??
        { server, total: 0, allow: 0, deny: 0, confirm: 0 };
      s.total++; s[e.decision]++;
      serverStats.set(server, s);
    }
    for (const f of e.findings ?? [])
      findingCounts.set(f.rule, (findingCounts.get(f.rule) ?? 0) + f.count);
    if (e.shadow || e.dryRun) shadowEntries++;
  }
  const byCountThenName = <T extends { total: number }>(a: T, b: T, name: (x: T) => string) =>
    b.total - a.total || (name(a) < name(b) ? -1 : 1);

  const chained = parsed.entries.some((e) => e.entryHash);
  const broken = chained ? verifyAuditChain(parsed.entries) : -1;

  const timelineAll = chronological.map(sanitize);
  const timeline = opts.limit === undefined
    ? timelineAll
    : timelineAll.slice(-opts.limit);

  const stamps = chronological
    .map((e) => e.ts)
    .filter((ts) => !Number.isNaN(Date.parse(ts)));

  return {
    totalEntries: parsed.entries.length,
    skippedLines: parsed.skipped,
    matchedEntries: matched.length,
    filters: { ...opts },
    timeRange: stamps.length
      ? { first: stamps[0], last: stamps[stamps.length - 1] }
      : {},
    chain: !chained
      ? { status: "unchained" }
      : broken === -1
        ? { status: "intact" }
        : { status: "broken", brokenAtEntry: broken + 1 },
    decisions,
    byTool: [...toolStats.values()].sort((a, b) => byCountThenName(a, b, (x) => x.tool)),
    byServer: [...serverStats.values()].sort((a, b) => byCountThenName(a, b, (x) => x.server)),
    denyReasons: countBy(matched
      .filter((e) => e.decision === "deny")
      .flatMap((e) => e.reasons.map(redactStringValue)))
      .map(({ key, count }) => ({ reason: key, count })),
    overrides: countBy(matched
      .map((e) => e.override)
      .filter((o): o is string => o !== undefined)
      .map(redactStringValue))
      .map(({ key, count }) => ({ override: key, count })),
    findings: [...findingCounts.entries()]
      .map(([rule, count]) => ({ rule, count }))
      .sort((a, b) => b.count - a.count || (a.rule < b.rule ? -1 : 1)),
    shadowEntries,
    timeline,
    timelineTruncated: timeline.length < timelineAll.length,
  };
}

// ------------------------------------------------------------- text view

const MAX_TIMELINE_ARGS_CHARS = 160;

function pct(part: number, total: number): string {
  return total === 0 ? "0%" : `${Math.round((part / total) * 100)}%`;
}

function compactArgs(args: Record<string, unknown>): string {
  const json = JSON.stringify(args);
  return json.length > MAX_TIMELINE_ARGS_CHARS
    ? `${json.slice(0, MAX_TIMELINE_ARGS_CHARS)}…`
    : json;
}

/** Human-readable replay: summary first, then the decision timeline. */
export function formatAuditReport(report: AuditReport): string {
  const lines: string[] = ["mcp-gatepost audit report", ""];
  const skipped = report.skippedLines.length;
  lines.push(
    `Entries: ${report.totalEntries} parsed, ${report.matchedEntries} matched` +
    (skipped
      ? `, ${skipped} damaged line${skipped === 1 ? "" : "s"} skipped ` +
        `(line${skipped === 1 ? "" : "s"} ${report.skippedLines.map((s) => s.line).join(", ")})`
      : ""));
  const f = report.filters;
  const filterDesc = [
    f.since && `since ${f.since}`, f.until && `until ${f.until}`,
    f.tool && `tool ${f.tool}`, f.decision && `decision ${f.decision}`,
    f.server && `server ${f.server}`,
  ].filter(Boolean).join(", ");
  if (filterDesc) lines.push(`Filters: ${filterDesc}`);
  if (report.timeRange.first)
    lines.push(`Time range: ${report.timeRange.first} .. ${report.timeRange.last}`);
  lines.push(`Hash chain: ${
    report.chain.status === "intact" ? "intact"
    : report.chain.status === "broken"
      ? `BROKEN at entry ${report.chain.brokenAtEntry} (edited, reordered, or truncated log?)`
      : "none (pre-chain log)"}`);
  if (report.shadowEntries)
    lines.push(`Shadow mode: ${report.shadowEntries} of the matched entries were audit-only (forwarded anyway)`);

  const d = report.decisions, m = report.matchedEntries;
  lines.push("", `Decisions: allow ${d.allow} (${pct(d.allow, m)}) · ` +
    `deny ${d.deny} (${pct(d.deny, m)}) · confirm ${d.confirm} (${pct(d.confirm, m)})`);

  if (report.byTool.length) {
    lines.push("", "By tool:");
    const width = Math.max(...report.byTool.map((t) => t.tool.length));
    for (const t of report.byTool)
      lines.push(`  ${t.tool.padEnd(width)}  ${t.total}  ` +
        `(allow ${t.allow}, deny ${t.deny}, confirm ${t.confirm})`);
  }
  if (report.byServer.length) {
    lines.push("", "By server:");
    const width = Math.max(...report.byServer.map((s) => s.server.length));
    for (const s of report.byServer)
      lines.push(`  ${s.server.padEnd(width)}  ${s.total}  ` +
        `(allow ${s.allow}, deny ${s.deny}, confirm ${s.confirm})`);
  }
  if (report.denyReasons.length) {
    lines.push("", "Deny reasons:");
    for (const r of report.denyReasons) lines.push(`  ${r.count}× ${r.reason}`);
  }
  if (report.overrides.length) {
    lines.push("", "Overrides:");
    for (const o of report.overrides) lines.push(`  ${o.count}× ${o.override}`);
  }
  if (report.findings.length) {
    lines.push("", "Response-inspection findings (rule × matches):");
    for (const x of report.findings) lines.push(`  ${x.count}× ${x.rule}`);
  }

  lines.push("", `Timeline (${report.timeline.length} of ${m} matched` +
    `${report.timelineTruncated ? ", most recent shown" : ""}):`);
  if (!report.timeline.length) lines.push("  (no entries)");
  for (const e of report.timeline) {
    const tags = [
      e.server && `server=${e.server}`,
      e.override,
      e.shadow && "shadow",
      e.findings?.map((x) => `${x.rule}×${x.count}`).join(","),
    ].filter(Boolean).join(" ");
    lines.push(`  ${e.ts || "(no timestamp)"}  ${e.decision.toUpperCase().padEnd(7)} ` +
      `${e.tool} ${compactArgs(e.args)}` +
      (tags ? `  [${tags}]` : "") +
      (e.reasons.length ? ` — ${e.reasons.join("; ")}` : ""));
  }
  return lines.join("\n") + "\n";
}

// ------------------------------------------------------------- HTML view

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]!));
}

/**
 * Self-contained static HTML report: inline CSS only, no scripts,
 * no external resources — safe to open from disk or attach to an
 * issue. Every interpolated value is HTML-escaped (tool names and
 * reasons come from the log, i.e. from whoever wrote it) and was
 * already re-redacted by `buildAuditReport`.
 */
export function renderAuditReportHtml(report: AuditReport): string {
  const d = report.decisions, m = report.matchedEntries;
  const esc = escapeHtml;
  const statRows = (rows: { name: string; total: number; allow: number; deny: number; confirm: number }[]) =>
    rows.map((r) => `<tr><td>${esc(r.name)}</td><td>${r.total}</td>` +
      `<td>${r.allow}</td><td>${r.deny}</td><td>${r.confirm}</td></tr>`).join("\n");
  const countRows = (rows: { label: string; count: number }[]) =>
    rows.map((r) => `<tr><td>${esc(r.label)}</td><td>${r.count}</td></tr>`).join("\n");
  const section = (title: string, body: string) =>
    body ? `<h2>${esc(title)}</h2>\n${body}\n` : "";
  const table = (head: string[], rows: string) => rows
    ? `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead>` +
      `<tbody>\n${rows}\n</tbody></table>`
    : "";

  const skipped = report.skippedLines.length;
  const chainText = report.chain.status === "intact" ? "intact"
    : report.chain.status === "broken"
      ? `BROKEN at entry ${report.chain.brokenAtEntry}`
      : "none (pre-chain log)";

  const timelineRows = report.timeline.map((e) => {
    const tags = [
      e.server && `server=${e.server}`, e.override, e.shadow && "shadow",
      e.findings?.map((x) => `${x.rule}×${x.count}`).join(", "),
    ].filter(Boolean).join(" · ");
    return `<tr><td>${esc(e.ts || "(no timestamp)")}</td>` +
      `<td class="decision ${e.decision}">${e.decision}</td>` +
      `<td>${esc(e.tool)}</td>` +
      `<td><code>${esc(JSON.stringify(e.args))}</code></td>` +
      `<td>${esc(e.reasons.join("; "))}${tags ? `<br><span class="tags">${esc(tags)}</span>` : ""}</td></tr>`;
  }).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>mcp-gatepost audit report</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 72rem; padding: 0 1rem; color: #1a1a1a; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; }
th, td { border: 1px solid #ccc; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #f2f2f2; }
code { word-break: break-all; }
.decision { font-weight: 600; }
.decision.allow { color: #137333; } .decision.deny { color: #b3261e; } .decision.confirm { color: #b06000; }
.tags { color: #555; font-size: .85em; }
.summary { line-height: 1.6; }
</style>
</head>
<body>
<h1>mcp-gatepost audit report</h1>
<p class="summary">
Entries: ${report.totalEntries} parsed, ${m} matched${skipped
    ? `, ${skipped} damaged line${skipped === 1 ? "" : "s"} skipped (line${skipped === 1 ? "" : "s"} ${report.skippedLines.map((s) => s.line).join(", ")})`
    : ""}<br>
${report.timeRange.first ? `Time range: ${esc(report.timeRange.first)} .. ${esc(report.timeRange.last ?? "")}<br>\n` : ""}Hash chain: ${esc(chainText)}<br>
Decisions: allow ${d.allow} (${pct(d.allow, m)}) · deny ${d.deny} (${pct(d.deny, m)}) · confirm ${d.confirm} (${pct(d.confirm, m)})${report.shadowEntries
    ? `<br>\nShadow mode: ${report.shadowEntries} of the matched entries were audit-only (forwarded anyway)`
    : ""}
</p>
${section("By tool", table(["Tool", "Total", "Allow", "Deny", "Confirm"],
  statRows(report.byTool.map((t) => ({ name: t.tool, ...t })))))}${section("By server", table(["Server", "Total", "Allow", "Deny", "Confirm"],
  statRows(report.byServer.map((s) => ({ name: s.server, ...s })))))}${section("Deny reasons", table(["Reason", "Count"],
  countRows(report.denyReasons.map((r) => ({ label: r.reason, count: r.count })))))}${section("Overrides", table(["Override", "Count"],
  countRows(report.overrides.map((o) => ({ label: o.override, count: o.count })))))}${section("Response-inspection findings", table(["Rule", "Matches"],
  countRows(report.findings.map((x) => ({ label: x.rule, count: x.count })))))}<h2>Timeline (${report.timeline.length} of ${m} matched${report.timelineTruncated ? ", most recent shown" : ""})</h2>
${report.timeline.length
    ? table(["Time", "Decision", "Tool", "Args (redacted)", "Reasons"], timelineRows)
    : "<p>(no entries)</p>"}
</body>
</html>
`;
}
