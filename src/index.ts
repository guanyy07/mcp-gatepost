import { createHash } from "node:crypto";
import { closeSync, fchmodSync, openSync, writeSync } from "node:fs";

export interface Policy {
  /** If set, only these tools may run (least-privilege allowlist). Empty = deny all. */
  allowTools?: string[];
  /** Always denied, wins over everything. Supports a single trailing * glob. */
  denyTools?: string[];
  /** Require human confirmation before running. Supports a single trailing * glob. */
  confirmTools?: string[];
  /** Extra argument keys (case-insensitive substring) redacted in verdicts/audit,
   *  on top of built-in sensitive key names and secret-shaped values. */
  redactKeys?: string[];
  /** Deny calls whose string arguments (keys and values, recursively)
   *  match these regex sources (case-insensitive). */
  denyArgPatterns?: string[];
}
export interface ToolCall { tool: string; args?: Record<string, unknown>; }
export type Decision = "allow" | "deny" | "confirm";
export interface Verdict { decision: Decision; reasons: string[]; redactedArgs: Record<string, unknown>; }

export class PolicyError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`invalid policy:\n${problems.map((p) => `  - ${p}`).join("\n")}`);
    this.name = "PolicyError";
    this.problems = problems;
  }
}

const POLICY_KEYS = ["allowTools", "denyTools", "confirmTools", "redactKeys", "denyArgPatterns"] as const;
const GLOB_KEYS = new Set(["allowTools", "denyTools", "confirmTools"]);

/**
 * Validate untrusted policy JSON. Throws PolicyError listing every problem
 * (with paths like `denyTools[1]`) so users can fix the file in one pass.
 */
export function validatePolicy(input: unknown): Policy {
  const problems: string[] = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new PolicyError(["policy must be a JSON object, e.g. { \"allowTools\": [\"read_file\"] }"]);
  }
  const obj = input as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!(POLICY_KEYS as readonly string[]).includes(key)) {
      problems.push(`unknown key "${key}" (known keys: ${POLICY_KEYS.join(", ")}) — typo?`);
    }
  }
  for (const key of POLICY_KEYS) {
    const value = obj[key];
    if (value === undefined) continue;
    if (!Array.isArray(value)) {
      problems.push(`${key} must be an array of strings, got ${typeof value}`);
      continue;
    }
    value.forEach((entry, i) => {
      const at = `${key}[${i}]`;
      if (typeof entry !== "string") { problems.push(`${at} must be a string, got ${typeof entry}`); return; }
      if (entry.trim() === "") { problems.push(`${at} must not be empty`); return; }
      if (entry !== entry.trim()) problems.push(`${at} "${entry}" has leading/trailing whitespace (matching is exact)`);
      if (GLOB_KEYS.has(key)) {
        const star = entry.indexOf("*");
        if (star !== -1 && star !== entry.length - 1) {
          problems.push(`${at} "${entry}": only a single trailing "*" glob is supported (e.g. "search_*")`);
        }
      }
      if (key === "denyArgPatterns") {
        try { new RegExp(entry, "i"); }
        catch (e) { problems.push(`${at} "${entry}" is not a valid regex: ${(e as Error).message}`); }
        if (hasCatastrophicShape(entry)) {
          problems.push(
            `${at} "${entry}" has a nested-quantifier shape (e.g. (a+)+, (a|aa)+) that can ` +
            `backtrack exponentially on attacker-controlled arguments; rewrite it without ` +
            `quantifying a group that itself contains a quantifier or overlapping alternatives`,
          );
        }
      }
    });
  }
  if (problems.length) throw new PolicyError(problems);
  return obj as Policy;
}

/**
 * Heuristic catastrophic-backtracking detector for denyArgPatterns: a
 * quantified group whose body itself contains a quantifier ((a+)+,
 * ([a-z]+)*) or overlapping alternatives ((a|aa)+, (foo|foobar)+).
 * Arguments are attacker-controlled, so one such pattern can hang the
 * proxy on a 30-character string. Conservative: distinct-branch groups
 * like (foo|bar)+ and unquantified groups pass.
 */
export function hasCatastrophicShape(src: string): boolean {
  interface Frame { body: string; hasQuantifier: boolean; branches: string[]; cur: string }
  const stack: Frame[] = [{ body: "", hasQuantifier: false, branches: [], cur: "" }];
  const top = () => stack[stack.length - 1];
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { top().cur += src.slice(i, i + 2); i++; continue; }
    if (inClass) { top().cur += c; if (c === "]") inClass = false; continue; }
    if (c === "[") { inClass = true; top().cur += c; continue; }
    if (c === "(") { stack.push({ body: "", hasQuantifier: false, branches: [], cur: "" }); continue; }
    if (c === "|") { top().branches.push(top().cur); top().cur = ""; continue; }
    if (c === ")") {
      const frame = stack.pop()!;
      frame.branches.push(frame.cur);
      const next = src[i + 1] ?? "";
      const quantified = next === "+" || next === "*" || next === "{";
      if (quantified && frame.hasQuantifier) return true;
      if (quantified && frame.branches.length > 1) {
        const branches = frame.branches.map((b) => b.replace(/^\?[:=!]|^\?<[^>]+>/, ""));
        for (let a = 0; a < branches.length; a++)
          for (let b = 0; b < branches.length; b++)
            if (a !== b && branches[a] && branches[b].startsWith(branches[a])) return true;
      }
      if (stack.length === 0) stack.push({ body: "", hasQuantifier: false, branches: [], cur: "" });
      if (quantified || frame.hasQuantifier) top().hasQuantifier = true;
      top().cur += "()";
      continue;
    }
    if (c === "+" || c === "*" || c === "{" || c === "?") top().hasQuantifier = true;
    top().cur += c;
  }
  return false;
}

function matches(pattern: string, tool: string): boolean {
  return pattern.endsWith("*") ? tool.startsWith(pattern.slice(0, -1)) : pattern === tool;
}
const anyMatch = (patterns: string[] | undefined, tool: string): boolean =>
  (patterns ?? []).some((p) => matches(p, tool));

/**
 * Built-in sensitive key names, matched per word token (camelCase and
 * non-alphanumeric boundaries) so `apiKey`, `auth_token` and `password`
 * redact, but `monkey`, `keyboard` and `max_tokens` do not.
 * User-supplied `redactKeys` keep the simpler substring semantics.
 */
const SENSITIVE_TOKENS = new Set([
  "key", "apikey", "token", "secret", "password", "passwd", "pwd",
  "authorization", "auth", "cookie", "credential", "credentials", "private",
]);
const sensitiveKeyCache = new Map<string, boolean>();
function isSensitiveKey(key: string, extraKeys: string[]): boolean {
  if (extraKeys.length === 0) {
    const cached = sensitiveKeyCache.get(key);
    if (cached !== undefined) return cached;
    const result = isSensitiveKeyUncached(key, extraKeys);
    if (sensitiveKeyCache.size >= 1024) sensitiveKeyCache.clear();
    sensitiveKeyCache.set(key, result);
    return result;
  }
  return isSensitiveKeyUncached(key, extraKeys);
}
function isSensitiveKeyUncached(key: string, extraKeys: string[]): boolean {
  const tokens = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (tokens.some((t) => SENSITIVE_TOKENS.has(t))) return true;
  const lower = key.toLowerCase();
  return extraKeys.some((k) => lower.includes(k.toLowerCase()));
}

/** Well-known secret shapes redacted wherever they appear in a string value. */
const SECRET_VALUE_PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[REDACTED:private-key]"],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]"],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, "[REDACTED:api-key]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/g, "[REDACTED:github-token]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "[REDACTED:github-token]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED:aws-key]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}/g, "[REDACTED:slack-token]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g, "[REDACTED:jwt]"],
  [/([?&](?:access_token|api_key|apikey|token|secret|password)=)[^&\s"']+/gi, "$1[REDACTED]"],
  // URL userinfo / connection strings: scheme://user:password@host
  [/([a-z][a-z0-9+.-]*:\/\/[^/\s:@"']+:)[^@\s"']+@/gi, "$1[REDACTED]@"],
  [/\b(authorization\s*[:=]\s*)(basic|bearer|token)\s+\S+/gi, "$1$2 [REDACTED]"],
  [/\b(cookie|set-cookie)\s*:\s*[^\r\n]+/gi, "$1: [REDACTED]"],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED:google-api-key]"],
  [/\bnpm_[A-Za-z0-9]{36,}\b/g, "[REDACTED:npm-token]"],
  // Sensitive assignments embedded in a string value (command lines, env
  // dumps, config snippets): API_KEY=..., "password: ...", --password ...
  [/\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|pwd)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"',;&]+)/gi,
   "$1$2[REDACTED]"],
  [/(--(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|pwd)(?:=|\s+))("[^"]*"|'[^']*'|[^\s"',;&]+)/gi,
   "$1[REDACTED]"],
];
export function redactStringValue(s: string): string {
  let out = s;
  for (const [re, replacement] of SECRET_VALUE_PATTERNS) out = out.replace(re, replacement);
  return out;
}

const MAX_REDACT_DEPTH = 32;
const MAX_REDACT_STRING = 4096;
/** Breadth cap: a 200k-key argument must not make audit/redaction O(n)
 *  with a huge constant (measured ~800ms); past the cap the audit copy
 *  is truncated with a marker — the scan bound still fails closed. */
const MAX_REDACT_NODES = 4_000;

export function redactArgs(args: Record<string, unknown> = {}, extraKeys: string[] = []): Record<string, unknown> {
  let nodes = 0;
  const walk = (v: unknown, depth: number): unknown => {
    if (++nodes > MAX_REDACT_NODES) return "[TRUNCATED:too-many-entries]";
    if (typeof v === "string") {
      const redacted = redactStringValue(v);
      return redacted.length > MAX_REDACT_STRING
        ? `${redacted.slice(0, MAX_REDACT_STRING)}…[truncated ${redacted.length - MAX_REDACT_STRING} chars]`
        : redacted;
    }
    if (depth > MAX_REDACT_DEPTH) return "[TRUNCATED:too-deep]";
    if (Array.isArray(v)) {
      const budget = Math.max(0, MAX_REDACT_NODES - nodes);
      const out = v.slice(0, budget).map((x) => walk(x, depth + 1));
      if (v.length > budget) out.push(`[TRUNCATED:${v.length - budget} more entries]`);
      return out;
    }
    if (v && typeof v === "object") {
      // for-in with early break, not Object.entries: materializing a
      // 200k-entry array just to truncate it defeats the cap.
      const budget = Math.max(0, MAX_REDACT_NODES - nodes);
      const kept: Array<readonly [string, unknown]> = [];
      let truncated = false;
      for (const k in v as Record<string, unknown>) {
        if (!Object.prototype.hasOwnProperty.call(v, k)) continue;
        if (kept.length >= budget) { truncated = true; break; }
        const val = (v as Record<string, unknown>)[k];
        // Keys can themselves be secrets ({"sk-...": 1}); redact their shape too.
        kept.push([redactStringValue(k), isSensitiveKey(k, extraKeys) ? "[REDACTED]" : walk(val, depth + 1)]);
      }
      if (truncated) kept.push(["[TRUNCATED]", "more entries omitted"]);
      return Object.fromEntries(kept);
    }
    return v;
  };
  return walk(args, 0) as Record<string, unknown>;
}

interface ScanResult { strings: string[]; truncated: boolean; }

/**
 * Collect every string in args — keys as well as values, since a payload
 * can hide in `{"../.env": true}`. Work is bounded, but hitting the bound
 * is reported so the caller can fail closed instead of silently scanning
 * only a prefix (padding evasion).
 */
const MAX_SCAN_STRING = 262_144;
function scanStrings(v: unknown, out: string[] = [], depth = 0): ScanResult {
  if (typeof v === "string") {
    out.push(v);
    // One huge string bounds regex time just like many small ones do.
    return { strings: out, truncated: v.length > MAX_SCAN_STRING };
  }
  // Empty containers hold nothing to scan, however deep they nest.
  if (Array.isArray(v) && v.length === 0) return { strings: out, truncated: false };
  if (v && typeof v === "object" && !Array.isArray(v) &&
      Object.keys(v as Record<string, unknown>).length === 0)
    return { strings: out, truncated: false };
  if (depth > 32 || out.length > 10_000) return { strings: out, truncated: true };
  let truncated = false;
  if (Array.isArray(v)) {
    for (const x of v) {
      if (out.length > 10_000) { truncated = true; break; }
      truncated = scanStrings(x, out, depth + 1).truncated || truncated;
    }
  } else if (v && typeof v === "object") {
    for (const k in v as Record<string, unknown>) {
      if (!Object.prototype.hasOwnProperty.call(v, k)) continue;
      if (out.length > 10_000) { truncated = true; break; }
      out.push(k);
      truncated = scanStrings((v as Record<string, unknown>)[k], out, depth + 1).truncated || truncated;
    }
  }
  return { strings: out, truncated };
}

const regexCache = new Map<string, RegExp>();
function compilePattern(src: string): RegExp {
  let re = regexCache.get(src);
  if (!re) {
    if (regexCache.size >= 256) regexCache.clear();
    re = new RegExp(src, "i");
    regexCache.set(src, re);
  }
  return re;
}

/**
 * Decision order (first match wins):
 * 1. denyTools  2. allowTools allowlist (if set)  3. denyArgPatterns
 * 4. confirmTools  5. allow
 * Tool-name matching is case-sensitive and exact apart from a trailing `*`.
 * Note: a confirm tool must also pass the allowlist to reach step 4.
 */
export function evaluateCall(policy: Policy, call: ToolCall): Verdict {
  const reasons: string[] = [];
  const redactedArgs = redactArgs(call.args ?? {}, policy.redactKeys ?? []);
  if (anyMatch(policy.denyTools, call.tool)) {
    reasons.push(`tool "${call.tool}" is on the deny list`);
    return { decision: "deny", reasons, redactedArgs };
  }
  if (policy.allowTools && !anyMatch(policy.allowTools, call.tool)) {
    reasons.push(`tool "${call.tool}" is not on the allowlist (least privilege)`);
    return { decision: "deny", reasons, redactedArgs };
  }
  if ((policy.denyArgPatterns ?? []).length > 0) {
    const scan = scanStrings(call.args ?? {});
    if (scan.truncated) {
      reasons.push("arguments too large/deep to scan completely (fail closed)");
      return { decision: "deny", reasons, redactedArgs };
    }
    for (const src of policy.denyArgPatterns ?? []) {
      // Library callers may bypass validatePolicy: an invalid or
      // catastrophic pattern must deny (fail closed), never throw into
      // the proxy (client hangs) or hang on backtracking.
      let re: RegExp;
      try {
        if (hasCatastrophicShape(src)) throw new Error("nested-quantifier shape");
        re = compilePattern(src);
      } catch (e) {
        reasons.push(`denyArgPattern /${src}/i is unusable (${(e as Error).message}); failing closed`);
        return { decision: "deny", reasons, redactedArgs };
      }
      // Never echo the matched argument: it may itself be the secret.
      if (scan.strings.some((s) => re.test(s))) {
        reasons.push(`argument matches denied pattern /${src}/i`);
        return { decision: "deny", reasons, redactedArgs };
      }
    }
  }
  if (anyMatch(policy.confirmTools, call.tool)) {
    reasons.push(`tool "${call.tool}" requires human confirmation`);
    return { decision: "confirm", reasons, redactedArgs };
  }
  reasons.push("allowed by policy");
  return { decision: "allow", reasons, redactedArgs };
}

export interface AuditEntry {
  ts: string; tool: string; decision: Decision; reasons: string[];
  args: Record<string, unknown>;
  /** True when the proxy forwarded the call anyway (dry-run); decision is what *would* happen. */
  dryRun?: boolean;
  /** How a confirm verdict was resolved: "confirm-allowed" (flag),
   *  "confirm-approved" / "confirm-rejected" / "confirm-timeout" /
   *  "confirm-unavailable" (interactive prompt). */
  override?: string;
}

/**
 * Open the audit file for appending and tighten it to owner-only (0600).
 * The `mode` option alone only applies to newly created files: a
 * pre-existing 0644 audit log would stay world-readable forever.
 * fchmod is best-effort (no POSIX modes on Windows).
 */
export function ensureAuditFile(path: string): void {
  const fd = openSync(path, "a", 0o600);
  try { try { fchmodSync(fd, 0o600); } catch { /* Windows / exotic FS */ } }
  finally { closeSync(fd); }
}

export function auditLog(
  path: string, call: ToolCall, verdict: Verdict,
  extra: Pick<AuditEntry, "dryRun" | "override"> = {},
): AuditEntry {
  const entry: AuditEntry = { ts: new Date().toISOString(), tool: call.tool,
    decision: verdict.decision, reasons: verdict.reasons, args: verdict.redactedArgs, ...extra };
  const fd = openSync(path, "a", 0o600);
  try {
    try { fchmodSync(fd, 0o600); } catch { /* Windows / exotic FS */ }
    writeSync(fd, JSON.stringify(entry) + "\n");
  } finally { closeSync(fd); }
  return entry;
}

/**
 * Starter policy. Tool names differ per server — the read/list/search/get
 * prefixes cover the common read-only tools of the reference filesystem
 * server (read_text_file, list_directory, search_files, get_file_info),
 * the GitHub server (get_file_contents, search_code) and similar.
 * Check your server's tools/list and tighten; see examples/ for
 * per-server profiles. Patterns spare the harmless lookalikes
 * (.env.example, id_rsa.pub, credentials-guide.md) and cover Windows
 * backslash paths (.ssh\config), not just POSIX ones.
 */
export const EXAMPLE_POLICY: Policy = {
  allowTools: ["read_*", "list_*", "search_*", "get_*", "directory_tree", "write_file", "edit_file", "send_*"],
  denyTools: ["exec_*", "delete_*"],
  confirmTools: ["write_file", "edit_file", "send_*"],
  denyArgPatterns: [
    "\\.env(?!\\.(example|sample|template|dist)($|[/\\\\\\s\"']))",
    "id_(rsa|ed25519|ecdsa)(?!\\.pub($|[/\\\\\\s\"']))",
    "\\.ssh[/\\\\]",
    "(^|[/\\\\._-])credentials($|[./\\\\])",
  ],
};

// ---------------------------------------------------------- trace export

/**
 * agent-flight-recorder cassette (schema v2) shapes, mirrored structurally
 * so a gatepost audit log can be diffed with that tool's
 * diffTraces/diffReport without gatepost depending on it. Denied and
 * confirm-rejected calls are exported as status:"error" events — never
 * dropped, never silently turned into allowed calls.
 */
export interface GatepostTraceHeader {
  type: "header";
  schemaVersion: 2;
  seqSemantics: "start";
  traceId: string;
  createdAt: string;
}
export interface GatepostTraceEvent {
  type: "event";
  seq: number;
  startSeq: number;
  endSeq: number;
  kind: "mcp";
  tool: string;
  matchKey: string;
  occurrence: number;
  request: Record<string, unknown>;
  response: {
    decision: Decision;
    reasons: string[];
    dryRun?: boolean;
    override?: string;
  };
  status: "ok" | "error";
  durationMs: 0;
}
export interface GatepostTrace {
  header: GatepostTraceHeader;
  events: GatepostTraceEvent[];
}

/** Canonical JSON: recursively sorted keys (same scheme as the recorder). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

/** Parse an audit JSONL file. Throws with the offending line number. */
export function parseAuditLog(text: string): AuditEntry[] {
  const entries: AuditEntry[] = [];
  text.split("\n").forEach((line, i) => {
    if (!line.trim()) return;
    let parsed: unknown;
    try { parsed = JSON.parse(line); }
    catch (e) { throw new Error(`audit log line ${i + 1}: invalid JSON (${(e as Error).message})`); }
    const e = parsed as Partial<AuditEntry>;
    if (!e || typeof e !== "object" || typeof e.tool !== "string" ||
        (e.decision !== "allow" && e.decision !== "deny" && e.decision !== "confirm"))
      throw new Error(`audit log line ${i + 1}: not a gatepost audit entry (needs tool + decision)`);
    entries.push({
      ts: typeof e.ts === "string" ? e.ts : "",
      tool: e.tool,
      decision: e.decision,
      reasons: Array.isArray(e.reasons) ? e.reasons.filter((r) => typeof r === "string") : [],
      args: e.args && typeof e.args === "object" && !Array.isArray(e.args) ? e.args : {},
      ...(e.dryRun ? { dryRun: true } : {}),
      ...(typeof e.override === "string" ? { override: e.override } : {}),
    });
  });
  return entries;
}

/**
 * Convert audit entries to a flight-recorder cassette. `request` is the
 * redacted argument object and `matchKey` is
 * sha256(canonical({kind:"mcp", tool, request})) — the recorder's own
 * fingerprint scheme — so two gatepost audits (or an audit vs a recorded
 * trace of the same non-secret calls) diff meaningfully: a call that was
 * allowed in one and denied in the other shows up as a response change,
 * not as a disappearance.
 */
export function auditToTrace(
  entries: AuditEntry[],
  opts: { traceId?: string; createdAt?: string } = {},
): GatepostTrace {
  const seen = new Map<string, number>();
  const events = entries.map((entry, seq): GatepostTraceEvent => {
    const matchKey = createHash("sha256")
      .update(canonicalJson({ kind: "mcp", tool: entry.tool, request: entry.args }))
      .digest("hex");
    const occurrence = seen.get(matchKey) ?? 0;
    seen.set(matchKey, occurrence + 1);
    const forwarded = entry.decision === "allow" || entry.dryRun === true ||
      entry.override === "confirm-allowed" || entry.override === "confirm-approved";
    return {
      type: "event",
      seq, startSeq: seq, endSeq: seq,
      kind: "mcp",
      tool: entry.tool,
      matchKey,
      occurrence,
      request: entry.args,
      response: {
        decision: entry.decision,
        reasons: entry.reasons,
        ...(entry.dryRun ? { dryRun: true } : {}),
        ...(entry.override ? { override: entry.override } : {}),
      },
      // A denied / unapproved-confirm call did not run: error, not ok.
      status: forwarded ? "ok" : "error",
      durationMs: 0,
    };
  });
  return {
    header: {
      type: "header",
      schemaVersion: 2,
      seqSemantics: "start",
      traceId: opts.traceId ?? `gatepost-audit-${createHash("sha256")
        .update(entries.map((e) => `${e.ts}:${e.tool}:${e.decision}`).join("\n"))
        .digest("hex").slice(0, 12)}`,
      createdAt: opts.createdAt ?? entries[0]?.ts ?? new Date().toISOString(),
    },
    events,
  };
}

export function auditToTraceJsonl(
  entries: AuditEntry[],
  opts: { traceId?: string; createdAt?: string } = {},
): string {
  const trace = auditToTrace(entries, opts);
  return [trace.header, ...trace.events].map((l) => JSON.stringify(l)).join("\n") + "\n";
}
