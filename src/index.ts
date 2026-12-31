import { appendFileSync } from "node:fs";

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
      }
    });
  }
  if (problems.length) throw new PolicyError(problems);
  return obj as Policy;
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
        kept.push([k, isSensitiveKey(k, extraKeys) ? "[REDACTED]" : walk(val, depth + 1)]);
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
function scanStrings(v: unknown, out: string[] = [], depth = 0): ScanResult {
  if (depth > 32 || out.length > 10_000) return { strings: out, truncated: true };
  if (typeof v === "string") { out.push(v); return { strings: out, truncated: false }; }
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
      // Never echo the matched argument: it may itself be the secret.
      if (scan.strings.some((s) => compilePattern(src).test(s))) {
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

export function auditLog(
  path: string, call: ToolCall, verdict: Verdict,
  extra: Pick<AuditEntry, "dryRun" | "override"> = {},
): AuditEntry {
  const entry: AuditEntry = { ts: new Date().toISOString(), tool: call.tool,
    decision: verdict.decision, reasons: verdict.reasons, args: verdict.redactedArgs, ...extra };
  appendFileSync(path, JSON.stringify(entry) + "\n", { mode: 0o600 });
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
