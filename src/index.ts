import { appendFileSync } from "node:fs";

export interface Policy {
  /** If set, only these tools may run (least-privilege allowlist). Empty = deny all. */
  allowTools?: string[];
  /** Always denied, wins over everything. Supports a single trailing * glob. */
  denyTools?: string[];
  /** Require human confirmation before running. Supports a single trailing * glob. */
  confirmTools?: string[];
  /** Extra argument keys (case-insensitive substring) redacted in verdicts/audit. */
  redactKeys?: string[];
  /** Deny calls whose string arguments match these regex sources (case-insensitive). */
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

const DEFAULT_REDACT = ["key", "token", "secret", "password", "authorization", "cookie"];

function matches(pattern: string, tool: string): boolean {
  return pattern.endsWith("*") ? tool.startsWith(pattern.slice(0, -1)) : pattern === tool;
}
const anyMatch = (patterns: string[] | undefined, tool: string): boolean =>
  (patterns ?? []).some((p) => matches(p, tool));

export function redactArgs(args: Record<string, unknown> = {}, extraKeys: string[] = []): Record<string, unknown> {
  const keys = [...DEFAULT_REDACT, ...extraKeys].map((k) => k.toLowerCase());
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, val]) =>
        [k, keys.some((rk) => k.toLowerCase().includes(rk)) ? "[REDACTED]" : walk(val)]));
    }
    return v;
  };
  return walk(args) as Record<string, unknown>;
}

function stringValues(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 32 || out.length > 10_000) return out; // bound work on hostile args
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => stringValues(x, out, depth + 1));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => stringValues(x, out, depth + 1));
  return out;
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
  for (const src of policy.denyArgPatterns ?? []) {
    const re = new RegExp(src, "i");
    // Never echo the matched argument: it may itself be the secret.
    if (stringValues(call.args ?? {}).some((s) => re.test(s))) {
      reasons.push(`argument matches denied pattern /${src}/i`);
      return { decision: "deny", reasons, redactedArgs };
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
  /** e.g. "confirm-allowed" when --confirm-mode allow overrode a confirm verdict. */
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

export const EXAMPLE_POLICY: Policy = {
  allowTools: ["read_file", "list_dir", "search_*", "write_file", "send_*"],
  denyTools: ["exec_*", "delete_*"],
  confirmTools: ["write_file", "send_*"],
  denyArgPatterns: ["\\.env", "id_rsa", "\\.ssh/", "credentials"],
};
