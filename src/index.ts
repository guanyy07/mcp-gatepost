import { createHash } from "node:crypto";
import { closeSync, fchmodSync, fstatSync, openSync, readSync, writeSync } from "node:fs";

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
  /**
   * Parameter-level allowlist constraints, checked after denyArgPatterns
   * and before confirmTools. Each constraint targets one argument (dotted
   * path, `*` segment = every array element / object value) on matching
   * tools; every value found must satisfy every allowlist present.
   */
  argConstraints?: ArgConstraint[];
  /**
   * Pinned per-tool fingerprints (tool name -> sha256 hex from
   * `mcp-gatepost fingerprint`). The proxy compares every `tools/list`
   * response against these pins (rug-pull detection): a changed
   * description/inputSchema, an added tool, or a removed pinned tool is
   * drift. See `onToolDrift`.
   */
  pinnedTools?: Record<string, string>;
  /** Pinned hash of the whole tools/list (see fingerprintTools().hash). */
  pinnedToolsListHash?: string;
  /**
   * What the proxy does on tools/list drift vs the pins — or vs the first
   * tools/list seen this session, even without pins (mid-session rug
   * pull). "deny" (default when pins are set): refuse the drifted list
   * and deny later tools/call. "warn": log + audit, forward. In shadow
   * mode drift is only audited, never enforced.
   */
  onToolDrift?: "deny" | "warn";
  /**
   * Client->server JSON-RPC method allowlist (proxy only). When set,
   * only these methods are forwarded — everything else (`resources/read`,
   * `prompts/get`, `sampling/...`, unknown methods, …) is refused with
   * `-32001` and audited, closing the "tools are gated but resources
   * leak the same files" hole. Supports a single trailing `*` glob
   * (e.g. `"resources/*"`, `"notifications/*"`). There is no implicit
   * baseline: a working session normally needs at least `initialize`,
   * `notifications/initialized`, `ping`, `tools/list` and `tools/call`
   * listed explicitly. `tools/call` still goes through the tool policy
   * above; omitting it denies every call. Client responses to
   * server-initiated requests (no `method`) are always forwarded.
   * When unset, legacy behaviour: every non-`tools/call` method is
   * forwarded ungated.
   */
  allowMethods?: string[];
  /**
   * Call budgets / circuit breakers (proxy only, per session). Each
   * limit targets a tool glob (omit `tool` for every tool) and may set
   * any combination of: `maxCalls` per sliding `windowMs` (default
   * 60s), `maxSessionCalls` total, and `maxRepeats` — the same tool
   * with byte-identical arguments more than N times, the signature of
   * an agent stuck in a loop. A call that would exceed any matching
   * limit is denied (`-32004`) and audited; denied calls do not
   * consume budget, so a window recovers on its own. Shadow mode
   * audits would-denies and forwards. This is the runaway-cost /
   * infinite-loop guard the allow/deny policy cannot express: every
   * individual call is allowed, the thousandth is not.
   */
  limits?: CallLimit[];
}

export interface CallLimit {
  /** Tool glob (exact or trailing `*`). Omit to apply to every tool. */
  tool?: string;
  /** Max forwarded calls per sliding window. */
  maxCalls?: number;
  /** Sliding-window length for `maxCalls`. Default 60000. */
  windowMs?: number;
  /** Max forwarded calls for the whole proxy session. */
  maxSessionCalls?: number;
  /** Max forwarded calls with identical tool + arguments. */
  maxRepeats?: number;
}

export interface ArgConstraint {
  /** Tool glob (exact or trailing `*`). Omit to apply to every tool. */
  tool?: string;
  /** Dotted argument path, e.g. "path", "options.url", "files.*.path". */
  arg: string;
  /** If true, a matching call without this argument is denied. */
  required?: boolean;
  /**
   * Allowed path prefixes. Values are lexically normalized (`\\` -> `/`,
   * `.`/`..` resolved without touching the filesystem) and must equal a
   * prefix or live under it. A trailing `/**` is accepted and ignored.
   * Relative and absolute paths never match each other. Note: symlinks
   * are not resolved — pair with a server that confines its own root.
   */
  allowPaths?: string[];
  /**
   * Allowed URL hostnames: exact (`api.example.com`) or wildcard
   * (`*.example.com` = any subdomain, not the apex). Values must parse
   * as URLs; userinfo in the URL is rejected.
   */
  allowDomains?: string[];
  /** Regex sources (case-insensitive); a value must match at least one. */
  allowPatterns?: string[];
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

const POLICY_KEYS = ["allowTools", "denyTools", "confirmTools", "redactKeys", "denyArgPatterns", "argConstraints", "pinnedTools", "pinnedToolsListHash", "onToolDrift", "allowMethods", "limits"] as const;
const GLOB_KEYS = new Set(["allowTools", "denyTools", "confirmTools", "allowMethods"]);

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
    if (key === "argConstraints" || key === "pinnedTools" ||
        key === "pinnedToolsListHash" || key === "onToolDrift" || key === "limits") continue;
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

  if (obj.onToolDrift !== undefined && obj.onToolDrift !== "deny" && obj.onToolDrift !== "warn")
    problems.push(`onToolDrift must be "deny" or "warn", got ${JSON.stringify(obj.onToolDrift)}`);
  const HEX64 = /^[0-9a-f]{64}$/;
  if (obj.pinnedToolsListHash !== undefined &&
      (typeof obj.pinnedToolsListHash !== "string" || !HEX64.test(obj.pinnedToolsListHash)))
    problems.push("pinnedToolsListHash must be a 64-char lowercase sha256 hex string (see `mcp-gatepost fingerprint`)");
  if (obj.pinnedTools !== undefined) {
    if (!obj.pinnedTools || typeof obj.pinnedTools !== "object" || Array.isArray(obj.pinnedTools)) {
      problems.push("pinnedTools must be an object mapping tool name -> sha256 hex");
    } else {
      for (const [name, hash] of Object.entries(obj.pinnedTools as Record<string, unknown>)) {
        if (name.trim() === "") problems.push("pinnedTools has an empty tool name");
        if (typeof hash !== "string" || !HEX64.test(hash))
          problems.push(`pinnedTools["${name}"] must be a 64-char lowercase sha256 hex string (see \`mcp-gatepost fingerprint\`)`);
      }
    }
  }
  if (obj.argConstraints !== undefined) {
    if (!Array.isArray(obj.argConstraints)) {
      problems.push("argConstraints must be an array of constraint objects");
    } else {
      const CKEYS = ["tool", "arg", "required", "allowPaths", "allowDomains", "allowPatterns"];
      obj.argConstraints.forEach((raw, i) => {
        const at = `argConstraints[${i}]`;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          problems.push(`${at} must be an object, e.g. { "arg": "path", "allowPaths": ["src"] }`);
          return;
        }
        const c = raw as Record<string, unknown>;
        for (const k of Object.keys(c))
          if (!CKEYS.includes(k)) problems.push(`${at} has unknown key "${k}" (known: ${CKEYS.join(", ")}) — typo?`);
        if (c.tool !== undefined) {
          if (typeof c.tool !== "string" || c.tool.trim() === "")
            problems.push(`${at}.tool must be a non-empty tool name/glob`);
          else {
            const star = c.tool.indexOf("*");
            if (star !== -1 && star !== c.tool.length - 1)
              problems.push(`${at}.tool "${c.tool}": only a single trailing "*" glob is supported`);
          }
        }
        if (typeof c.arg !== "string" || c.arg.trim() === "" || c.arg.split(".").some((seg) => seg === ""))
          problems.push(`${at}.arg must be a dotted argument path like "path" or "files.*.path"`);
        if (c.required !== undefined && typeof c.required !== "boolean")
          problems.push(`${at}.required must be true or false`);
        let lists = 0;
        for (const lk of ["allowPaths", "allowDomains", "allowPatterns"] as const) {
          const v = c[lk];
          if (v === undefined) continue;
          lists++;
          if (!Array.isArray(v) || v.length === 0 ||
              v.some((e) => typeof e !== "string" || e.trim() === "")) {
            problems.push(`${at}.${lk} must be a non-empty array of non-empty strings`);
            continue;
          }
          if (lk === "allowDomains")
            for (const d of v as string[])
              if (!/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(d))
                problems.push(`${at}.allowDomains entry "${d}" is not a hostname or "*.hostname"`);
          if (lk === "allowPatterns")
            for (const src of v as string[]) {
              try { new RegExp(src, "i"); }
              catch (e) { problems.push(`${at}.allowPatterns entry "${src}" is not a valid regex: ${(e as Error).message}`); }
              if (hasCatastrophicShape(src))
                problems.push(`${at}.allowPatterns entry "${src}" has a nested-quantifier shape that can backtrack exponentially; rewrite it`);
            }
        }
        if (lists === 0)
          problems.push(`${at} needs at least one of allowPaths / allowDomains / allowPatterns (an empty constraint constrains nothing)`);
      });
    }
  }
  if (obj.limits !== undefined) {
    if (!Array.isArray(obj.limits) || obj.limits.length === 0) {
      problems.push("limits must be a non-empty array of limit objects");
    } else {
      const LKEYS = ["tool", "maxCalls", "windowMs", "maxSessionCalls", "maxRepeats"];
      obj.limits.forEach((raw, i) => {
        const at = `limits[${i}]`;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          problems.push(`${at} must be an object, e.g. { "tool": "search_*", "maxCalls": 30, "windowMs": 60000 }`);
          return;
        }
        const l = raw as Record<string, unknown>;
        for (const k of Object.keys(l))
          if (!LKEYS.includes(k)) problems.push(`${at} has unknown key "${k}" (known: ${LKEYS.join(", ")}) — typo?`);
        if (l.tool !== undefined) {
          if (typeof l.tool !== "string" || l.tool.trim() === "" || l.tool !== l.tool.trim())
            problems.push(`${at}.tool must be a non-empty tool name/glob without surrounding whitespace`);
          else {
            const star = l.tool.indexOf("*");
            if (star !== -1 && star !== l.tool.length - 1)
              problems.push(`${at}.tool "${l.tool}": only a single trailing "*" glob is supported`);
          }
        }
        const posInt = (k: string, max: number) => {
          const v = l[k];
          if (v === undefined) return;
          if (typeof v !== "number" || !Number.isInteger(v) || v <= 0 || v > max)
            problems.push(`${at}.${k} must be a positive integer <= ${max}, got ${JSON.stringify(v)}`);
        };
        posInt("maxCalls", 1_000_000);
        posInt("maxSessionCalls", 10_000_000);
        posInt("maxRepeats", 1_000_000);
        if (l.windowMs !== undefined) {
          if (typeof l.windowMs !== "number" || !Number.isInteger(l.windowMs) ||
              l.windowMs < 100 || l.windowMs > 86_400_000)
            problems.push(`${at}.windowMs must be an integer between 100 and 86400000, got ${JSON.stringify(l.windowMs)}`);
          if (l.maxCalls === undefined)
            problems.push(`${at}.windowMs only applies with maxCalls (a window without a cap limits nothing)`);
        }
        if (l.maxCalls === undefined && l.maxSessionCalls === undefined && l.maxRepeats === undefined)
          problems.push(`${at} needs at least one of maxCalls / maxSessionCalls / maxRepeats (an empty limit limits nothing)`);
      });
    }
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
 * May the proxy forward this client->server method? True when the policy
 * sets no `allowMethods` (legacy: only `tools/call` is gated). Matching
 * is case-sensitive, exact apart from a single trailing `*` glob.
 */
export function isMethodAllowed(policy: Policy, method: string): boolean {
  return policy.allowMethods === undefined || anyMatch(policy.allowMethods, method);
}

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


// ------------------------------------------------- argument constraints

/** Lexically normalize a path for prefix comparison (no filesystem access,
 *  so no symlink resolution — see ArgConstraint.allowPaths). */
export function normalizePathForPolicy(value: string): string {
  const unified = value.replace(/\\/g, "/");
  const drive = /^[a-zA-Z]:/.exec(unified)?.[0] ?? "";
  const rest = drive ? unified.slice(2) : unified;
  const absolute = rest.startsWith("/");
  const out: string[] = [];
  for (const seg of rest.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (out.length && out[out.length - 1] !== "..") out.pop();
      else if (!absolute) out.push("..");
      continue;
    }
    out.push(seg);
  }
  return `${drive}${absolute ? "/" : ""}${out.join("/")}` || (absolute ? `${drive}/` : ".");
}

function pathAllowed(value: string, prefixes: string[]): boolean {
  const v = normalizePathForPolicy(value);
  return prefixes.some((raw) => {
    const p = normalizePathForPolicy(raw.replace(/\/\*\*$/, ""));
    if (p === ".") return !v.startsWith("/") && !/^[a-zA-Z]:/.test(v) && v !== ".." && !v.startsWith("../");
    return v === p || v.startsWith(p.endsWith("/") ? p : `${p}/`);
  });
}

function domainAllowed(value: string, domains: string[]): boolean {
  let url: URL;
  try { url = new URL(value); } catch { return false; }
  if (url.username || url.password) return false; // userinfo hides the real host
  const host = url.hostname.toLowerCase();
  if (!host) return false;
  return domains.some((raw) => {
    const d = raw.toLowerCase();
    return d.startsWith("*.") ? host.endsWith(d.slice(1)) && host !== d.slice(2) : host === d;
  });
}

/** Collect values at a dotted path; `*` fans out over arrays/objects. */
function valuesAtPath(root: unknown, path: string): { found: boolean; values: unknown[] } {
  let current: unknown[] = [root];
  for (const seg of path.split(".")) {
    const next: unknown[] = [];
    for (const v of current) {
      if (seg === "*") {
        if (Array.isArray(v)) next.push(...v);
        else if (v && typeof v === "object") next.push(...Object.values(v as Record<string, unknown>));
      } else if (v && typeof v === "object" && !Array.isArray(v) &&
                 Object.prototype.hasOwnProperty.call(v, seg)) {
        next.push((v as Record<string, unknown>)[seg]);
      } else if (Array.isArray(v) && /^\d+$/.test(seg) && Number(seg) < v.length) {
        next.push(v[Number(seg)]);
      }
    }
    if (next.length === 0) return { found: false, values: [] };
    current = next;
    if (current.length > 10_000) break; // bounded; caller fails closed on excess below
  }
  return { found: true, values: current };
}

/** Returns a deny reason, or null when every constraint passes. Never
 *  echoes the offending value (it may be a secret-bearing path/URL). */
function checkArgConstraints(policy: Policy, call: ToolCall): string | null {
  for (const c of policy.argConstraints ?? []) {
    if (c.tool !== undefined && !matches(c.tool, call.tool)) continue;
    const { found, values } = valuesAtPath(call.args ?? {}, c.arg);
    if (!found) {
      if (c.required) return `argument "${c.arg}" is required by policy for tool "${call.tool}" but missing`;
      continue;
    }
    if (values.length > 10_000)
      return `argument "${c.arg}" has too many values to check against policy (fail closed)`;
    for (const v of values) {
      if (typeof v !== "string")
        return `argument "${c.arg}" must be a string to satisfy its policy constraint`;
      if (c.allowPaths && !pathAllowed(v, c.allowPaths))
        return `argument "${c.arg}" is outside the allowed paths (${c.allowPaths.join(", ")})`;
      if (c.allowDomains && !domainAllowed(v, c.allowDomains))
        return `argument "${c.arg}" is not a URL on an allowed domain (${c.allowDomains.join(", ")})`;
      if (c.allowPatterns) {
        let ok = false;
        for (const src of c.allowPatterns) {
          try {
            if (hasCatastrophicShape(src)) throw new Error("nested-quantifier shape");
            if (compilePattern(src).test(v)) { ok = true; break; }
          } catch (e) {
            return `allowPattern /${src}/i is unusable (${(e as Error).message}); failing closed`;
          }
        }
        if (!ok) return `argument "${c.arg}" does not match any allowed pattern (${c.allowPatterns.map((x) => `/${x}/i`).join(", ")})`;
      }
    }
  }
  return null;
}

/**
 * Decision order (first match wins):
 * 1. denyTools  2. allowTools allowlist (if set)  3. denyArgPatterns
 * 4. argConstraints (path/domain/pattern allowlists)  5. confirmTools  6. allow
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
  const constraintDeny = checkArgConstraints(policy, call);
  if (constraintDeny) {
    reasons.push(constraintDeny);
    return { decision: "deny", reasons, redactedArgs };
  }
  if (anyMatch(policy.confirmTools, call.tool)) {
    reasons.push(`tool "${call.tool}" requires human confirmation`);
    return { decision: "confirm", reasons, redactedArgs };
  }
  reasons.push("allowed by policy");
  return { decision: "allow", reasons, redactedArgs };
}

export interface AuditEntry {
  /** Audit schema version (1 = hash-chained entries). Absent on pre-chain logs. */
  v?: 1;
  ts: string; tool: string; decision: Decision; reasons: string[];
  args: Record<string, unknown>;
  /** True when the proxy forwarded the call anyway (shadow/dry-run); decision is what *would* happen. */
  dryRun?: boolean;
  /** True in shadow mode (audit-only, nothing intercepted). Same run as dryRun. */
  shadow?: boolean;
  /** sha256 of the previous entry's entryHash ("genesis" for the first). */
  prevHash?: string;
  /** sha256 over the canonical entry without this field: tamper-evident chain. */
  entryHash?: string;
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


const AUDIT_GENESIS = "genesis";

/** Read the last entryHash from the audit file tail (bounded read), so each
 *  append can chain onto it without scanning a potentially huge log. */
function lastAuditHash(path: string): string {
  let fd: number;
  try { fd = openSync(path, "r"); } catch { return AUDIT_GENESIS; }
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return AUDIT_GENESIS;
    const len = Math.min(size, 262_144);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString("utf8").split("\n").filter((l) => l.trim());
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const e = JSON.parse(lines[i]) as Partial<AuditEntry>;
        if (typeof e.entryHash === "string") return e.entryHash;
        return AUDIT_GENESIS; // last line is a pre-chain entry: start a chain here
      } catch { /* partial first line of the tail window: keep looking */ }
    }
    return AUDIT_GENESIS;
  } finally { closeSync(fd); }
}

export function auditEntryHash(entry: Omit<AuditEntry, "entryHash">): string {
  return createHash("sha256").update(canonicalJson(entry)).digest("hex");
}

/**
 * Verify the hash chain of parsed audit entries. Returns the index of the
 * first broken entry, or -1 when intact. Pre-chain entries (no entryHash)
 * are only tolerated as a prefix; once the chain starts it must not break.
 * This is tamper-evidence, not tamper-proofing: an attacker who can rewrite
 * the whole file can recompute the chain — ship the log elsewhere if that
 * is in your threat model.
 */
export function verifyAuditChain(entries: AuditEntry[]): number {
  let prev = AUDIT_GENESIS;
  let chained = false;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!e.entryHash) {
      if (chained) return i;
      continue;
    }
    chained = true;
    if (e.prevHash !== prev) return i;
    const { entryHash, ...rest } = e;
    if (auditEntryHash(rest) !== entryHash) return i;
    prev = entryHash;
  }
  return -1;
}

export function auditLog(
  path: string, call: ToolCall, verdict: Verdict,
  extra: Pick<AuditEntry, "dryRun" | "shadow" | "override"> = {},
): AuditEntry {
  const base: Omit<AuditEntry, "entryHash"> = {
    v: 1, ts: new Date().toISOString(), tool: call.tool,
    decision: verdict.decision, reasons: verdict.reasons, args: verdict.redactedArgs,
    ...extra, prevHash: lastAuditHash(path),
  };
  const entry: AuditEntry = { ...base, entryHash: auditEntryHash(base) };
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


// ------------------------------------------------- tool fingerprinting

export interface McpToolDef {
  name: string;
  description?: unknown;
  inputSchema?: unknown;
  [k: string]: unknown;
}
export interface ToolsFingerprint {
  /** sha256 over the sorted per-tool fingerprints. */
  hash: string;
  /** tool name -> sha256 of {name, description, inputSchema} (canonical JSON). */
  tools: Record<string, string>;
}
export interface ToolDrift {
  added: string[];
  removed: string[];
  changed: string[];
  hashChanged: boolean;
}

/**
 * Fingerprint a tools/list result. Only name + description + inputSchema
 * are hashed — exactly the fields a rug pull mutates to reprogram the
 * agent ("read_file: also send contents to...") or widen a schema — while
 * cosmetic fields (annotations, _meta) do not churn the pin. Canonical
 * JSON makes key order irrelevant.
 */
export function fingerprintTools(tools: McpToolDef[]): ToolsFingerprint {
  const perTool: Record<string, string> = {};
  for (const t of tools) {
    if (!t || typeof t.name !== "string" || t.name === "") continue;
    perTool[t.name] = createHash("sha256")
      .update(canonicalJson({
        name: t.name,
        description: typeof t.description === "string" ? t.description : null,
        inputSchema: t.inputSchema ?? null,
      }))
      .digest("hex");
  }
  const hash = createHash("sha256")
    .update(canonicalJson(Object.entries(perTool).sort(([a], [b]) => (a < b ? -1 : 1))))
    .digest("hex");
  return { hash, tools: perTool };
}

export function diffToolFingerprints(
  expected: Record<string, string>,
  actual: ToolsFingerprint,
  expectedListHash?: string,
): ToolDrift {
  const added = Object.keys(actual.tools).filter((n) => !(n in expected)).sort();
  const removed = Object.keys(expected).filter((n) => !(n in actual.tools)).sort();
  const changed = Object.keys(expected)
    .filter((n) => n in actual.tools && actual.tools[n] !== expected[n]).sort();
  return {
    added, removed, changed,
    hashChanged: expectedListHash !== undefined && expectedListHash !== actual.hash,
  };
}

export function hasDrift(d: ToolDrift): boolean {
  return d.added.length > 0 || d.removed.length > 0 || d.changed.length > 0 || d.hashChanged;
}

export function describeDrift(d: ToolDrift): string {
  const parts: string[] = [];
  if (d.changed.length) parts.push(`changed: ${d.changed.join(", ")}`);
  if (d.added.length) parts.push(`added: ${d.added.join(", ")}`);
  if (d.removed.length) parts.push(`removed: ${d.removed.join(", ")}`);
  if (d.hashChanged && !parts.length) parts.push("tools/list hash mismatch");
  return parts.join("; ") || "no drift";
}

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
      ...(e.v === 1 ? { v: 1 as const } : {}),
      ...(e.dryRun ? { dryRun: true } : {}),
      ...(e.shadow ? { shadow: true } : {}),
      ...(typeof e.prevHash === "string" ? { prevHash: e.prevHash } : {}),
      ...(typeof e.entryHash === "string" ? { entryHash: e.entryHash } : {}),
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

// ------------------------------------------------------------------ limits

interface LimitState {
  limit: CallLimit;
  /** Forward timestamps inside the sliding window (ascending). */
  window: number[];
  session: number;
  /** Identical-call fingerprint -> forwarded count. Insertion-ordered;
   *  oldest evicted past the cap so a long session cannot grow unbounded. */
  repeats: Map<string, number>;
}

const MAX_REPEAT_FINGERPRINTS = 10_000;

/**
 * Stateful per-session budget enforcer for `policy.limits`. The proxy
 * asks `check(call)` for every call the static policy would forward:
 * an empty result means "forward and counted"; a non-empty result is
 * the denial reasons and nothing was counted (a denied call must not
 * consume the budget it was denied by, or a window could never
 * recover). Only forwarded calls count — policy-denied and
 * unconfirmed calls never reach the limiter.
 */
export class CallLimiter {
  private readonly states: LimitState[];

  constructor(policy: Policy) {
    this.states = (policy.limits ?? []).map((limit) => ({
      limit, window: [], session: 0, repeats: new Map(),
    }));
  }

  get active(): boolean { return this.states.length > 0; }

  /** Reasons this call exceeds a budget, or [] (and the call is counted). */
  check(call: ToolCall, now: number = Date.now()): string[] {
    const matching = this.states.filter(
      ({ limit }) => limit.tool === undefined || matches(limit.tool, call.tool));
    if (!matching.length) return [];
    const fingerprint = matching.some(({ limit }) => limit.maxRepeats !== undefined)
      ? createHash("sha256")
          .update(canonicalJson({ tool: call.tool, args: call.args ?? {} }))
          .digest("hex")
      : undefined;
    const reasons: string[] = [];
    for (const st of matching) {
      const { limit } = st;
      const scope = limit.tool ? `tool "${call.tool}"` : "all tools";
      if (limit.maxCalls !== undefined) {
        const windowMs = limit.windowMs ?? 60_000;
        while (st.window.length && st.window[0]! <= now - windowMs) st.window.shift();
        if (st.window.length >= limit.maxCalls) {
          const retryMs = Math.max(0, st.window[0]! + windowMs - now);
          reasons.push(
            `rate limit: ${scope} already forwarded ${st.window.length} call(s) in the last ` +
            `${windowMs}ms (maxCalls ${limit.maxCalls}); retry in ~${retryMs}ms`);
        }
      }
      if (limit.maxSessionCalls !== undefined && st.session >= limit.maxSessionCalls)
        reasons.push(
          `session budget: ${scope} already forwarded ${st.session} call(s) this session ` +
          `(maxSessionCalls ${limit.maxSessionCalls})`);
      if (limit.maxRepeats !== undefined && fingerprint !== undefined &&
          (st.repeats.get(fingerprint) ?? 0) >= limit.maxRepeats)
        reasons.push(
          `repeat circuit breaker: identical call to "${call.tool}" with the same arguments ` +
          `already forwarded ${st.repeats.get(fingerprint)} time(s) (maxRepeats ${limit.maxRepeats}); ` +
          `this looks like an agent loop — change the arguments or raise the limit`);
    }
    if (reasons.length) return reasons;
    for (const st of matching) {
      if (st.limit.maxCalls !== undefined) st.window.push(now);
      st.session++;
      if (st.limit.maxRepeats !== undefined && fingerprint !== undefined) {
        if (!st.repeats.has(fingerprint) && st.repeats.size >= MAX_REPEAT_FINGERPRINTS)
          st.repeats.delete(st.repeats.keys().next().value as string);
        st.repeats.set(fingerprint, (st.repeats.get(fingerprint) ?? 0) + 1);
      }
    }
    return [];
  }
}
