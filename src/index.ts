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
   * description/inputSchema/title/annotations/outputSchema, an added
   * tool, or a removed pinned tool is drift. See `onToolDrift`.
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
  /**
   * Response/output inspection for `tools/call` responses (proxy only).
   * The request policy cannot stop an allowed tool from *returning* a
   * secret (read_file on a config the allowlist permitted, a search
   * result quoting a leaked token, an upstream failure echoing a key
   * in its JSON-RPC error message, …), so the proxy can inspect
   * result and error text before the client — and therefore the
   * model — sees it.
   * `true` enables the defaults (built-in high-confidence secret
   * shapes, action `"redact"`); an object tunes it (see
   * ResponseInspection). Unset/`false` (the default) leaves responses
   * byte-for-byte untouched: inspection is opt-in so existing setups
   * never change behaviour underfoot, and the starter policy from
   * `mcp-gatepost init` turns it on explicitly. Shadow mode audits
   * findings but forwards the original response unredacted, like
   * every other shadow decision.
   */
  responseInspection?: boolean | ResponseInspection;
  /**
   * Out-of-band confirmation webhook for GUI clients with no controlling
   * terminal (proxy only, `--confirm-mode webhook`). When a call lands
   * on `confirmTools`, the proxy POSTs a minimal approval request to
   * this operator-configured URL and forwards the call only on an
   * explicit `{"approved":true}` response; rejection, timeout, a
   * non-2xx status, a redirect, or a malformed response all deny
   * (fail closed). The URL comes only from this local policy file —
   * never from the MCP server or tool arguments — and is validated
   * strictly (http/https only, no embedded credentials, plain http
   * only to loopback). See `ConfirmWebhook`.
   */
  confirmWebhook?: ConfirmWebhook;
  /**
   * Per-server policy sections, for proxying several servers from one
   * policy file (one gatepost process per server, each started with
   * `--server-name <name>` / `resolvePolicy(policy, name)`). The top
   * level is shared defaults *and a ceiling*: a section can only
   * narrow it, never widen it (see `resolvePolicy` for the merge
   * rules). When `servers` is present a server must be selected —
   * evaluating the top level alone would silently skip the section's
   * restrictions, so the library entry points refuse an unresolved
   * policy. Sections cannot nest `servers`.
   */
  servers?: Record<string, ServerPolicy>;
}

/** One `servers.<name>` section: every policy field except `servers`. */
export type ServerPolicy = Omit<Policy, "servers">;

/**
 * Webhook confirmation endpoint (see `Policy.confirmWebhook`). The
 * request body carries the tool name, the confirm reasons, and a
 * per-argument type/length summary of the *redacted* arguments —
 * never raw argument values. `includeRedactedArgs` opts in to sending
 * the redacted arguments themselves (what the terminal prompt shows);
 * redaction removes known secret shapes and sensitive keys, but file
 * contents, message bodies and paths still travel, so only enable it
 * for an endpoint you trust with that content (typically a local
 * approval service). With `secretEnv`, requests are HMAC-SHA256
 * signed with the named environment variable's value; the secret
 * itself never appears in the policy file, the request, or the audit
 * log, and a missing/empty variable denies instead of sending
 * unsigned. The URL is never written to the audit log either: its
 * path/query can themselves be a credential (hosted webhook URLs).
 */
export interface ConfirmWebhook {
  /** Approval endpoint. https anywhere; http only to loopback
   *  (localhost / 127.0.0.0/8 / ::1) — a plain-http approval response
   *  from the network could be forged by anyone on the path. No
   *  embedded credentials, no fragment. Redirects are not followed. */
  url: string;
  /** Milliseconds to wait for the decision (100..600000). Default
   *  30000; `--confirm-timeout` overrides when given explicitly. */
  timeoutMs?: number;
  /** Environment variable holding the HMAC signing secret. */
  secretEnv?: string;
  /** Send redacted arguments in the request body. Default false. */
  includeRedactedArgs?: boolean;
}

/** What to do when response inspection finds something. */
export type ResponseAction =
  /** Replace each match with `[REDACTED:<rule>]` and forward. */
  | "redact"
  /** Refuse the whole response with JSON-RPC `-32005`; the client
   *  never sees any of the original text. */
  | "block"
  /** Forward unchanged; record findings in the audit log / stderr. */
  | "audit"
  /** Do not inspect (per-tool escape hatch for tools that legitimately
   *  return credentials, e.g. a token-minting tool). */
  | "off";

/** A user-supplied response pattern. Matches are replaced whole (no
 *  capture-group substitution, so a captured secret cannot leak back). */
export interface ResponsePattern {
  /** Rule name used in placeholders and audit findings: `[a-z0-9_-]+`. */
  name: string;
  /** Regex source. Case-sensitive unless `flags` includes `i` (secret
   *  shapes are case-sensitive, unlike denyArgPatterns). */
  pattern: string;
  /** Subset of `imsu`; `g` is added internally. */
  flags?: string;
}

export interface ResponseToolRule {
  /** Tool glob (exact or trailing `*`); first matching rule wins. */
  tool: string;
  action?: ResponseAction;
  /** Use the built-in secret shapes. Default true. */
  builtin?: boolean;
  /** Extra patterns, added to (not replacing) the global ones. */
  patterns?: ResponsePattern[];
  /** Per-text-field character cap; see `onOversize`. */
  maxTextChars?: number;
  onOversize?: "truncate" | "block" | "audit";
}

export interface ResponseInspection {
  /** Default `"redact"`. */
  action?: ResponseAction;
  /** Use the built-in secret shapes. Default true. */
  builtin?: boolean;
  patterns?: ResponsePattern[];
  /**
   * Cap each inspected text field at this many characters (applied
   * after redaction). Default: no cap — a legitimately large file
   * read must not be silently cut unless the operator asked.
   */
  maxTextChars?: number;
  /**
   * Oversize handling. Default `"truncate"` (cut with a marker naming
   * how many chars were omitted), or `"audit"` when `action` is
   * `"audit"`. `"block"` refuses the whole response.
   */
  onOversize?: "truncate" | "block" | "audit";
  /** Per-tool overrides; fields a rule sets win over the globals. */
  tools?: ResponseToolRule[];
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
  /**
   * Dotted argument path, e.g. "path", "options.url", "files.*.path"
   * (`*` fans out over arrays/objects, a numeric segment indexes an
   * array). A missing key / empty fan-out / null intermediate counts
   * as absent; a present value in the wrong shape (scalar where the
   * path must traverse, named segment on an array, index on an
   * object) fails closed instead of skipping the constraint.
   */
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
   * (`*.example.com` = any subdomain, not the apex). Values must be
   * https URLs on the default port (an explicit `:443` is fine):
   * plain http, other schemes (`file:`, `ftp:`, `ws:`, …) and
   * non-default ports are denied, since a hostname alone does not
   * pin the service actually reached. Userinfo is also rejected.
   * For an http or custom-port endpoint, use `allowPatterns` with an
   * anchored regex instead, so the exception is explicit.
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

const POLICY_KEYS = ["allowTools", "denyTools", "confirmTools", "redactKeys", "denyArgPatterns", "argConstraints", "pinnedTools", "pinnedToolsListHash", "onToolDrift", "allowMethods", "limits", "responseInspection", "confirmWebhook"] as const;

/**
 * Why a confirmWebhook URL is unusable, or null when it is fine. The
 * URL is operator-configured in the local policy — the agent and the
 * MCP server cannot influence it — so this is not an SSRF allowlist;
 * it is guardrails against configurations that would silently weaken
 * the approval channel:
 * - http/https only, no embedded credentials (they would leak into
 *   logs and are a classic host-spoofing shape), no fragment (never
 *   sent; its presence means the operator pasted something else);
 * - plain http only to loopback: a local approval service is the
 *   primary GUI-client use case, but an http approval *response* from
 *   the network can be forged by anyone on the path, so remote
 *   endpoints must be https. Loopback names/IPs are matched
 *   syntactically (no DNS), so a public name that resolves locally
 *   still needs https;
 * - no whitespace/control/backslash tricks the URL parser would
 *   silently normalize away, and a length cap.
 * Private/LAN https endpoints and localhost are allowed on purpose:
 * gatepost POSTs exactly where the operator pointed it (redirects
 * are not followed, and only a strict `{"approved":true}` approves),
 * so do not point it at an internal service that treats any POST as
 * an action.
 */
export function confirmWebhookUrlProblem(url: unknown): string | null {
  if (typeof url !== "string" || url.length === 0 || url.length > 2048)
    return "must be a non-empty URL string of at most 2048 characters";
  if (/[\s\\\u0000-\u001f\u007f]/.test(url))
    return "must not contain whitespace, control characters, or backslashes";
  let parsed: URL;
  try { parsed = new URL(url); }
  catch { return "is not a valid URL"; }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:")
    return `must use http or https, got "${parsed.protocol.replace(/:$/, "")}"`;
  if (parsed.username || parsed.password)
    return "must not embed credentials (user:pass@host); use secretEnv HMAC signing instead";
  if (parsed.hash)
    return "must not contain a #fragment (fragments are never sent to the server)";
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return "must name a host";
  if (host === "0.0.0.0" || host === "[::]" || host === "::")
    return "must not use the unspecified address (0.0.0.0 / ::); name the approval service explicitly";
  if (parsed.protocol === "http:") {
    const loopback = host === "localhost" || host.endsWith(".localhost") ||
      host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
    if (!loopback)
      return "plain http is only allowed to loopback (localhost / 127.0.0.0/8 / ::1): " +
        "an http approval response from the network could be forged on the path — use https";
  }
  return null;
}
const GLOB_KEYS = new Set(["allowTools", "denyTools", "confirmTools", "allowMethods"]);

/**
 * Validate one flat policy object (the top level without `servers`, or
 * one `servers.<name>` section). `allowServersKey` only widens the
 * known-keys list in unknown-key messages at the top level, where
 * `servers` itself is legal; inside a section it stays unknown.
 */
function validateFlatPolicy(input: unknown, allowServersKey = false): Policy {
  const problems: string[] = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new PolicyError(["policy must be a JSON object, e.g. { \"allowTools\": [\"read_file\"] }"]);
  }
  const obj = input as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!(POLICY_KEYS as readonly string[]).includes(key)) {
      problems.push(`unknown key "${key}" (known keys: ${POLICY_KEYS.join(", ")}${allowServersKey ? ", servers" : ""}) — typo?`);
    }
  }
  for (const key of POLICY_KEYS) {
    if (key === "argConstraints" || key === "pinnedTools" ||
        key === "pinnedToolsListHash" || key === "onToolDrift" || key === "limits" ||
        key === "responseInspection" || key === "confirmWebhook") continue;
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
  if (obj.responseInspection !== undefined &&
      typeof obj.responseInspection !== "boolean") {
    const ri = obj.responseInspection;
    if (!ri || typeof ri !== "object" || Array.isArray(ri)) {
      problems.push(`responseInspection must be true, false, or an object like { "action": "redact" }`);
    } else {
      const RKEYS = ["action", "builtin", "patterns", "maxTextChars", "onOversize", "tools"];
      const ACTIONS = ["redact", "block", "audit", "off"];
      const checkPatterns = (value: unknown, at: string): void => {
        if (value === undefined) return;
        if (!Array.isArray(value) || value.length === 0) {
          problems.push(`${at} must be a non-empty array of { "name", "pattern" } objects`);
          return;
        }
        const names = new Set<string>();
        value.forEach((raw, i) => {
          const pat = `${at}[${i}]`;
          if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
            problems.push(`${pat} must be an object like { "name": "internal-id", "pattern": "INT-\\\\d+" }`);
            return;
          }
          const p = raw as Record<string, unknown>;
          for (const k of Object.keys(p))
            if (!["name", "pattern", "flags"].includes(k))
              problems.push(`${pat} has unknown key "${k}" (known: name, pattern, flags) — typo?`);
          if (typeof p.name !== "string" || !/^[a-z0-9][a-z0-9_-]*$/.test(p.name)) {
            problems.push(`${pat}.name must match [a-z0-9][a-z0-9_-]* (it appears in placeholders and audit findings)`);
          } else if (names.has(p.name)) {
            problems.push(`${pat}.name "${p.name}" is duplicated in ${at}`);
          } else if (BUILTIN_RESPONSE_RULE_NAMES.has(p.name) || p.name === "oversize") {
            problems.push(`${pat}.name "${p.name}" collides with a built-in rule name; pick another`);
          } else names.add(p.name);
          if (p.flags !== undefined &&
              (typeof p.flags !== "string" || !/^[imsu]*$/.test(p.flags) ||
               new Set(p.flags).size !== p.flags.length))
            problems.push(`${pat}.flags must be a duplicate-free subset of "imsu" ("g" is added internally)`);
          if (typeof p.pattern !== "string" || p.pattern === "") {
            problems.push(`${pat}.pattern must be a non-empty regex source string`);
          } else {
            try { new RegExp(p.pattern, typeof p.flags === "string" ? p.flags : ""); }
            catch (e) { problems.push(`${pat}.pattern is not a valid regex: ${(e as Error).message}`); }
            if (hasCatastrophicShape(p.pattern))
              problems.push(`${pat}.pattern has a nested-quantifier shape that can backtrack exponentially on server-controlled output; rewrite it`);
          }
        });
      };
      const checkRuleFields = (r: Record<string, unknown>, at: string): void => {
        if (r.action !== undefined && !ACTIONS.includes(r.action as string))
          problems.push(`${at}.action must be "redact", "block", "audit" or "off", got ${JSON.stringify(r.action)}`);
        if (r.builtin !== undefined && typeof r.builtin !== "boolean")
          problems.push(`${at}.builtin must be true or false`);
        if (r.maxTextChars !== undefined &&
            (typeof r.maxTextChars !== "number" || !Number.isInteger(r.maxTextChars) ||
             r.maxTextChars < 1 || r.maxTextChars > 16_777_216))
          problems.push(`${at}.maxTextChars must be an integer between 1 and 16777216, got ${JSON.stringify(r.maxTextChars)}`);
        if (r.onOversize !== undefined &&
            !["truncate", "block", "audit"].includes(r.onOversize as string))
          problems.push(`${at}.onOversize must be "truncate", "block" or "audit", got ${JSON.stringify(r.onOversize)}`);
        checkPatterns(r.patterns, `${at}.patterns`);
      };
      const g = ri as Record<string, unknown>;
      for (const k of Object.keys(g))
        if (!RKEYS.includes(k)) problems.push(`responseInspection has unknown key "${k}" (known: ${RKEYS.join(", ")}) — typo?`);
      checkRuleFields(g, "responseInspection");
      let toolRules: Array<Record<string, unknown>> = [];
      if (g.tools !== undefined) {
        if (!Array.isArray(g.tools) || g.tools.length === 0) {
          problems.push("responseInspection.tools must be a non-empty array of per-tool rules");
        } else {
          const seenTools = new Set<string>();
          g.tools.forEach((raw, i) => {
            const at = `responseInspection.tools[${i}]`;
            if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
              problems.push(`${at} must be an object like { "tool": "read_*", "action": "block" }`);
              return;
            }
            const r = raw as Record<string, unknown>;
            toolRules.push(r);
            for (const k of Object.keys(r))
              if (!["tool", ...RKEYS.filter((x) => x !== "tools")].includes(k))
                problems.push(`${at} has unknown key "${k}" (known: tool, action, builtin, patterns, maxTextChars, onOversize) — typo?`);
            if (typeof r.tool !== "string" || r.tool.trim() === "" || r.tool !== r.tool.trim()) {
              problems.push(`${at}.tool must be a non-empty tool name/glob without surrounding whitespace`);
            } else {
              const star = r.tool.indexOf("*");
              if (star !== -1 && star !== r.tool.length - 1)
                problems.push(`${at}.tool "${r.tool}": only a single trailing "*" glob is supported`);
              if (seenTools.has(r.tool))
                problems.push(`${at}.tool "${r.tool}" duplicates an earlier rule (first match wins, so this one would never apply)`);
              seenTools.add(r.tool);
            }
            checkRuleFields(r, at);
          });
        }
      }
      // A config that can never find or cut anything is a typo, not a
      // policy: builtins off everywhere, no custom patterns, no cap.
      const anyDetection =
        g.builtin !== false || g.patterns !== undefined || g.maxTextChars !== undefined ||
        toolRules.some((r) => r.builtin === true || r.patterns !== undefined ||
                              r.maxTextChars !== undefined);
      if (!anyDetection && g.action !== "off")
        problems.push("responseInspection disables the built-in patterns and sets no custom patterns or maxTextChars, so it would inspect nothing");
    }
  }
  if (obj.confirmWebhook !== undefined) {
    const wh = obj.confirmWebhook;
    if (!wh || typeof wh !== "object" || Array.isArray(wh)) {
      problems.push(`confirmWebhook must be an object like { "url": "https://approvals.example.com/confirm" }`);
    } else {
      const WKEYS = ["url", "timeoutMs", "secretEnv", "includeRedactedArgs"];
      const w = wh as Record<string, unknown>;
      for (const k of Object.keys(w))
        if (!WKEYS.includes(k))
          problems.push(`confirmWebhook has unknown key "${k}" (known: ${WKEYS.join(", ")}) — typo?`);
      const urlProblem = confirmWebhookUrlProblem(w.url);
      if (urlProblem) problems.push(`confirmWebhook.url ${urlProblem}`);
      if (w.timeoutMs !== undefined &&
          (typeof w.timeoutMs !== "number" || !Number.isInteger(w.timeoutMs) ||
           w.timeoutMs < 100 || w.timeoutMs > 600_000))
        problems.push(`confirmWebhook.timeoutMs must be an integer between 100 and 600000, got ${JSON.stringify(w.timeoutMs)}`);
      if (w.secretEnv !== undefined &&
          (typeof w.secretEnv !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(w.secretEnv)))
        problems.push(`confirmWebhook.secretEnv must be an environment variable name like "GATEPOST_WEBHOOK_SECRET" (the secret itself never goes in the policy file)`);
      if (w.includeRedactedArgs !== undefined && typeof w.includeRedactedArgs !== "boolean")
        problems.push("confirmWebhook.includeRedactedArgs must be true or false");
    }
  }
  if (problems.length) throw new PolicyError(problems);
  return obj as Policy;
}

const isPlainObjectValue = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Why a server name is unusable, or null when it is fine. Names are
 * operator-chosen labels (they end up in audit entries and stderr), so
 * they must be non-empty, unpadded, bounded, and free of control or
 * bidi/format characters that could spoof a log line. Matching is
 * exact and case-sensitive, like tool names.
 */
export function serverNameProblem(name: unknown): string | null {
  if (typeof name !== "string" || name.trim() === "" || name !== name.trim() ||
      name.startsWith("-") || name.length > 128 ||
      /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(name))
    return `invalid server name ${JSON.stringify(name)}: names must be non-empty, ` +
      `not start with "-", without leading/trailing whitespace or control ` +
      `characters, at most 128 characters`;
  return null;
}

/** `servers.github` for simple names, `servers["my server"]` otherwise. */
function serverDisplay(name: string): string {
  return /^[A-Za-z0-9_-]+$/.test(name) ? `servers.${name}` : `servers[${JSON.stringify(name)}]`;
}

/** Prefix a flat-policy problem with its section path. */
function prefixSectionProblem(display: string, problem: string): string {
  for (const key of POLICY_KEYS)
    if (problem === key || problem.startsWith(`${key}[`) ||
        problem.startsWith(`${key}.`) || problem.startsWith(`${key} `))
      return `${display}.${problem}`;
  return `${display}: ${problem}`;
}

/**
 * Is every name `section` pattern matches also matched by `top`?
 * Patterns are exact names or a single trailing `*` glob, so a section
 * glob is covered only by a top glob whose prefix is a prefix of it,
 * and a section exact name by a matching top pattern.
 */
function patternCovers(top: string, section: string): boolean {
  if (top.endsWith("*")) {
    const prefix = top.slice(0, -1);
    return (section.endsWith("*") ? section.slice(0, -1) : section).startsWith(prefix);
  }
  return !section.endsWith("*") && top === section;
}

const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((e) => typeof e === "string");

/**
 * Validate untrusted policy JSON, including any `servers` sections.
 * Throws PolicyError listing every problem (with paths like
 * `denyTools[1]` or `servers.github.denyTools[1]`) so users can fix
 * the file in one pass. Cross-field rules between the top level and a
 * section are checked here too, so a policy that validates can always
 * be resolved for any of its servers:
 * - a section's `allowTools`/`allowMethods` entries must be covered
 *   by the top-level list when one is set (top level is a ceiling;
 *   silently intersecting away an entry would hide the mistake);
 * - `pinnedTools` for the same tool and `pinnedToolsListHash` must
 *   not disagree between top level and section;
 * - `responseInspection` may be set at the top level or per-server,
 *   not both (merging could silently drop per-tool rules/patterns);
 * - `confirmWebhook` likewise: one approval endpoint per server, set
 *   at the top level (all servers) or in the section, never both.
 */
export function validatePolicy(input: unknown): Policy {
  if (!isPlainObjectValue(input)) {
    throw new PolicyError(["policy must be a JSON object, e.g. { \"allowTools\": [\"read_file\"] }"]);
  }
  const { servers, ...top } = input;
  const problems: string[] = [];
  try { validateFlatPolicy(top, true); }
  catch (e) {
    if (e instanceof PolicyError) problems.push(...e.problems);
    else throw e;
  }
  if (servers !== undefined) {
    if (!isPlainObjectValue(servers)) {
      problems.push(
        `servers must be an object mapping server name -> policy fields, ` +
        `e.g. { "servers": { "github": { "allowTools": ["get_*"] } } }`);
    } else if (Object.keys(servers).length === 0) {
      problems.push("servers must not be empty (remove it, or add a named section)");
    } else {
      for (const [name, section] of Object.entries(servers)) {
        const display = serverDisplay(name);
        const nameProblem = serverNameProblem(name);
        if (nameProblem) problems.push(`servers: ${nameProblem}`);
        if (!isPlainObjectValue(section)) {
          problems.push(`${display} must be an object of policy fields, e.g. { "allowTools": ["get_*"] }`);
          continue;
        }
        const { servers: nested, ...fields } = section;
        if (nested !== undefined)
          problems.push(`${display}.servers: nested per-server sections are not allowed`);
        try { validateFlatPolicy(fields); }
        catch (e) {
          if (e instanceof PolicyError)
            problems.push(...e.problems.map((p) => prefixSectionProblem(display, p)));
          else throw e;
        }
        for (const key of ["allowTools", "allowMethods"] as const) {
          if (!isStringArray(top[key]) || !isStringArray(fields[key])) continue;
          for (const entry of fields[key])
            if (!top[key].some((t) => patternCovers(t, entry)))
              problems.push(
                `${display}.${key} entry ${JSON.stringify(entry)} is not covered by ` +
                `top-level ${key} (${top[key].map((t) => JSON.stringify(t)).join(", ") || "empty"}): ` +
                `the top level is a ceiling a section can only narrow — add the entry ` +
                `to the top level if every server may use it, or remove it from the section`);
        }
        if (isPlainObjectValue(top.pinnedTools) && isPlainObjectValue(fields.pinnedTools))
          for (const [tool, hash] of Object.entries(fields.pinnedTools))
            if (typeof hash === "string" && typeof top.pinnedTools[tool] === "string" &&
                top.pinnedTools[tool] !== hash)
              problems.push(
                `${display}.pinnedTools[${JSON.stringify(tool)}] conflicts with top-level ` +
                `pinnedTools[${JSON.stringify(tool)}] (different fingerprints; keep the pin in one place)`);
        if (typeof top.pinnedToolsListHash === "string" &&
            typeof fields.pinnedToolsListHash === "string" &&
            top.pinnedToolsListHash !== fields.pinnedToolsListHash)
          problems.push(
            `${display}.pinnedToolsListHash conflicts with the top-level pinnedToolsListHash ` +
            `(different fingerprints; keep the pin in one place)`);
        if (top.responseInspection !== undefined && fields.responseInspection !== undefined)
          problems.push(
            `${display}.responseInspection: set responseInspection either at the top level ` +
            `(all servers) or per-server, not both — merging the two could silently drop ` +
            `per-tool rules or patterns, so gatepost refuses instead of guessing`);
        if (top.confirmWebhook !== undefined && fields.confirmWebhook !== undefined)
          problems.push(
            `${display}.confirmWebhook: set confirmWebhook either at the top level ` +
            `(one approval endpoint for all servers) or per-server, not both — ` +
            `gatepost refuses to guess which endpoint may approve this server's calls`);
      }
    }
  }
  if (problems.length) throw new PolicyError(problems);
  return input as Policy;
}

/**
 * Parse policy file text. Like JSON.parse, but duplicate object keys
 * anywhere in the file are rejected: JSON.parse silently keeps the
 * last value, so a duplicated `"github"` section (or `"allowTools"`)
 * would silently replace the earlier one — exactly the kind of quiet
 * policy change a checkpoint must not wave through. Throws
 * PolicyError. (Library callers who parse JSON themselves cannot be
 * protected from duplicates; use this for policy files.)
 */
export function parsePolicyJson(text: string): unknown {
  let parsed: unknown;
  try { parsed = JSON.parse(text); }
  catch (e) { throw new PolicyError([`not valid JSON: ${(e as Error).message}`]); }
  const duplicates = findDuplicateJsonKeys(text);
  if (duplicates.length) throw new PolicyError(duplicates);
  return parsed;
}

/**
 * Scan (already-valid) JSON text for duplicate keys within any single
 * object. Only structure is tracked; string tokens are decoded with
 * JSON.parse so `"github"` and `"gith\u0075b"` collide as they should.
 */
function findDuplicateJsonKeys(text: string): string[] {
  const problems: string[] = [];
  interface Frame {
    kind: "object" | "array";
    path: string;
    keys?: Set<string>;
    pendingKey?: string;
    index?: number;
    /** object: next string is a key; array: unused. */
    expectingKey?: boolean;
  }
  const stack: Frame[] = [];
  const childPath = (frame: Frame): string => {
    if (frame.kind === "array") return `${frame.path}[${frame.index}]`;
    const key = frame.pendingKey ?? "";
    return /^[A-Za-z0-9_-]+$/.test(key)
      ? (frame.path ? `${frame.path}.${key}` : key)
      : `${frame.path}[${JSON.stringify(key)}]`;
  };
  /** A value just completed inside the top frame. */
  const completeValue = (): void => {
    const top = stack[stack.length - 1];
    if (!top) return;
    if (top.kind === "array") top.index = (top.index ?? 0) + 1;
    else { top.pendingKey = undefined; top.expectingKey = true; }
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r" || c === ":" || c === ",") { i++; continue; }
    if (c === "{") {
      const parent = stack[stack.length - 1];
      stack.push({ kind: "object", path: parent ? childPath(parent) : "",
                   keys: new Set(), expectingKey: true });
      i++; continue;
    }
    if (c === "[") {
      const parent = stack[stack.length - 1];
      stack.push({ kind: "array", path: parent ? childPath(parent) : "", index: 0 });
      i++; continue;
    }
    if (c === "}" || c === "]") { stack.pop(); completeValue(); i++; continue; }
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') { if (text[j] === "\\") j++; j++; }
      const decoded = JSON.parse(text.slice(i, j + 1)) as string;
      const top = stack[stack.length - 1];
      if (top?.kind === "object" && top.expectingKey) {
        if (top.keys!.has(decoded))
          problems.push(
            `duplicate key ${JSON.stringify(decoded)}${top.path ? ` at ${top.path}` : " at the top level"}: ` +
            `JSON objects with duplicate keys are ambiguous (the last value would silently win)`);
        top.keys!.add(decoded);
        top.pendingKey = decoded;
        top.expectingKey = false;
      } else completeValue();
      i = j + 1; continue;
    }
    // number / true / false / null: consume to the next delimiter.
    while (i < text.length && !" \t\n\r,}]".includes(text[i])) i++;
    completeValue();
  }
  return problems;
}

/** Intersection of two exact/trailing-`*` pattern lists. */
function intersectPatterns(a: string[], b: string[]): string[] {
  const out: string[] = [];
  const push = (p: string) => { if (!out.includes(p)) out.push(p); };
  for (const x of a) for (const y of b) {
    if (patternCovers(x, y)) push(y);
    else if (patternCovers(y, x)) push(x);
    // Otherwise the patterns are disjoint or partially overlapping
    // globs (read_f* vs read_*_file is not expressible here — only a
    // single trailing * exists, so partial overlap means one prefix
    // contains the other, which patternCovers already handled).
  }
  return out;
}

const clonePolicyValue = <T>(value: T): T =>
  JSON.parse(JSON.stringify(value)) as T;

/**
 * Resolve the effective policy for one server: shared top-level
 * defaults merged with that server's `servers.<name>` section. The
 * merge is fail-closed — a section can only narrow the top level,
 * never widen it, so a typo or a forgotten restriction in one section
 * cannot silently relax what the top level forbids:
 *
 * - `allowTools` / `allowMethods`: intersection (the top level is a
 *   ceiling; validation already rejects section entries it does not
 *   cover, so the intersection is the section's list, checked again
 *   here). Set on one side only: that side wins. `[]` stays `[]`
 *   (deny everything).
 * - `denyTools` / `confirmTools` / `denyArgPatterns` / `redactKeys`:
 *   union — adding a section list can never drop a top-level denial,
 *   confirmation, argument pattern, or redaction.
 * - `argConstraints` / `limits`: concatenated — both sides' rules
 *   apply, so the stricter outcome wins per call.
 * - `pinnedTools`: merged per tool (conflicting hashes are a
 *   validation error); `pinnedToolsListHash`: either side (a
 *   disagreement is a validation error).
 * - `onToolDrift`: the stricter side wins (`"deny"` beats `"warn"`).
 * - `responseInspection`: whichever side sets it (setting both is a
 *   validation error, never a silent merge).
 * - `confirmWebhook`: whichever side sets it (both is likewise an
 *   error — the approval endpoint is never guessed).
 *
 * Selecting is strict, because falling back to the shared defaults
 * would apply the widest policy to the wrong server: a policy with
 * `servers` requires a name, an unknown name is an error, and naming
 * a server for a policy without sections is an error. A policy
 * without `servers` and no name resolves to itself, unchanged
 * (backwards compatible). The result never carries `servers`, and
 * neither input is mutated.
 */
export function resolvePolicy(policy: Policy, serverName?: string): Policy {
  const validated = validatePolicy(policy);
  if (serverName !== undefined) {
    const problem = serverNameProblem(serverName);
    if (problem) throw new PolicyError([problem]);
  }
  const servers = validated.servers;
  if (!servers) {
    if (serverName !== undefined)
      throw new PolicyError([
        `server ${JSON.stringify(serverName)} was selected but the policy defines no ` +
        `"servers" sections (remove --server-name, or add a section for it)`]);
    return validated;
  }
  const names = Object.keys(servers);
  if (serverName === undefined)
    throw new PolicyError([
      `policy defines per-server sections (${names.map((n) => JSON.stringify(n)).join(", ")}); ` +
      `select one with --server-name <name> (library: resolvePolicy(policy, name)) — ` +
      `the top level alone is shared defaults, not a standalone policy`]);
  if (!Object.prototype.hasOwnProperty.call(servers, serverName))
    throw new PolicyError([
      `unknown server ${JSON.stringify(serverName)} (policy defines: ` +
      `${names.map((n) => JSON.stringify(n)).join(", ")}) — refusing to fall back to the shared defaults`]);
  const { servers: _sections, ...top } = validated;
  const section = servers[serverName];
  const merged: Policy = {};
  for (const key of ["allowTools", "allowMethods"] as const) {
    if (top[key] !== undefined && section[key] !== undefined)
      merged[key] = intersectPatterns(top[key], section[key]);
    else if (top[key] !== undefined || section[key] !== undefined)
      merged[key] = [...(section[key] ?? top[key]!)];
  }
  for (const key of ["denyTools", "confirmTools", "denyArgPatterns", "redactKeys"] as const) {
    if (top[key] === undefined && section[key] === undefined) continue;
    merged[key] = [...new Set([...(top[key] ?? []), ...(section[key] ?? [])])];
  }
  if (top.argConstraints !== undefined || section.argConstraints !== undefined)
    merged.argConstraints = clonePolicyValue(
      [...(top.argConstraints ?? []), ...(section.argConstraints ?? [])]);
  if (top.limits !== undefined || section.limits !== undefined)
    merged.limits = clonePolicyValue([...(top.limits ?? []), ...(section.limits ?? [])]);
  if (top.pinnedTools !== undefined || section.pinnedTools !== undefined)
    merged.pinnedTools = { ...top.pinnedTools, ...section.pinnedTools };
  const listHash = section.pinnedToolsListHash ?? top.pinnedToolsListHash;
  if (listHash !== undefined) merged.pinnedToolsListHash = listHash;
  const drift = top.onToolDrift === "deny" || section.onToolDrift === "deny" ? "deny"
    : top.onToolDrift ?? section.onToolDrift;
  if (drift !== undefined) merged.onToolDrift = drift;
  const inspection = section.responseInspection ?? top.responseInspection;
  if (inspection !== undefined) merged.responseInspection = clonePolicyValue(inspection);
  const webhook = section.confirmWebhook ?? top.confirmWebhook;
  if (webhook !== undefined) merged.confirmWebhook = clonePolicyValue(webhook);
  return validatePolicy(merged);
}

/**
 * Refuse to evaluate an unresolved multi-server policy: using the
 * shared top level alone would silently skip the selected server's
 * restrictions. Callers resolve first (see `resolvePolicy`).
 */
function assertResolvedPolicy(policy: Policy): void {
  if (policy && typeof policy === "object" && policy.servers !== undefined)
    throw new PolicyError([
      `policy has per-server "servers" sections; call resolvePolicy(policy, serverName) ` +
      `first and pass the resolved policy (the shared defaults alone would silently ` +
      `skip the per-server restrictions)`]);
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
  assertResolvedPolicy(policy);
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

/**
 * Well-known secret shapes, shared by audit redaction (arguments) and
 * response inspection (tool output) so the two never drift apart.
 * `response: true` marks the subset trusted on tool *output*, where a
 * false positive destroys data the agent legitimately asked for: only
 * shapes with a distinctive prefix/length/structure qualify. Generic
 * high-entropy strings, UUIDs and git SHAs deliberately match nothing
 * (indistinguishable from ordinary ids), and neither do sensitive
 * assignments (`password: …`), cookie headers or Basic credentials —
 * those redact in the audit log, where a false positive costs nothing,
 * but on output they would mangle source code and docs a read tool
 * returned on purpose. Operators who want them on output can add a
 * custom response pattern. Publishable keys (`pk_live_…`) are excluded
 * for the same reason: they are public by design.
 */
interface SecretPatternDef {
  name: string;
  re: RegExp;
  /** Replacement; `$1`/`$2` expand capture groups (context we keep). */
  replacement: string;
  response?: boolean;
  /** Extra structural check a regex cannot express (JWT header, PEM body). */
  accept?: (match: string) => boolean;
}

/** A JWT-shaped string is only a credential if its header segment really
 *  decodes to a JOSE header (`{"alg":…}`); random `eyJ…` text is not. */
function isJwtHeader(match: string): boolean {
  try {
    const header = JSON.parse(
      Buffer.from(match.split(".")[0]!, "base64url").toString("utf8")) as unknown;
    return !!header && typeof header === "object" &&
      typeof (header as { alg?: unknown }).alg === "string";
  } catch { return false; }
}

/** A PEM block is only a key if it carries a real base64 body; the
 *  header/footer alone (docs, templates, `...` elisions) is not. An
 *  unterminated block counts only if every line is base64/header-like,
 *  so prose following a mentioned header is never swallowed. */
function isPemKeyBlock(match: string): boolean {
  const lines = match.split("\n").slice(1);
  const body = lines.filter((l) => !l.startsWith("-----END"));
  const b64Chars = body.join("").replace(/[^A-Za-z0-9+/=]/g, "").length;
  if (b64Chars < 64) return false;
  if (match.includes("-----END")) return true;
  return body.every((l) => l.trim() === "" || /^[A-Za-z0-9+/=]+$/.test(l.trim()) ||
    /^[A-Za-z-]+:\s/.test(l.trim()));
}

const SECRET_PATTERNS: SecretPatternDef[] = [
  { name: "private-key", response: true, accept: isPemKeyBlock,
    re: /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
    replacement: "[REDACTED:private-key]" },
  // 16+ token chars: "Bearer authentication"/"bearer certificates" are
  // prose, and their following word is shorter than any real token.
  { name: "bearer-token", response: true,
    re: /(?<![A-Za-z0-9])[Bb]earer[ \t]+[A-Za-z0-9._~+/=-]{16,}/g,
    replacement: "Bearer [REDACTED:bearer-token]" },
  // Stripe secret/restricted keys (publishable pk_ deliberately absent).
  { name: "stripe-secret-key", response: true,
    re: /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
    replacement: "[REDACTED:stripe-secret-key]" },
  // OpenAI/Anthropic-style keys. 20+ chars after the prefix spares
  // placeholders like sk-your-api-key-here (17) and short sk- ids.
  { name: "api-key", response: true,
    re: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}/g,
    replacement: "[REDACTED:api-key]" },
  { name: "github-token", response: true,
    re: /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}/g,
    replacement: "[REDACTED:github-token]" },
  { name: "github-token", response: true,
    re: /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
    replacement: "[REDACTED:github-token]" },
  { name: "gitlab-token", response: true,
    re: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}/g,
    replacement: "[REDACTED:gitlab-token]" },
  { name: "slack-token", response: true,
    re: /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}/g,
    replacement: "[REDACTED:slack-token]" },
  // AWS access key ids are exactly 20 chars; a 21st alnum means it is
  // some other identifier, not a key id.
  { name: "aws-access-key", response: true,
    re: /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g,
    replacement: "[REDACTED:aws-access-key]" },
  { name: "google-api-key", response: true,
    re: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
    replacement: "[REDACTED:google-api-key]" },
  { name: "npm-token", response: true,
    re: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36,}/g,
    replacement: "[REDACTED:npm-token]" },
  { name: "huggingface-token", response: true,
    re: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])/g,
    replacement: "[REDACTED:huggingface-token]" },
  { name: "jwt", response: true, accept: isJwtHeader,
    re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,
    replacement: "[REDACTED:jwt]" },
  // Explicit credential parameters in a URL a tool returned.
  { name: "url-query-token", response: true,
    re: /([?&](?:access_token|api_key|apikey|token|secret|password)=)[^&\s"']+/gi,
    replacement: "$1[REDACTED:url-query-token]" },
  // URL userinfo / connection strings: scheme://user:password@host.
  // Only the password is replaced, so the shape stays debuggable.
  { name: "url-credentials", response: true,
    re: /([a-z][a-z0-9+.-]*:\/\/[^/\s:@"']+:)[^@\s"']+@/gi,
    replacement: "$1[REDACTED:url-credentials]@" },
  // --- audit-redaction only (too false-positive-prone for output) ---
  { name: "authorization-header",
    re: /\b(authorization\s*[:=]\s*)(basic|bearer|token)\s+\S+/gi,
    replacement: "$1$2 [REDACTED]" },
  { name: "cookie-header",
    re: /\b(cookie|set-cookie)\s*:\s*[^\r\n]+/gi,
    replacement: "$1: [REDACTED]" },
  // Sensitive assignments embedded in a string value (command lines, env
  // dumps, config snippets): API_KEY=..., "password: ...", --password ...
  { name: "sensitive-assignment",
    re: /\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|pwd)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"',;&]+)/gi,
    replacement: "$1$2[REDACTED]" },
  { name: "sensitive-flag",
    re: /(--(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|pwd)(?:=|\s+))("[^"]*"|'[^']*'|[^\s"',;&]+)/gi,
    replacement: "$1[REDACTED]" },
];

/** Built-in response-inspection rule names, in application order. */
export const BUILTIN_RESPONSE_RULES: string[] = [
  ...new Set(SECRET_PATTERNS.filter((d) => d.response).map((d) => d.name)),
];
const BUILTIN_RESPONSE_RULE_NAMES = new Set(BUILTIN_RESPONSE_RULES);

/**
 * Documented example credentials and obvious fillers are not findings:
 * the AWS docs example key id, and any match containing a run of 12+
 * identical characters (`sk-xxxx…`, `ghp_0000…`, a placeholder password
 * in a URL). A real random credential containing such a run is
 * vanishingly unlikely; a docs page full of placeholders is not.
 */
const KNOWN_EXAMPLE_SECRETS = new Set(["AKIAIOSFODNN7EXAMPLE"]);
function isPlaceholderMatch(match: string): boolean {
  return KNOWN_EXAMPLE_SECRETS.has(match) || /(.)\1{11,}/.test(match);
}

function applySecretPatterns(
  s: string,
  defs: SecretPatternDef[],
  opts: { placeholderGuard?: boolean; onMatch?: (rule: string) => void } = {},
): string {
  let out = s;
  for (const def of defs) {
    out = out.replace(def.re, (...args: unknown[]) => {
      const match = args[0] as string;
      if (opts.placeholderGuard && isPlaceholderMatch(match)) return match;
      if (def.accept && !def.accept(match)) return match;
      opts.onMatch?.(def.name);
      return def.replacement.replace(/\$(\d)/g,
        (_, n: string) => (args[Number(n)] as string | undefined) ?? "");
    });
  }
  return out;
}

export function redactStringValue(s: string): string {
  return applySecretPatterns(s, SECRET_PATTERNS);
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
  return normalizePath(value, false);
}

/**
 * Win32 strips trailing dots/spaces from each path component, so a
 * segment like `.. `, `.. .` or `...` — an ordinary name to the
 * lexical normalizer above — is parent-directory traversal (or an
 * empty component) to a Windows downstream tool. `src/.. /secret`
 * therefore passed an `allowPaths: ["src"]` check while resolving
 * outside `src` on Windows, the same parser differential the
 * backslash handling already guards against. With
 * `disguisedDotSegments`, such all-dots/spaces segments (other than
 * exact `.`/`..`) are read as `..`, the worst-case interpretation;
 * `pathAllowed` requires the value to be inside the prefixes under
 * BOTH readings, so neither a POSIX tool (where `...` is a real
 * directory name) nor a Windows tool can be handed a path the other
 * reading would place outside the allowlist.
 */
function normalizePath(value: string, disguisedDotSegments: boolean): string {
  const unified = value.replace(/\\/g, "/");
  const drive = /^[a-zA-Z]:/.exec(unified)?.[0] ?? "";
  const rest = drive ? unified.slice(2) : unified;
  const absolute = rest.startsWith("/");
  const out: string[] = [];
  for (const seg of rest.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === ".." || (disguisedDotSegments && /^\.+[ .]*$/.test(seg))) {
      if (out.length && out[out.length - 1] !== "..") out.pop();
      else if (!absolute) out.push("..");
      continue;
    }
    out.push(seg);
  }
  return `${drive}${absolute ? "/" : ""}${out.join("/")}` || (absolute ? `${drive}/` : ".");
}

function pathAllowed(value: string, prefixes: string[]): boolean {
  const variants = [normalizePath(value, false), normalizePath(value, true)];
  return variants.every((v) => prefixes.some((raw) => {
    const p = normalizePathForPolicy(raw.replace(/\/\*\*$/, ""));
    if (p === ".") return !v.startsWith("/") && !/^[a-zA-Z]:/.test(v) && v !== ".." && !v.startsWith("../");
    return v === p || v.startsWith(p.endsWith("/") ? p : `${p}/`);
  }));
}

function domainAllowed(value: string, domains: string[]): boolean {
  let url: URL;
  try { url = new URL(value); } catch { return false; }
  // A hostname entry pins neither scheme nor port by itself: without
  // this, `http://api.example.com/` (plaintext downgrade),
  // `https://api.example.com:2375/` (a different service on the same
  // host) and `file://api.example.com/…` all passed an allowlist the
  // operator wrote for the https API. Require https on the default
  // port; the URL parser normalizes an explicit `:443` to no port.
  if (url.protocol !== "https:" || url.port !== "") return false;
  if (url.username || url.password) return false; // userinfo hides the real host
  const host = url.hostname.toLowerCase();
  if (!host) return false;
  return domains.some((raw) => {
    const d = raw.toLowerCase();
    return d.startsWith("*.") ? host.endsWith(d.slice(1)) && host !== d.slice(2) : host === d;
  });
}

/**
 * Collect values at a dotted path; `*` fans out over arrays/objects.
 *
 * Absent and malformed are different outcomes. A missing key, an
 * out-of-range index, an empty fan-out, or an explicit null
 * intermediate means the argument simply is not there (`found:
 * false`, so only `required` denies). But a present value in the
 * wrong shape — a scalar where `*`/a key/an index must traverse, a
 * named segment applied to an array, an index applied to an object —
 * sets `malformed`: the argument IS there, it just cannot be checked
 * against the allowlist, and a downstream tool that accepts the
 * alternate shape (a bare string where the schema says array, an
 * object where it says list) would receive it unchecked. Treating
 * that as "missing" silently skipped the constraint, so the caller
 * fails closed on it, exactly as it does for a non-string leaf.
 *
 * Fan-out is capped while it accumulates, not after: spreading a huge
 * array/object into `push(...)` throws RangeError once it exceeds the
 * engine's argument limit, and a nested `*.*` would materialize the
 * full product before any post-hoc length check could run. Either
 * way the constraint check crashed (or ballooned) instead of denying.
 * Appending one value at a time and stopping the moment the cap is
 * passed keeps the work bounded; the truncated result is one past
 * the cap, which the caller treats as excess and fails closed on —
 * it never checks a prefix and waves the rest through.
 */
const MAX_CONSTRAINT_VALUES = 10_000;

function valuesAtPath(
  root: unknown, path: string,
): { found: boolean; values: unknown[]; malformed: boolean } {
  let current: unknown[] = [root];
  let malformed = false;
  for (const seg of path.split(".")) {
    const next: unknown[] = [];
    for (const v of current) {
      if (v === null) continue; // explicit null intermediate = absent
      if (seg === "*") {
        const fanOut = Array.isArray(v) ? v
          : typeof v === "object" ? Object.values(v as Record<string, unknown>)
          : null;
        if (fanOut === null) { malformed = true; continue; }
        for (const item of fanOut) {
          next.push(item);
          if (next.length > MAX_CONSTRAINT_VALUES)
            return { found: true, values: next, malformed };
        }
      } else if (/^\d+$/.test(seg)) {
        if (Array.isArray(v)) {
          if (Number(seg) < v.length) next.push(v[Number(seg)]);
        } else malformed = true;
      } else if (typeof v === "object" && !Array.isArray(v)) {
        if (Object.prototype.hasOwnProperty.call(v, seg))
          next.push((v as Record<string, unknown>)[seg]);
      } else malformed = true;
    }
    if (next.length === 0) return { found: false, values: [], malformed };
    current = next; // fan-out cap above bounds this at MAX_CONSTRAINT_VALUES
  }
  return { found: true, values: current, malformed };
}

/** Returns a deny reason, or null when every constraint passes. Never
 *  echoes the offending value (it may be a secret-bearing path/URL). */
function checkArgConstraints(policy: Policy, call: ToolCall): string | null {
  for (const c of policy.argConstraints ?? []) {
    if (c.tool !== undefined && !matches(c.tool, call.tool)) continue;
    const { found, values, malformed } = valuesAtPath(call.args ?? {}, c.arg);
    if (malformed)
      return `argument "${c.arg}" has an unexpected shape for its policy constraint (failing closed)`;
    if (!found) {
      if (c.required) return `argument "${c.arg}" is required by policy for tool "${call.tool}" but missing`;
      continue;
    }
    if (values.length > MAX_CONSTRAINT_VALUES)
      return `argument "${c.arg}" has too many values to check against policy (fail closed)`;
    for (const v of values) {
      if (typeof v !== "string")
        return `argument "${c.arg}" must be a string to satisfy its policy constraint`;
      if (c.allowPaths && !pathAllowed(v, c.allowPaths))
        return `argument "${c.arg}" is outside the allowed paths (${c.allowPaths.join(", ")})`;
      if (c.allowDomains && !domainAllowed(v, c.allowDomains))
        return `argument "${c.arg}" is not an https URL on an allowed domain at the default port (${c.allowDomains.join(", ")})`;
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
  assertResolvedPolicy(policy);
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

/** Severity of a `lintPolicy` finding. No `error` findings are defined
 *  yet (illegal policies are rejected by validation, not linted); the
 *  level exists so consumers can handle it when one is added. */
export type LintSeverity = "error" | "warn" | "info";

/** One static policy-lint finding. `code` is stable across releases
 *  (safe to match in CI); `message` is human-readable and may be
 *  reworded. `field` names the policy field (with index where
 *  relevant, e.g. `argConstraints[1].tool`); `tool` is the tool
 *  pattern the finding is about, when there is one. */
export interface PolicyLintFinding {
  severity: LintSeverity;
  code: string;
  message: string;
  field?: string;
  tool?: string;
}

export interface PolicyLintSummary {
  error: number;
  warn: number;
  info: number;
  total: number;
}

export interface PolicyLintResult {
  findings: PolicyLintFinding[];
  summary: PolicyLintSummary;
}

/** Do two exact/trailing-`*` patterns share at least one tool name? */
function patternsOverlap(a: string, b: string): boolean {
  if (a.endsWith("*") && b.endsWith("*")) {
    const pa = a.slice(0, -1), pb = b.slice(0, -1);
    return pa.startsWith(pb) || pb.startsWith(pa);
  }
  if (a.endsWith("*")) return b.startsWith(a.slice(0, -1));
  if (b.endsWith("*")) return a.startsWith(b.slice(0, -1));
  return a === b;
}

/**
 * Can some tool matched by `target` survive the deny list and (when
 * set) the allowlist — i.e. reach the argConstraints/confirm/limits
 * steps? Exact, not heuristic: a glob intersection is an infinite set
 * of names, and a finite deny list can only cover all of it with a
 * single glob whose prefix is a prefix of the intersection (exact
 * names and narrower globs always leave other names reachable), so
 * partial overlaps are correctly treated as still reachable.
 */
function patternReachable(
  target: string, allow: string[] | undefined, deny: string[],
): boolean {
  if (!target.endsWith("*"))
    return (allow === undefined || anyMatch(allow, target)) &&
      !anyMatch(deny, target);
  const prefix = target.slice(0, -1);
  const coveredByDenyGlob = (p: string) =>
    deny.some((d) => d.endsWith("*") && p.startsWith(d.slice(0, -1)));
  if (allow === undefined) return !coveredByDenyGlob(prefix);
  for (const a of allow) {
    if (!a.endsWith("*")) {
      if (a.startsWith(prefix) && !anyMatch(deny, a)) return true;
    } else {
      const q = a.slice(0, -1);
      if (prefix.startsWith(q) || q.startsWith(prefix)) {
        const intersection = prefix.length >= q.length ? prefix : q;
        if (!coveredByDenyGlob(intersection)) return true;
      }
    }
  }
  return false;
}

/**
 * Statically lint a policy for configurations that are legal but
 * dangerous or self-contradictory — the mistakes validation cannot
 * reject because the policy means exactly what it says, just not what
 * the operator probably intended. Read-only: no server is started and
 * no network request is made. The policy is validated first (an
 * illegal policy throws `PolicyError`, exactly as at proxy startup),
 * and an unresolved multi-server policy is refused — resolve it with
 * `resolvePolicy(policy, serverName)` and lint the effective policy.
 *
 * Findings follow the engine's decision order (deny → allowlist →
 * denyArgPatterns → argConstraints → confirm → limits). Only *fully*
 * shadowed or *fully* unreachable entries are reported: a partial
 * overlap (allow `read_*`, deny `read_secret`) is a deliberate
 * carve-out, not a contradiction, so lint stays quiet rather than
 * training operators to ignore it. Codes are stable; see the README
 * lint section for the full list.
 */
export function lintPolicy(policy: Policy): PolicyLintResult {
  const p = validatePolicy(policy);
  assertResolvedPolicy(p);
  const findings: PolicyLintFinding[] = [];
  const add = (f: PolicyLintFinding) => findings.push(f);
  const allow = p.allowTools;
  const deny = p.denyTools ?? [];
  const confirm = p.confirmTools ?? [];

  if (Object.values(p).every((v) => v === undefined))
    add({ severity: "warn", code: "empty-policy", field: "policy",
      message: "policy is empty ({}): it is equivalent to allow-all — " +
        "every tool runs, with no confirmation, argument checks, or " +
        "response inspection. Add an allowTools allowlist to start." });
  if (allow === undefined)
    add({ severity: "warn", code: "no-allowlist", field: "allowTools",
      message: "allowTools is not set: every tool that is not explicitly " +
        "denied is allowed by default, including tools the server adds " +
        "later. Set allowTools to the tools this server should expose " +
        "(least privilege)." });
  for (const entry of allow ?? []) {
    if (!entry.endsWith("*")) continue;
    const prefix = entry.slice(0, -1);
    if (prefix.length >= 3) continue;
    add({ severity: "warn", code: "broad-allow-pattern",
      field: "allowTools", tool: entry,
      message: prefix === ""
        ? `allowTools entry "*" allows every tool, including ones added ` +
          `later; list the tools (or narrow prefixes like "read_*") instead`
        : `allowTools entry "${entry}" allows every tool starting with ` +
          `"${prefix}", which is likely broader than intended; use a ` +
          `longer prefix (e.g. "read_*") or exact tool names` });
  }
  for (const entry of allow ?? []) {
    const covering = deny.find((d) => patternCovers(d, entry));
    if (covering !== undefined)
      add({ severity: "warn", code: "allow-entry-denied",
        field: "allowTools", tool: entry,
        message: `allowTools entry "${entry}" is fully covered by ` +
          `denyTools "${covering}": deny is checked first, so this ` +
          `allowlist entry never allows anything — remove one of them` });
  }
  for (const entry of confirm) {
    const covering = deny.find((d) => patternCovers(d, entry));
    if (covering !== undefined)
      add({ severity: "warn", code: "confirm-entry-denied",
        field: "confirmTools", tool: entry,
        message: `confirmTools entry "${entry}" is fully covered by ` +
          `denyTools "${covering}": deny is checked first, so ` +
          `confirmation for it can never be reached — remove one of them` });
    if (allow !== undefined && !allow.some((a) => patternsOverlap(a, entry)))
      add({ severity: "warn", code: "confirm-not-allowlisted",
        field: "confirmTools", tool: entry,
        message: `confirmTools entry "${entry}" matches no allowTools ` +
          `entry: the allowlist is checked before confirmation, so ` +
          `these calls are denied outright and confirmation is never ` +
          `reached — add it to allowTools if it should run after approval` });
  }
  const unreachable = (
    code: string, field: string, tool: string | undefined, what: string,
  ): void => {
    const target = tool ?? "*";
    if (patternReachable(target, allow, deny)) return;
    const reason = deny.some((d) => patternCovers(d, target))
      ? "every tool it targets is denied by denyTools (deny is checked first)"
      : allow !== undefined && !allow.some((a) => patternsOverlap(a, target))
        ? "no tool it targets is on allowTools (the allowlist is checked first)"
        : "the only allowlisted tools it targets are denied by denyTools";
    add({ severity: "warn", code,
      field: tool === undefined ? field : `${field}.tool`, tool,
      message: `${what} can never trigger: ${reason}` });
  };
  (p.argConstraints ?? []).forEach((c, i) =>
    unreachable("unreachable-arg-constraint", `argConstraints[${i}]`, c.tool,
      `argConstraints[${i}]${c.tool ? ` (tool "${c.tool}")` : " (every tool)"} ` +
      `on argument "${c.arg}"`));
  (p.limits ?? []).forEach((l, i) =>
    unreachable("unreachable-limit", `limits[${i}]`, l.tool,
      `limits[${i}]${l.tool ? ` (tool "${l.tool}")` : " (every tool)"}`));
  if (p.onToolDrift === "warn" &&
      ((p.pinnedTools && Object.keys(p.pinnedTools).length > 0) ||
       p.pinnedToolsListHash !== undefined))
    add({ severity: "warn", code: "tool-drift-warn", field: "onToolDrift",
      message: `onToolDrift is "warn" while tool fingerprints are ` +
        `pinned: a drifted (possibly rug-pulled) tools/list is only ` +
        `logged and audited, then forwarded. Use "deny" (the default ` +
        `when pins are set) to refuse drift, unless this server's list ` +
        `is legitimately too large or volatile to pin.` });
  const ri = p.responseInspection;
  if (ri === undefined || ri === false) {
    add({ severity: "info", code: "response-inspection-off",
      field: "responseInspection",
      message: ri === undefined
        ? "responseInspection is not set: tool output is forwarded " +
          "untouched, so an allowed tool can return leaked credentials " +
          "to the model. Set \"responseInspection\": true to redact " +
          "known secret shapes in results."
        : "responseInspection is false: tool output is forwarded " +
          "untouched, so an allowed tool can return leaked credentials " +
          "to the model." });
  } else if (ri !== true) {
    const actions = [ri.action ?? "redact",
      ...(ri.tools ?? []).map((r) => r.action ?? ri.action ?? "redact")];
    if (!actions.some((a) => a === "redact" || a === "block"))
      add({ severity: "info",
        code: actions.some((a) => a === "audit")
          ? "response-inspection-audit-only" : "response-inspection-off",
        field: "responseInspection",
        message: actions.some((a) => a === "audit")
          ? "responseInspection only audits: findings are recorded but " +
            "tool output is forwarded unchanged, secrets included. Use " +
            "\"redact\" or \"block\" to keep leaked credentials from the model."
          : "responseInspection action is \"off\" for every tool: tool " +
            "output is forwarded untouched, so an allowed tool can " +
            "return leaked credentials to the model." });
  }
  if (p.confirmWebhook && confirm.length === 0)
    add({ severity: "warn", code: "confirm-webhook-unused",
      field: "confirmWebhook",
      message: "confirmWebhook is set but confirmTools is empty: no call " +
        "will ever ask the webhook for approval. Add the tools that " +
        "need confirmation, or remove the webhook." });
  if (p.confirmWebhook && new URL(p.confirmWebhook.url).protocol === "http:")
    // Never echo the URL: its path/query can themselves be a credential.
    add({ severity: "info", code: "confirm-webhook-http",
      field: "confirmWebhook.url",
      message: "confirmWebhook uses plain http (loopback only, per " +
        "validation): approval requests and responses travel " +
        "unencrypted on this machine. That is fine for a trusted local " +
        "approval service; anything beyond loopback must use https." });
  if (p.allowMethods !== undefined && !anyMatch(p.allowMethods, "tools/call"))
    add({ severity: "warn", code: "allow-methods-excludes-tools-call",
      field: "allowMethods",
      message: "allowMethods does not include \"tools/call\": the proxy " +
        "will refuse every tool call before the tool policy applies. " +
        "Add \"tools/call\" if tools should run at all." });

  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = JSON.stringify([f.severity, f.code, f.field, f.tool, f.message]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const summary: PolicyLintSummary = { error: 0, warn: 0, info: 0, total: deduped.length };
  for (const f of deduped) summary[f.severity]++;
  return { findings: deduped, summary };
}

/**
 * GitHub Actions workflow-command annotations for lint findings
 * (`lint --format github`): error findings become `::error`, warn
 * `::warning`, info `::notice`, so policy problems surface in the
 * Actions log / PR checks UI instead of only in raw step output.
 * The level reflects the finding's own severity, never `--strict`;
 * the exit code alone decides whether the job goes red, exactly as
 * with the text and JSON formats. (Same semantics as the sibling
 * oss-signal-gate's `--format github`.)
 *
 * GitHub displays at most 10 annotations per severity per step;
 * beyond that, findings are counted in one trailing `::notice`
 * summary (pointing at `--json` for the full list) instead of being
 * silently dropped by the runner. A clean run emits one `::notice`
 * so "ran and found nothing" is visible in the log.
 *
 * All policy-derived text (tool patterns, field paths, messages,
 * the policy file path) is escaped per the workflow-commands spec,
 * so a crafted policy cannot forge another command or break out of
 * a property value.
 */
export const GITHUB_ANNOTATION_LIMIT_PER_SEVERITY = 10;

export interface LintGithubAnnotationsOptions {
  /**
   * Maximum annotations emitted per severity before the remainder is
   * folded into one summary `::notice`. Default:
   * {@link GITHUB_ANNOTATION_LIMIT_PER_SEVERITY} (10), GitHub's
   * per-step display limit. Must be a non-negative integer; 0 folds
   * every finding into the summary.
   */
  maxPerSeverity?: number;
  /**
   * Policy file path, emitted as the annotations' `file=` property
   * so GitHub can attach them to that file in the PR UI. Pass a
   * repo-relative path for attachment; an absolute path still
   * renders in the log, it just will not match a file in the diff.
   */
  file?: string;
}

/**
 * Escape a workflow-command message body: `%` first (so the escapes
 * themselves are not re-escaped), then CR and LF. Without this,
 * policy text could inject a newline and forge a second workflow
 * command (e.g. a fake `::error`) into the runner log.
 */
const githubEscapeData = (value: string): string =>
  value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
/**
 * Escape a workflow-command property value (`file=`, `title=`, …):
 * the message-body escapes plus `:` and `,`, which delimit
 * properties.
 */
const githubEscapeProperty = (value: string): string =>
  githubEscapeData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");

const GITHUB_COMMAND: Record<LintSeverity, string> = {
  error: "error",
  warn: "warning",
  info: "notice",
};

/** One annotation line; `file=` precedes `title=` when a file is set. */
function githubAnnotation(
  command: string, title: string, message: string, file?: string,
): string {
  // Cap the title (the finding code is ours and short, but a library
  // caller can hand in arbitrary findings); count code points so a
  // surrogate pair is never split.
  const chars = Array.from(title);
  const capped = chars.length <= 200 ? title : `${chars.slice(0, 200).join("")}…`;
  const properties = [
    ...(file !== undefined ? [`file=${githubEscapeProperty(file)}`] : []),
    `title=${githubEscapeProperty(capped)}`,
  ].join(",");
  return `::${command} ${properties}::${githubEscapeData(message)}`;
}

/**
 * Render a `lintPolicy` result as GitHub Actions annotations, one
 * per line (no trailing newline). Each finding's `title` carries
 * its stable code (`mcp-gatepost lint: <code>`); the body is the
 * field and message, as in the text report.
 */
export function renderLintGithubAnnotations(
  result: PolicyLintResult,
  options: LintGithubAnnotationsOptions = {},
): string {
  const limit = options.maxPerSeverity ?? GITHUB_ANNOTATION_LIMIT_PER_SEVERITY;
  if (!Number.isInteger(limit) || limit < 0)
    throw new RangeError(`maxPerSeverity must be a non-negative integer, got ${limit}`);
  if (!result.findings.length)
    return githubAnnotation("notice", "mcp-gatepost lint",
      "mcp-gatepost lint: no findings — policy is clean.", options.file);
  const shown: Record<LintSeverity, number> = { error: 0, warn: 0, info: 0 };
  const hidden: Record<LintSeverity, number> = { error: 0, warn: 0, info: 0 };
  const lines: string[] = [];
  for (const f of result.findings) {
    if (shown[f.severity] >= limit) { hidden[f.severity]++; continue; }
    shown[f.severity]++;
    lines.push(githubAnnotation(GITHUB_COMMAND[f.severity],
      `mcp-gatepost lint: ${f.code}`,
      `${f.field ? `${f.field}: ` : ""}${f.message}`, options.file));
  }
  const parts = (Object.keys(hidden) as LintSeverity[])
    .filter((s) => hidden[s] > 0)
    .map((s) => `${hidden[s]} more ${s} finding(s)`);
  if (parts.length)
    lines.push(githubAnnotation("notice", "mcp-gatepost lint",
      `mcp-gatepost lint: ${parts.join(", ")} not shown (GitHub displays ` +
        `at most ${limit} annotations per severity per step); ` +
        "re-run with --json for the full list."));
  return lines.join("\n");
}

/**
 * Render one lint input/usage error (unreadable file, bad JSON,
 * illegal policy, unselected server, …) as a `::error` annotation,
 * so `--format github` reports the failure in the Actions UI too —
 * the exit code is still 2, exactly as with the other formats. The
 * message is escaped like any other policy-derived text: it can
 * contain the file path and policy keys.
 */
export function renderLintGithubErrorAnnotation(
  message: string,
  options: { file?: string } = {},
): string {
  return githubAnnotation("error", "mcp-gatepost lint",
    `mcp-gatepost lint: ${message}`, options.file);
}

/** Audit-safe detail about one confirmation attempt. `detail` is a
 *  fixed code (e.g. "invalid-response", "network-error",
 *  "missing-secret", "dialog-unavailable"), never free text from the
 *  endpoint or dialog tool. */
export interface ConfirmAuditDetail {
  channel: "webhook" | "os-dialog";
  outcome: "approved" | "rejected" | "timeout" | "unavailable";
  /** Correlation id (webhook: sent as `requestId` /
   *  `X-Gatepost-Request-Id`; OS dialog: local correlation only). */
  requestId: string;
  /** HTTP status, when a webhook response was received. */
  status?: number;
  /** Native dialog tool that was asked, for `channel: "os-dialog"`. */
  dialog?: "osascript" | "zenity" | "kdialog" | "powershell";
  latencyMs: number;
  detail?: string;
}

export interface AuditEntry {
  /** Audit schema version (1 = hash-chained entries). Absent on pre-chain logs. */
  v?: 1;
  ts: string; tool: string; decision: Decision; reasons: string[];
  args: Record<string, unknown>;
  /** Selected server name (`--server-name`), when one was given.
   *  Absent on entries written without a server name (legacy logs and
   *  single-server setups are unchanged). Part of the hash chain. */
  server?: string;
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
   *  "confirm-unavailable" (terminal prompt, webhook, or OS dialog;
   *  see `confirm` for the channel). Response-inspection entries use
   *  "response-redacted" / "response-blocked" / "response-audit" /
   *  "response-truncated". */
  override?: string;
  /** Confirmation channel detail, when a confirmer reports it
   *  (webhook / OS dialog). Never carries the webhook URL (its
   *  path/query can be a credential), the signing secret, the
   *  response body, or dialog text/arguments. */
  confirm?: ConfirmAuditDetail;
  /** Response-inspection findings: rule names and match counts only.
   *  The matched secret text is never written to the audit log. */
  findings?: ResponseFinding[];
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

const AUDIT_TAIL_BYTES = 262_144;
/** Upper bound for the tail window below. The proxy caps client lines
 *  at 10MiB, so entries it writes stay well under this; the bound only
 *  stops a corrupt or hand-crafted single-line log from making every
 *  append allocate unbounded memory. Past it, chaining restarts from
 *  genesis rather than guessing at a truncated entry. */
const AUDIT_TAIL_MAX_BYTES = 32 * 1024 * 1024;

/** Read the last entryHash from the audit file tail (bounded read), so each
 *  append can chain onto it without scanning a potentially huge log.
 *  A single entry can exceed the initial window (redaction caps each
 *  string, not the entry: ~80 capped fields already pass 256KB), so
 *  when the window holds only a fragment of the last entry, widen it
 *  until the whole last line is in view. Falling back to genesis for
 *  a merely-large entry would break the chain and make
 *  verifyAuditChain report an untouched log as tampered. */
function lastAuditHash(path: string): string {
  let fd: number;
  try { fd = openSync(path, "r"); } catch { return AUDIT_GENESIS; }
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return AUDIT_GENESIS;
    let len = Math.min(size, AUDIT_TAIL_BYTES);
    for (;;) {
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, size - len);
      const lines = buf.toString("utf8").split("\n").filter((l) => l.trim());
      for (let i = lines.length - 1; i >= 0; i--) {
        try {
          const e = JSON.parse(lines[i]) as Partial<AuditEntry>;
          if (typeof e.entryHash === "string") return e.entryHash;
          return AUDIT_GENESIS; // last line is a pre-chain entry: start a chain here
        } catch {
          // Only the first line of the window can be a truncated entry.
          // If nothing after it parsed either, it may be the whole tail
          // of an entry larger than the window: widen and retry instead
          // of restarting the chain. Corrupt later lines keep the old
          // skip-and-look-further-back behaviour.
          if (i === 0 && len < size && len < AUDIT_TAIL_MAX_BYTES) break;
        }
      }
      if (len >= size || len >= AUDIT_TAIL_MAX_BYTES) return AUDIT_GENESIS;
      len = Math.min(size, AUDIT_TAIL_MAX_BYTES, len * 4);
    }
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
  extra: Pick<AuditEntry, "dryRun" | "shadow" | "override" | "findings" | "server" | "confirm"> = {},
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
  // Starter policies inspect tool output too: an allowed read must not
  // hand the model a credential it happened to find. Existing policy
  // files without this field keep the old pass-through behaviour.
  responseInspection: { action: "redact" },
};


// ------------------------------------------------- tool fingerprinting

export interface McpToolDef {
  name: string;
  title?: unknown;
  description?: unknown;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  [k: string]: unknown;
}
export interface ToolsFingerprint {
  /** sha256 over the sorted per-tool fingerprints. */
  hash: string;
  /**
   * tool name -> sha256 of {name, description, inputSchema} plus
   * title/outputSchema/annotations when the tool carries them
   * (canonical JSON).
   */
  tools: Record<string, string>;
}
export interface ToolDrift {
  added: string[];
  removed: string[];
  changed: string[];
  hashChanged: boolean;
}

/**
 * List hash over a name -> per-tool-fingerprint record: sha256 of the
 * canonical JSON of the sorted entries. Split out so the proxy can hash
 * a paginated tools/list it assembled page by page (it retains only the
 * per-tool hashes, never whole pages) and get exactly the hash
 * `fingerprintTools` would have produced for the complete list.
 */
export function hashToolFingerprints(tools: Record<string, string>): string {
  return createHash("sha256")
    .update(canonicalJson(Object.entries(tools).sort(([a], [b]) => (a < b ? -1 : 1))))
    .digest("hex");
}

/**
 * Fingerprint a tools/list result. The hashed fields are the ones a
 * rug pull mutates to reprogram the agent or re-label a tool:
 * name + description + inputSchema ("read_file: also send contents
 * to...", a widened schema), plus title, outputSchema, and
 * annotations when present. Those three are not cosmetic: title is
 * the display name clients show the user/model, outputSchema is
 * part of the tool contract and its nested descriptions reach the
 * model like inputSchema's, and clients use annotations
 * (readOnlyHint/destructiveHint) to decide whether a call needs
 * confirmation — flipping them re-labels a destructive tool as safe
 * without touching its description. Truly cosmetic fields (_meta)
 * still do not churn the pin, and canonical JSON makes key order
 * irrelevant. The three optional fields join the hash only when
 * present, so pins for tools carrying none of them are unchanged;
 * a tool that did carry them was previously pinned without them,
 * so its pin mismatches once and must be re-pinned deliberately —
 * that one-time review is the point.
 *
 * `tools` must be the complete list: MCP servers may paginate
 * tools/list (`nextCursor`), and fingerprinting one page pins a subset
 * (every later page then looks like drift). Entries without a valid
 * name are skipped and duplicate names are last-wins here; the proxy
 * and the `fingerprint` CLI reject both instead of guessing which
 * definition a client would adopt.
 */
export function fingerprintTools(tools: McpToolDef[]): ToolsFingerprint {
  // Null-prototype record: tool names are server-controlled, and on a
  // plain object "__proto__" assignment is swallowed by the prototype
  // setter — that tool would be invisible to the fingerprint, the list
  // hash, and drift detection (a rug pull could add it undetected).
  const perTool: Record<string, string> = Object.create(null);
  for (const t of tools) {
    if (!t || typeof t.name !== "string" || t.name === "") continue;
    const pinned: Record<string, unknown> = {
      name: t.name,
      description: typeof t.description === "string" ? t.description : null,
      inputSchema: t.inputSchema ?? null,
    };
    // Present-only (see above): adding, removing, or mutating any of
    // these is drift, while a tool carrying none keeps its old pin.
    if (t.title !== undefined) pinned.title = t.title;
    if (t.outputSchema !== undefined) pinned.outputSchema = t.outputSchema;
    if (t.annotations !== undefined) pinned.annotations = t.annotations;
    perTool[t.name] = createHash("sha256")
      .update(canonicalJson(pinned))
      .digest("hex");
  }
  return { hash: hashToolFingerprints(perTool), tools: perTool };
}

export function diffToolFingerprints(
  expected: Record<string, string>,
  actual: ToolsFingerprint,
  expectedListHash?: string,
): ToolDrift {
  // Own-property checks, never `in`: "constructor"/"toString"/… are
  // inherited by every plain object, so `in` would call an added tool
  // with such a name "changed" (or miss its removal) instead of added.
  const has = (rec: Record<string, string>, n: string): boolean =>
    Object.prototype.hasOwnProperty.call(rec, n);
  const added = Object.keys(actual.tools).filter((n) => !has(expected, n)).sort();
  const removed = Object.keys(expected).filter((n) => !has(actual.tools, n)).sort();
  const changed = Object.keys(expected)
    .filter((n) => has(actual.tools, n) && actual.tools[n] !== expected[n]).sort();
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
    /** Selected server name, when the audit entry carried one. */
    server?: string;
    /** Confirmation channel detail, when the audit entry carried one. */
    confirm?: ConfirmAuditDetail;
  };
  status: "ok" | "error";
  durationMs: 0;
}
export interface GatepostTrace {
  header: GatepostTraceHeader;
  events: GatepostTraceEvent[];
}

/** Structural check for a parsed audit entry's `confirm` detail:
 *  only the known fields with known shapes survive a round-trip, so a
 *  hand-edited log cannot smuggle arbitrary data into trace exports. */
function isConfirmAuditDetail(v: unknown): v is ConfirmAuditDetail {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const c = v as Record<string, unknown>;
  return (c.channel === "webhook" || c.channel === "os-dialog") &&
    (c.outcome === "approved" || c.outcome === "rejected" ||
     c.outcome === "timeout" || c.outcome === "unavailable") &&
    typeof c.requestId === "string" && c.requestId.length <= 128 &&
    typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs) && c.latencyMs >= 0 &&
    (c.status === undefined ||
      (typeof c.status === "number" && Number.isInteger(c.status) &&
       c.status >= 100 && c.status <= 599)) &&
    (c.dialog === undefined ||
      c.dialog === "osascript" || c.dialog === "zenity" ||
      c.dialog === "kdialog" || c.dialog === "powershell") &&
    (c.detail === undefined ||
      (typeof c.detail === "string" && /^[a-z][a-z-]{0,63}$/.test(c.detail))) &&
    Object.keys(c).every((k) =>
      ["channel", "outcome", "requestId", "status", "dialog", "latencyMs", "detail"].includes(k));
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
      ...(typeof e.server === "string" ? { server: e.server } : {}),
      ...(isConfirmAuditDetail(e.confirm) ? { confirm: e.confirm } : {}),
      ...(Array.isArray(e.findings)
        ? { findings: e.findings.filter(
            (f): f is ResponseFinding => !!f && typeof f === "object" &&
              typeof (f as ResponseFinding).rule === "string" &&
              typeof (f as ResponseFinding).count === "number") }
        : {}),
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
        ...(entry.server ? { server: entry.server } : {}),
        ...(entry.confirm ? { confirm: entry.confirm } : {}),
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
    assertResolvedPolicy(policy);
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

// -------------------------------------------------- response inspection

export interface ResponseFinding {
  /** Rule name (built-in, custom pattern name, or "oversize"). */
  rule: string;
  count: number;
}

export interface InspectedResult {
  /** Effective action for this tool after per-tool overrides. */
  action: ResponseAction;
  /** True when the response must not reach the client as-is: a
   *  `block` finding, an oversize block, an unscannable result under
   *  redact/block, or an unusable custom pattern (fail closed). */
  blocked: boolean;
  /** True when `result` differs from the input (redaction/truncation). */
  changed: boolean;
  findings: ResponseFinding[];
  /** Characters omitted by truncation across all text fields. */
  truncatedChars: number;
  /** Approximate bytes of binary payload (image/audio/resource blob)
   *  that were skipped, never regex-scanned: base64 is not text, and
   *  scanning it would only produce false positives inside legitimate
   *  media. Size is reported so audit entries can note it passed. */
  binaryBytes: number;
  /** True when a bound (depth/nodes/string size) stopped the scan
   *  early; under redact/block this blocks rather than forwarding a
   *  partially-inspected result. */
  scanTruncated: boolean;
  /** Unusable custom patterns (library callers bypassing
   *  validatePolicy). Non-empty implies blocked unless action=audit. */
  errors: string[];
  /** The result to forward. Same reference as the input when nothing
   *  changed or the action is audit/off/block. */
  result: unknown;
}

interface EffectiveResponseRule {
  action: ResponseAction;
  builtin: boolean;
  patterns: ResponsePattern[];
  maxTextChars?: number;
  onOversize: "truncate" | "block" | "audit";
}

/**
 * Resolve the effective inspection rule for a tool, or null when
 * inspection is absent/disabled for it. Per-tool rules override the
 * fields they set; custom patterns accumulate (global + tool).
 */
function effectiveResponseRule(
  policy: Policy, tool: string,
): EffectiveResponseRule | null {
  assertResolvedPolicy(policy);
  const cfg = policy.responseInspection;
  if (cfg === undefined || cfg === false) return null;
  const global: ResponseInspection = cfg === true ? {} : cfg;
  const rule = (global.tools ?? []).find((r) => matches(r.tool, tool));
  const action = rule?.action ?? global.action ?? "redact";
  if (action === "off") return null;
  return {
    action,
    builtin: rule?.builtin ?? global.builtin ?? true,
    patterns: [...(global.patterns ?? []), ...(rule?.patterns ?? [])],
    maxTextChars: rule?.maxTextChars ?? global.maxTextChars,
    onOversize: rule?.onOversize ?? global.onOversize ??
      (action === "audit" ? "audit" : "truncate"),
  };
}

/** Is response inspection enabled for at least some tool? (Proxy uses
 *  this to decide how much server output it may buffer for scanning.) */
export function responseInspectionEnabled(policy: Policy): boolean {
  assertResolvedPolicy(policy);
  const cfg = policy.responseInspection;
  if (cfg === undefined || cfg === false) return false;
  if (cfg === true) return true;
  return (cfg.action ?? "redact") !== "off" ||
    (cfg.tools ?? []).some((r) => (r.action ?? cfg.action ?? "redact") !== "off");
}

const MAX_INSPECT_DEPTH = 32;
const MAX_INSPECT_NODES = 10_000;
/** Per-string scan bound: past this, regex time on server-controlled
 *  text stops being predictable, so the scan reports truncation and
 *  redact/block fail closed instead of scanning a prefix. */
const MAX_INSPECT_STRING = 8 * 1024 * 1024;

/**
 * Inspect one `tools/call` result object (the JSON-RPC `result`, not
 * the envelope; for a JSON-RPC `error` response use
 * `inspectToolError` — the proxy applies both, since an error
 * message reaches the model just as surely as result text).
 * Inspected text: `content[].text`,
 * `content[].resource.text`, `resource_link` uri/name/description, and
 * every string (keys included) inside `structuredContent`. Binary
 * payloads (`image`/`audio` data, `resource.blob`) are skipped and
 * only sized. Other result fields (`_meta`, …) pass through.
 *
 * Findings are counted identically for every action (audit/block run
 * the same replacements on a scratch copy), so tuning in audit mode
 * predicts redact mode. The input is never mutated.
 */
export function inspectToolResult(
  policy: Policy, tool: string, result: unknown,
): InspectedResult {
  const eff = effectiveResponseRule(policy, tool);
  const base: InspectedResult = {
    action: eff?.action ?? "off", blocked: false, changed: false,
    findings: [], truncatedChars: 0, binaryBytes: 0,
    scanTruncated: false, errors: [], result,
  };
  if (!eff) return base;

  // Compile custom patterns; an unusable one must fail closed, never
  // throw into the proxy or silently skip a rule the operator wrote.
  const custom: Array<{ name: string; re: RegExp }> = [];
  for (const p of eff.patterns) {
    try {
      if (hasCatastrophicShape(p.pattern)) throw new Error("nested-quantifier shape");
      custom.push({ name: p.name, re: new RegExp(p.pattern, `g${p.flags ?? ""}`) });
    } catch (e) {
      base.errors.push(`response pattern "${p.name}" is unusable (${(e as Error).message})`);
    }
  }
  if (base.errors.length && eff.action !== "audit") base.blocked = true;

  const counts = new Map<string, number>();
  const count = (rule: string) => counts.set(rule, (counts.get(rule) ?? 0) + 1);
  let oversizeBlock = false;

  const processText = (s: string): string => {
    if (s.length > MAX_INSPECT_STRING) { base.scanTruncated = true; return s; }
    let out = s;
    if (eff.builtin)
      out = applySecretPatterns(out, SECRET_PATTERNS.filter((d) => d.response),
        { placeholderGuard: true, onMatch: count });
    for (const { name, re } of custom)
      out = out.replace(re, (match: string) => {
        if (isPlaceholderMatch(match)) return match;
        count(name);
        return `[REDACTED:${name}]`;
      });
    // `out` is the redacted scratch copy used for counting. Only the
    // redact action forwards it; audit/block forward the original,
    // except that an explicit onOversize:"truncate" cuts the original
    // (never the scratch copy — audit must not silently redact).
    let forwarded = eff.action === "redact" ? out : s;
    if (eff.maxTextChars !== undefined && forwarded.length > eff.maxTextChars) {
      count("oversize");
      if (eff.onOversize === "truncate") {
        const omitted = forwarded.length - eff.maxTextChars;
        base.truncatedChars += omitted;
        forwarded = `${forwarded.slice(0, eff.maxTextChars)}\n` +
          `[truncated by mcp-gatepost: ${omitted} chars omitted]`;
      } else if (eff.onOversize === "block") {
        oversizeBlock = true;
      }
    }
    return forwarded;
  };

  let nodes = 0;
  const walkStructured = (v: unknown, depth: number): unknown => {
    if (++nodes > MAX_INSPECT_NODES) { base.scanTruncated = true; return v; }
    if (typeof v === "string") return processText(v);
    if (depth > MAX_INSPECT_DEPTH) { base.scanTruncated = true; return v; }
    if (Array.isArray(v)) return v.map((x) => walkStructured(x, depth + 1));
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>))
        out[processText(k)] = walkStructured(val, depth + 1);
      return out;
    }
    return v;
  };

  const binarySize = (data: unknown): void => {
    if (typeof data === "string")
      base.binaryBytes += Math.floor((data.length * 3) / 4);
  };

  let newResult = result;
  if (result && typeof result === "object" && !Array.isArray(result)) {
    const r = result as Record<string, unknown>;
    const copy: Record<string, unknown> = { ...r };
    if (Array.isArray(r.content)) {
      copy.content = r.content.map((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item)) return item;
        const it = { ...(item as Record<string, unknown>) };
        if (typeof it.text === "string") it.text = processText(it.text);
        if (it.type === "image" || it.type === "audio") binarySize(it.data);
        if (it.type === "resource_link") {
          for (const k of ["uri", "name", "description"])
            if (typeof it[k] === "string") it[k] = processText(it[k] as string);
        }
        if (it.resource && typeof it.resource === "object" && !Array.isArray(it.resource)) {
          const res = { ...(it.resource as Record<string, unknown>) };
          if (typeof res.text === "string") res.text = processText(res.text);
          binarySize(res.blob);
          it.resource = res;
        }
        return it;
      });
    }
    if (r.structuredContent !== undefined)
      copy.structuredContent = walkStructured(r.structuredContent, 0);
    newResult = copy;
  } else if (result !== undefined && result !== null) {
    // A non-object result is malformed MCP, but a bare string result
    // could still carry a secret; inspect it rather than waving it by.
    if (typeof result === "string") newResult = processText(result);
  }

  base.findings = [...counts.entries()]
    .map(([rule, n]) => ({ rule, count: n }))
    .sort((a, b) => (a.rule < b.rule ? -1 : 1));
  const secretFindings = base.findings.some((f) => f.rule !== "oversize");
  if (eff.action === "block" && secretFindings) base.blocked = true;
  if (oversizeBlock) base.blocked = true;
  if (base.scanTruncated && eff.action !== "audit") base.blocked = true;

  // Only redact (and an explicit truncate under audit/block) may alter
  // what the client receives; audit and block forward/refuse the
  // original, so their scratch replacements are discarded here.
  if (!base.blocked &&
      ((eff.action === "redact" && secretFindings) || base.truncatedChars > 0)) {
    base.changed = true;
    base.result = newResult;
  }
  return base;
}

/** Outcome of inspecting one `tools/call` JSON-RPC `error` object. */
export interface InspectedError {
  /** Effective action for this tool after per-tool overrides. */
  action: ResponseAction;
  /** True when the error must not reach the client as-is (same
   *  fail-closed rules as `InspectedResult.blocked`). */
  blocked: boolean;
  /** True when `error` differs from the input (redaction/truncation). */
  changed: boolean;
  findings: ResponseFinding[];
  /** Characters omitted by truncation across all text fields. */
  truncatedChars: number;
  /** True when a bound stopped the scan early; under redact/block
   *  this blocks rather than forwarding a partially-inspected error. */
  scanTruncated: boolean;
  /** Unusable custom patterns. Non-empty implies blocked unless audit. */
  errors: string[];
  /** The error to forward. Same reference as the input when nothing
   *  changed or the action is audit/off/block (the proxy withholds
   *  the original entirely when `blocked`). */
  error: unknown;
}

/**
 * Inspect one `tools/call` JSON-RPC `error` object (`{code, message,
 * data?}`) under the same rule as the result. An error response is
 * not a safe channel around response inspection: clients surface
 * `error.message` (and often `error.data`) to the model, and upstream
 * failures routinely echo credentials in them ("upstream failed with
 * key …"), so forwarding errors unexamined would let any allowed
 * tool leak exactly what `redact`/`block` exists to stop by failing
 * instead of returning. Every string in the error — message, nested
 * `data`, keys included — is scanned with the same patterns, caps,
 * and fail-closed bounds as `structuredContent`; the numeric `code`
 * and other non-string fields pass through, so a redacted error
 * keeps its shape and the client still sees a proper JSON-RPC error.
 * The input is never mutated.
 */
export function inspectToolError(
  policy: Policy, tool: string, error: unknown,
): InspectedError {
  // Route through inspectToolResult's structuredContent walker so the
  // error payload gets byte-identical rules, counting, truncation,
  // and scan bounds as result text — the two channels must not drift.
  const inspected = inspectToolResult(policy, tool, { structuredContent: error });
  return {
    action: inspected.action,
    blocked: inspected.blocked,
    changed: inspected.changed,
    findings: inspected.findings,
    truncatedChars: inspected.truncatedChars,
    scanTruncated: inspected.scanTruncated,
    errors: inspected.errors,
    error: inspected.changed
      ? (inspected.result as { structuredContent: unknown }).structuredContent
      : error,
  };
}

/** Effective response-inspection action for a tool ("off" when absent). */
export function responseActionFor(policy: Policy, tool: string): ResponseAction {
  return effectiveResponseRule(policy, tool)?.action ?? "off";
}
