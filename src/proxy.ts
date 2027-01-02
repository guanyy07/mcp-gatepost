import { spawn, type ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import {
  auditLog, CallLimiter, describeDrift, diffToolFingerprints, ensureAuditFile, evaluateCall,
  fingerprintTools, hasDrift, hashToolFingerprints, inspectToolError, inspectToolResult,
  isMethodAllowed,
  resolvePolicy, responseActionFor, responseInspectionEnabled, serverNameProblem,
  type ConfirmAuditDetail, type McpToolDef, type Policy, type ResponseFinding,
  type ToolCall, type ToolDrift, type ToolsFingerprint, type Verdict,
} from "./index.js";
import { createTtyConfirmer, type Confirmer } from "./confirm.js";
import { createWebhookConfirmer } from "./webhook.js";
import { createOsDialogConfirmer, type OsDialogRunner } from "./os-dialog.js";

export type ConfirmMode = "deny" | "allow" | "prompt" | "webhook" | "os-dialog";

export interface ProxyOptions {
  /**
   * Policy to enforce. May carry per-server `servers` sections, in
   * which case `serverName` must select one (merged fail-closed, see
   * `resolvePolicy`); resolution failure refuses to start (exit 2,
   * server never spawned) rather than enforcing the shared defaults.
   */
  policy: Policy;
  /**
   * Name of the server being proxied. Selects the `servers.<name>`
   * section when the policy has sections, and tags every audit entry
   * with `server: <name>` so several proxied servers can share one
   * audit file. With a flat policy (no sections) it is a label only —
   * the CLI is stricter and requires a matching section.
   */
  serverName?: string;
  command: string;
  args?: string[];
  /** Forward everything; audit what would have been denied/confirmed. */
  dryRun?: boolean;
  /**
   * Shadow mode: audit-only rollout. Everything is forwarded (including
   * drifted tools/list responses); the audit log records what enforcement
   * *would* have done (`shadow:true`, `dryRun:true`). Alias of dryRun with
   * the rollout name; either flag enables it.
   */
  shadow?: boolean;
  /**
   * What to do with confirm verdicts:
   * - "deny" (default): refuse with a JSON-RPC error.
   * - "prompt": ask a human on the controlling terminal (/dev/tty);
   *   timeout / no TTY / any non-"y" answer denies (fail closed).
   * - "webhook": POST to the policy's `confirmWebhook` URL (for GUI
   *   clients with no terminal); only an explicit
   *   `{"approved":true}` response forwards the call. Requires
   *   `confirmWebhook` in the (resolved) policy — without it the
   *   proxy refuses to start rather than silently denying or asking
   *   on a terminal that may not exist.
   * - "os-dialog": show a native OS dialog (macOS osascript, Linux
   *   zenity/kdialog, Windows PowerShell/WinForms) for GUI clients;
   *   only the explicit affirmative button forwards the call.
   *   Denial, close, timeout, a missing dialog tool, and no display
   *   all deny (fail closed). No policy field is needed.
   * - "allow": forward them, tagged in the audit log.
   */
  confirmMode?: ConfirmMode;
  /** Confirmation timeout in ms. Prompt/os-dialog modes: default
   *  30_000. Webhook mode: overrides `confirmWebhook.timeoutMs` when
   *  set, else that field, else 30_000. */
  confirmTimeoutMs?: number;
  /** Injectable confirmer (tests, custom UIs). Implies prompt mode. */
  confirmer?: Confirmer;
  /** Injectable dialog process runner for "os-dialog" mode (tests,
   *  custom process layers). Default spawns the native dialog tool
   *  directly, never through a shell. */
  osDialogRunner?: OsDialogRunner;
  /** Platform whose native dialog "os-dialog" mode builds. Default
   *  `process.platform`; injectable for tests. */
  osDialogPlatform?: string;
  /** Environment for the dialog child in "os-dialog" mode (desktop
   *  detection, PATH, display vars). Default `process.env`; when
   *  given it replaces the child environment. */
  osDialogEnv?: NodeJS.ProcessEnv;
  auditPath?: string;
  input?: Readable;
  output?: Writable;
  /** Diagnostics only — stdout is the protocol channel and must stay pure. */
  log?: (msg: string) => void;
  env?: NodeJS.ProcessEnv;
  /**
   * Environment allowlist for the server child. When set (even empty),
   * the child receives only BASELINE_ENV names plus these names, copied
   * from `env`/`process.env` — secrets in the parent environment (API
   * keys, tokens) are not inherited. When unset, legacy behaviour:
   * the child inherits the full environment. An explicit `env` object
   * is used as the source and still filtered when this is set.
   */
  envAllow?: string[];
}

/** Names a child needs to start at all (PATH lookup, locale, temp, Windows). */
export const BASELINE_ENV = [
  "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
  "TERM", "TMPDIR", "TZ", "SHELL",
  "SystemRoot", "windir", "COMSPEC", "PATHEXT", "USERPROFILE",
  "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "NUMBER_OF_PROCESSORS",
] as const;

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Filter `source` down to baseline + allowlisted names. Throws on a bad name. */
export function buildChildEnv(
  allow: string[], source: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  for (const name of allow)
    if (!ENV_NAME.test(name)) throw new Error(`invalid environment variable name "${name}"`);
  const keep = new Set<string>([...BASELINE_ENV, ...allow]);
  const out: NodeJS.ProcessEnv = {};
  for (const name of keep) if (source[name] !== undefined) out[name] = source[name];
  return out;
}

const MAX_LINE_BYTES = 10 * 1024 * 1024;
export const ERR_POLICY_DENIED = -32001;
export const ERR_CONFIRM_REQUIRED = -32002;
export const ERR_TOOL_DRIFT = -32003;
export const ERR_LIMIT_EXCEEDED = -32004;
export const ERR_RESPONSE_BLOCKED = -32005;

interface JsonRpcMessage {
  jsonrpc?: unknown; id?: unknown; method?: unknown;
  params?: { name?: unknown; arguments?: unknown; cursor?: unknown };
  [k: string]: unknown;
}
const hasId = (m: JsonRpcMessage): boolean =>
  Object.prototype.hasOwnProperty.call(m, "id") && m.id !== undefined;
const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Run a stdio MCP proxy: client <-> gatepost <-> server command.
 * Client->server `tools/call` requests are gated by the tool policy;
 * when the policy sets `allowMethods`, every other client->server
 * method must be on that allowlist too. Otherwise everything else
 * (initialize, tools/list, ping, notifications, server responses) is
 * forwarded. Messages are re-serialized canonically rather than forwarded
 * byte-for-byte, so duplicate JSON keys cannot make the proxy and the
 * server disagree about what a message says (parser-differential attack).
 * Resolves with the exit code to use.
 */
export function runProxy(opts: ProxyOptions): Promise<number> {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stdout;
  const log = opts.log ?? ((m: string) => process.stderr.write(`mcp-gatepost: ${m}\n`));
  const confirmMode: ConfirmMode = opts.confirmer ? "prompt" : (opts.confirmMode ?? "deny");
  if (opts.serverName !== undefined) {
    const problem = serverNameProblem(opts.serverName);
    if (problem) { log(problem); return Promise.resolve(2); }
  }
  let policy: Policy;
  try {
    policy = opts.policy?.servers !== undefined
      ? resolvePolicy(opts.policy, opts.serverName)
      : opts.policy;
  } catch (e) {
    log(`invalid policy: ${(e as Error).message}`);
    return Promise.resolve(2);
  }
  if (opts.serverName !== undefined)
    log(`server "${opts.serverName}" selected; audit entries are tagged with this name`);
  const serverAudit = opts.serverName !== undefined ? { server: opts.serverName } : {};
  const shadow = opts.shadow === true || opts.dryRun === true;

  // Confirmation channel. Webhook mode needs the endpoint from the
  // resolved policy (top level or this server's section): without one
  // there is nobody to ask, so refuse to start (server never spawned)
  // instead of silently falling back to deny/prompt. A configured
  // webhook in any other mode is unused — say so, never silently.
  // Shadow mode never asks anyone: calls are forwarded anyway, and
  // firing real approval requests for them would train the approver
  // to rubber-stamp.
  if (confirmMode === "webhook" && !policy.confirmWebhook) {
    log(`--confirm-mode webhook requires "confirmWebhook": { "url": ... } in the policy` +
      `${opts.serverName !== undefined ? ` (top level or servers.${opts.serverName})` : ""}; ` +
      `refusing to start without an approval endpoint`);
    return Promise.resolve(2);
  }
  if (policy.confirmWebhook && confirmMode !== "webhook")
    log(`WARNING: policy sets confirmWebhook but --confirm-mode is "${confirmMode}"; ` +
      `the webhook will not be used (pass --confirm-mode webhook to enable it)`);
  if (policy.confirmWebhook && confirmMode === "webhook" && shadow)
    log("WARNING: shadow mode forwards confirmTools without asking; " +
      "no webhook approval requests will be sent while shadowing");
  if (confirmMode === "os-dialog" && shadow)
    log("WARNING: shadow mode forwards confirmTools without asking; " +
      "no OS dialogs will be shown while shadowing");
  const confirmTimeoutMs = opts.confirmTimeoutMs ??
    (confirmMode === "webhook" ? policy.confirmWebhook?.timeoutMs : undefined) ?? 30_000;
  if (!Number.isFinite(confirmTimeoutMs) || confirmTimeoutMs <= 0 || confirmTimeoutMs > 600_000) {
    log(`invalid confirm timeout ${confirmTimeoutMs}ms (must be 1..600000)`);
    return Promise.resolve(2);
  }
  let confirmer: Confirmer;
  try {
    confirmer = opts.confirmer ?? (confirmMode === "webhook"
      ? createWebhookConfirmer(policy.confirmWebhook!, {
          timeoutMs: confirmTimeoutMs, serverName: opts.serverName, log,
        })
      : confirmMode === "os-dialog"
        ? createOsDialogConfirmer({
            timeoutMs: confirmTimeoutMs, serverName: opts.serverName, log,
            runner: opts.osDialogRunner, platform: opts.osDialogPlatform,
            env: opts.osDialogEnv,
          })
        : createTtyConfirmer({ timeoutMs: confirmTimeoutMs, log }));
  } catch (e) {
    log(`invalid policy: ${(e as Error).message}`);
    return Promise.resolve(2);
  }
  const limiter = new CallLimiter(policy);
  if (shadow) log("WARNING: shadow mode (--shadow/--dry-run) is on; policy is NOT enforced, would-deny calls and tool drift are only audited");
  if (confirmMode === "allow") log("WARNING: --confirm-mode allow; confirmTools will run without human confirmation");
  if (opts.auditPath) {
    try { ensureAuditFile(opts.auditPath); }
    catch (e) { log(`cannot open audit log "${opts.auditPath}": ${(e as Error).message}`); return Promise.resolve(2); }
  }

  return new Promise((resolve) => {
    let child: ChildProcess;
    try {
      // No shell: the server command is operator-supplied argv, never a string to interpret.
      const childEnv = opts.envAllow !== undefined
        ? buildChildEnv(opts.envAllow, opts.env ?? process.env)
        : (opts.env ?? process.env);
      child = spawn(opts.command, opts.args ?? [], {
        stdio: ["pipe", "pipe", "inherit"],
        env: childEnv,
      });
    } catch (e) {
      log(`failed to start server command "${opts.command}": ${(e as Error).message}`);
      resolve(127);
      return;
    }

    let settled = false;
    const finish = (code: number) => {
      if (!settled) { settled = true; confirmer.close?.(); resolve(code); }
    };

    child.on("error", (e) => {
      log(`failed to start server command "${opts.command}": ${e.message}`);
      finish(127);
    });
    // Server -> client: forward bytes exactly, but line-aware so that
    // server-initiated requests (sampling/createMessage,
    // elicitation/create, roots/list) are at least visible in the log.
    // They are NOT gated here: the client governs them via the
    // capabilities it declared at initialize. Lines past the scan cap
    // stream through unexamined rather than buffering unboundedly —
    // except a pending tools/list in drift-deny mode, which is refused
    // unverified rather than forwarded (padding must not bypass pins).
    const MAX_SERVER_SCAN = 1024 * 1024;
    let serverBuf: Buffer = Buffer.alloc(0);
    let serverOverflow = false;
    // Oversized line being discarded (deny-mode drift refusal, below):
    // bytes are dropped until its newline, then the refusal is emitted.
    let serverDropOverflow = false;
    let pendingRefusal: Buffer | null = null;
    const writeToClientRaw = (chunk: Buffer): void => {
      if (!output.write(chunk)) {
        child.stdout!.pause();
        output.once("drain", () => child.stdout!.resume());
      }
    };

    // --- rug-pull detection: fingerprint every tools/list response ---
    // Baseline = policy pins if set, else the first list seen this session.
    // A later list that adds/removes/changes a tool (description or
    // inputSchema) is drift. Deny mode (default with pins): the drifted
    // list is replaced with a JSON-RPC error and later tools/call are
    // denied — the agent never adopts the mutated tools. Shadow mode and
    // onToolDrift:"warn" only log + audit.
    const driftMode: "deny" | "warn" =
      policy.onToolDrift ?? (policy.pinnedTools || policy.pinnedToolsListHash ? "deny" : "warn");
    let baseline: ToolsFingerprint | null = null;
    let driftBlocked: string | null = null;
    // MCP servers may paginate tools/list: a page carrying `nextCursor`
    // is a subset, and the client re-requests with that opaque cursor
    // until a page omits it. Fingerprinting each page as if it were the
    // whole list makes every paginated server look drifted (the other
    // pages' tools "removed"), so pages are assembled per traversal —
    // keyed by the cursor the server issued — and only the completed
    // traversal is compared against pins/baseline. Intermediate pages
    // still get a subset check (added/changed vs pins/baseline) so a
    // mutated tool is refused on the page it appears on, not after the
    // client has collected the rest. Only per-tool hashes are retained.
    interface ListTraversal {
      tools: Record<string, string>;
      pages: number;
      seenCursors: Set<string>;
      /** Started from a cursor this proxy never saw issued (client
       *  retry, cached cursor, earlier page unverifiable): earlier
       *  pages are unknown, so only subset checks are possible and the
       *  result never becomes the baseline. */
      partial: boolean;
      driftAudited: boolean;
    }
    interface PendingList { traversal: ListTraversal | null; orphan: boolean; }
    const MAX_LIST_PAGES = 1000;
    const MAX_LIST_TOOLS = 10_000;
    const MAX_OPEN_TRAVERSALS = 64;
    const pendingToolsList = new Map<string, PendingList>();
    const openTraversals = new Map<string, ListTraversal>();
    const registerToolsList = (msg: JsonRpcMessage): void => {
      if (msg.method !== "tools/list" || !hasId(msg)) return;
      const cursor = msg.params?.cursor;
      let pending: PendingList;
      if (cursor === undefined || cursor === null) {
        pending = { traversal: null, orphan: false };
      } else if (typeof cursor === "string" && openTraversals.has(cursor)) {
        pending = { traversal: openTraversals.get(cursor)!, orphan: false };
        openTraversals.delete(cursor);
      } else {
        // Unknown or non-string cursor: the pages before this one were
        // never seen, so this traversal can only be subset-checked.
        pending = { traversal: null, orphan: true };
      }
      pendingToolsList.set(JSON.stringify(msg.id), pending);
      if (pendingToolsList.size > 10_000)
        pendingToolsList.delete(pendingToolsList.keys().next().value as string);
    };
    const auditDrift = (detail: string, fp?: ToolsFingerprint): void => {
      log(fp
        ? `tool drift detected (${detail}); tools/list hash ${fp.hash.slice(0, 12)}…`
        : `tool drift detected (${detail})`);
      if (!opts.auditPath) return;
      const args = fp ? { hash: fp.hash, tools: Object.keys(fp.tools).sort() } : { unverified: true };
      try {
        auditLog(opts.auditPath, { tool: "(tools/list)", args },
          { decision: "deny", reasons: [`tools/list drift: ${detail}`], redactedArgs: args },
          { ...serverAudit, ...(shadow ? { dryRun: true, shadow: true } : {}), override: "tool-drift" });
      } catch (e) { log(`cannot write audit log "${opts.auditPath}": ${(e as Error).message}`); }
    };
    /**
     * A tools/list response past the scan cap cannot be fingerprinted.
     * Forwarding it anyway would let a rug-pulling server bypass the pins
     * by padding a description past 1 MiB, so in deny mode the unverified
     * list is refused and later calls denied (fail closed, like every
     * other unscannable input). Warn/shadow mode keeps forwarding.
     * The response id is only recoverable when exactly one tools/list is
     * outstanding; otherwise the error carries id null and the call block
     * is what protects the agent.
     */
    const refuseOversizedList = (): Buffer => {
      const detail = `tools/list response too large to fingerprint (>${MAX_SERVER_SCAN} bytes); refusing unverified tools`;
      driftBlocked = detail;
      auditDrift(detail);
      let id: unknown = null;
      if (pendingToolsList.size === 1) {
        const key = [...pendingToolsList.keys()][0]!;
        try { id = JSON.parse(key); } catch { /* keep null */ }
        pendingToolsList.delete(key);
      }
      return Buffer.from(JSON.stringify({ jsonrpc: "2.0", id, error: {
        code: ERR_TOOL_DRIFT,
        message: `mcp-gatepost: ${detail}. If this server legitimately returns ` +
          `a list this large, set onToolDrift:"warn" (drift then only logs/audits).`,
        data: { decision: "deny", reasons: [`tools/list drift: ${detail}`] },
      } }) + "\n", "utf8");
    };
    const mustRefuseOversizedList = (): boolean =>
      pendingToolsList.size > 0 && driftMode === "deny" && !shadow;
    /** Audit a drift detail; in deny mode also block calls and return
     *  the error line replacing this page, else null (forward). */
    const driftRefusal = (
      msg: JsonRpcMessage, detail: string, fp: ToolsFingerprint, drift?: ToolDrift,
    ): string | null => {
      auditDrift(detail, fp);
      if (shadow || driftMode === "warn") return null;
      driftBlocked = detail;
      return JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: {
        code: ERR_TOOL_DRIFT,
        message: `mcp-gatepost: tools/list drift refused (${detail}). The server's tools ` +
          `changed vs the pinned fingerprint; re-pin deliberately with ` +
          `\`mcp-gatepost fingerprint\` if this change is expected.`,
        data: { decision: "deny", reasons: [`tools/list drift: ${detail}`],
          ...(drift ? { drift } : {}) },
      } }) + "\n";
    };
    /** Returns a replacement line when the response must be refused, else null. */
    const checkToolsList = (msg: JsonRpcMessage, pending: PendingList): string | null => {
      const result = (msg as { result?: { tools?: unknown; nextCursor?: unknown } }).result;
      if (!Array.isArray(result?.tools)) return null;
      const tools = result.tools as McpToolDef[];
      const nextCursor = result.nextCursor;
      const hasNext = nextCursor !== undefined && nextCursor !== null;
      const problems: string[] = [];
      if (hasNext && typeof nextCursor !== "string")
        problems.push(`malformed nextCursor (expected a string, got ${typeof nextCursor}); ` +
          `the complete tool list cannot be assembled`);
      // Duplicate names are ambiguous — which definition the client
      // adopts is undefined — and nameless entries are silently skipped
      // by fingerprinting; both make the list unverifiable as pinned.
      const namesInPage = new Set<string>();
      const duplicates = new Set<string>();
      let invalidNames = 0;
      for (const t of tools) {
        if (!t || typeof t.name !== "string" || t.name === "") { invalidNames++; continue; }
        if (namesInPage.has(t.name)) duplicates.add(t.name);
        namesInPage.add(t.name);
      }
      const traversal: ListTraversal = pending.traversal ?? {
        // Null-prototype: a tool named "__proto__" must be recorded,
        // not swallowed by the prototype setter (see fingerprintTools).
        tools: Object.create(null), pages: 0, seenCursors: new Set(),
        partial: pending.orphan, driftAudited: false,
      };
      const pageFp = fingerprintTools(tools);
      let toolsOverflow = false;
      for (const [name, hash] of Object.entries(pageFp.tools)) {
        // Own-property check: "constructor" in {} is true via the
        // prototype chain, which would refuse a first-seen tool with
        // that name as a false duplicate and never record it.
        if (Object.prototype.hasOwnProperty.call(traversal.tools, name))
          duplicates.add(name);
        else if (Object.keys(traversal.tools).length < MAX_LIST_TOOLS)
          traversal.tools[name] = hash;
        else toolsOverflow = true;
      }
      traversal.pages++;
      if (duplicates.size)
        problems.push(`duplicate tool name(s) in tools/list: ${[...duplicates].sort().join(", ")}`);
      if (invalidNames)
        problems.push(`${invalidNames} tool entr${invalidNames === 1 ? "y" : "ies"} without a valid name in tools/list`);
      if (traversal.pages > MAX_LIST_PAGES)
        problems.push(`tools/list pagination exceeds ${MAX_LIST_PAGES} pages`);
      if (toolsOverflow)
        problems.push(`tools/list exceeds ${MAX_LIST_TOOLS} tools`);
      if (typeof nextCursor === "string") {
        if (traversal.seenCursors.has(nextCursor))
          problems.push("tools/list pagination cursor loop (server re-issued a cursor)");
        else traversal.seenCursors.add(nextCursor);
      }
      const assembled: ToolsFingerprint = {
        hash: hashToolFingerprints(traversal.tools), tools: traversal.tools,
      };
      const pinned = policy.pinnedTools;
      const expected = pinned ?? baseline?.tools;
      // Subset check for this page alone: added/changed are knowable
      // before the traversal completes; removed/hash are not.
      const pageDrift: ToolDrift | null = expected ? {
        // Own-property checks, as in diffToolFingerprints: inherited
        // names ("constructor", …) are not pins.
        added: Object.keys(pageFp.tools)
          .filter((n) => !Object.prototype.hasOwnProperty.call(expected, n)).sort(),
        removed: [],
        changed: Object.keys(pageFp.tools)
          .filter((n) => Object.prototype.hasOwnProperty.call(expected, n) &&
            expected[n] !== pageFp.tools[n]).sort(),
        hashChanged: false,
      } : null;
      const pageDetail = [
        ...problems,
        ...(pageDrift && hasDrift(pageDrift) ? [describeDrift(pageDrift)] : []),
      ].join("; ");

      if (typeof nextCursor === "string") {
        // Intermediate page: forward it (the client needs the cursor to
        // continue), unless this page already proves drift/malformation
        // in deny mode. Warn/shadow audit once per traversal.
        if (pageDetail) {
          if (!shadow && driftMode === "deny")
            return driftRefusal(msg, pageDetail, assembled, pageDrift ?? undefined);
          if (!traversal.driftAudited) {
            auditDrift(pageDetail, assembled);
            traversal.driftAudited = true;
          }
        }
        openTraversals.set(nextCursor, traversal);
        while (openTraversals.size > MAX_OPEN_TRAVERSALS)
          openTraversals.delete(openTraversals.keys().next().value as string);
        return null;
      }
      if (hasNext) // malformed nextCursor: traversal cannot be completed
        return driftRefusal(msg, pageDetail, assembled, pageDrift ?? undefined);

      // Final page: the assembled traversal is the complete list.
      if (traversal.partial) {
        log("tools/list traversal started mid-pagination (cursor was not seen issued); " +
          "only per-page subset checks against pins/baseline were possible — " +
          "removed-tool and list-hash checks skipped, baseline not updated");
        return pageDetail
          ? driftRefusal(msg, pageDetail, assembled, pageDrift ?? undefined)
          : null;
      }
      if (!expected && !policy.pinnedToolsListHash) {
        if (problems.length)
          return driftRefusal(msg, problems.join("; "), assembled);
        baseline = assembled;
        return null;
      }
      const drift = diffToolFingerprints(expected ?? {}, assembled, policy.pinnedToolsListHash);
      // With only a list-hash pin, per-tool diffs are meaningless noise.
      if (!pinned && !baseline) { drift.added = []; drift.removed = []; drift.changed = []; }
      const detail = [
        ...problems,
        ...(hasDrift(drift) ? [describeDrift(drift)] : []),
      ].join("; ");
      if (!detail) { baseline = assembled; return null; }
      // Warn/shadow already audited this traversal's added/changed on an
      // intermediate page; only audit again if completion adds news
      // (removed tools, hash mismatch, malformation).
      if (traversal.driftAudited && !problems.length &&
          !drift.removed.length && !drift.hashChanged)
        return null;
      return driftRefusal(msg, detail, assembled, drift);
    };
    // --- response inspection: gate what an allowed tool returns ---
    // Forwarded tools/call ids are remembered (id -> tool queue) so the
    // matching response can be inspected under that tool's rule —
    // result and JSON-RPC error alike: clients surface error.message
    // to the model, so an unexamined error channel would let a tool
    // leak by failing what redact/block stops it returning. Findings
    // audit rule names and counts only — never the matched text.
    const inspectionOn = responseInspectionEnabled(policy);
    const pendingToolCalls = new Map<string, string[]>();
    const registerToolCall = (msg: JsonRpcMessage, tool: string): void => {
      if (!inspectionOn || !hasId(msg)) return;
      const key = JSON.stringify(msg.id);
      const queue = pendingToolCalls.get(key) ?? [];
      queue.push(tool);
      pendingToolCalls.set(key, queue);
      // A server that never answers must not grow this without bound.
      if (pendingToolCalls.size > 10_000)
        pendingToolCalls.delete(pendingToolCalls.keys().next().value as string);
    };
    /** Buffer more server output when a call result may need scanning:
     *  legitimate text results exceed the 1 MiB fingerprint cap, but
     *  buffering is still bounded — past this, redact/block refuse the
     *  unverifiable response instead of streaming it to the model. */
    const MAX_INSPECT_SCAN = 16 * 1024 * 1024;
    const serverScanCap = (): number =>
      inspectionOn && pendingToolCalls.size > 0 ? MAX_INSPECT_SCAN : MAX_SERVER_SCAN;
    const pendingCallEnforced = (): boolean => {
      if (!inspectionOn || shadow) return false;
      for (const queue of pendingToolCalls.values())
        for (const tool of queue) {
          const action = responseActionFor(policy, tool);
          if (action === "redact" || action === "block") return true;
        }
      return false;
    };
    const auditResponse = (
      tool: string, decision: "allow" | "deny", reasons: string[],
      override: string, findings: ResponseFinding[], binaryBytes: number,
    ): boolean => {
      if (!opts.auditPath) return true;
      const args = binaryBytes > 0 ? { binaryBytesSkipped: binaryBytes } : {};
      try {
        auditLog(opts.auditPath, { tool, args },
          { decision, reasons, redactedArgs: args },
          { ...serverAudit, ...(shadow ? { dryRun: true, shadow: true } : {}), override,
            ...(findings.length ? { findings } : {}) });
        return true;
      } catch (e) {
        log(`cannot write audit log "${opts.auditPath}": ${(e as Error).message}`);
        return false;
      }
    };
    /** Replacement line for an inspected tools/call response, or null. */
    const inspectToolResponse = (msg: JsonRpcMessage, tool: string): Buffer | null => {
      if (!inspectionOn || (!("result" in msg) && !("error" in msg))) return null;
      // A response carries result XOR error; a malformed one carrying
      // both gets both inspected, since which half a lenient client
      // surfaces is undefined — a clean result must not launder a
      // secret-bearing error (or vice versa).
      const resultPart = "result" in msg
        ? inspectToolResult(policy, tool, msg.result) : null;
      const errorPart = "error" in msg
        ? inspectToolError(policy, tool, msg.error) : null;
      const parts = [resultPart, errorPart].filter((p) => p !== null);
      const findingCounts = new Map<string, number>();
      for (const part of parts)
        for (const f of part.findings)
          findingCounts.set(f.rule, (findingCounts.get(f.rule) ?? 0) + f.count);
      const inspected = {
        action: parts[0]!.action,
        blocked: parts.some((p) => p.blocked),
        changed: parts.some((p) => p.changed),
        findings: [...findingCounts.entries()]
          .map(([rule, count]) => ({ rule, count }))
          .sort((a, b) => (a.rule < b.rule ? -1 : 1)),
        truncatedChars: parts.reduce((n, p) => n + p.truncatedChars, 0),
        binaryBytes: resultPart?.binaryBytes ?? 0,
        scanTruncated: parts.some((p) => p.scanTruncated),
        errors: [...new Set(parts.flatMap((p) => p.errors))],
      };
      if (!inspected.findings.length && !inspected.errors.length &&
          !inspected.scanTruncated) return null;
      const reasons = [
        ...inspected.findings.map((f) =>
          `response inspection: rule "${f.rule}" matched ${f.count} time(s) ` +
          `in output of tool "${tool}" (action ${inspected.action})`),
        ...inspected.errors.map((e) => `response inspection: ${e}; failing closed`),
        ...(inspected.scanTruncated
          ? [`response inspection: output of tool "${tool}" too large/deep to scan completely`]
          : []),
        ...(inspected.truncatedChars > 0
          ? [`response inspection: truncated ${inspected.truncatedChars} char(s) of oversize output from tool "${tool}"`]
          : []),
      ];
      const secretFindings = inspected.findings.some((f) => f.rule !== "oversize");
      const override = inspected.blocked ? "response-blocked"
        : secretFindings
          ? (inspected.action === "audit" ? "response-audit" : "response-redacted")
          : inspected.action === "audit" ? "response-audit" : "response-truncated";
      log(`${shadow ? "shadow: would apply" : "applied"} response inspection to ` +
        `"${tool}" (${override}: ${inspected.findings.map((f) => `${f.rule}x${f.count}`).join(", ") || "unscannable"})`);
      const audited = auditResponse(tool, inspected.blocked ? "deny" : "allow",
        reasons, override, inspected.findings, inspected.binaryBytes);
      if (shadow) return null; // forward original, like every shadow decision
      // An enforced redaction/block that could not be audited must not
      // pass unrecorded: refuse the response instead (fail closed).
      if (inspected.blocked || (!audited && inspected.action !== "audit")) {
        return Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: {
          code: ERR_RESPONSE_BLOCKED,
          message: `mcp-gatepost: tool response blocked by response inspection ` +
            `(${reasons.join("; ")}). The original output was not forwarded.`,
          data: { decision: "deny", reasons, findings: inspected.findings,
            ...(audited ? {} : { auditFailed: true }) },
        } }) + "\n", "utf8");
      }
      if (inspected.changed)
        return Buffer.from(JSON.stringify({
          ...msg,
          ...(resultPart?.changed ? { result: resultPart.result } : {}),
          ...(errorPart?.changed ? { error: errorPart.error } : {}),
        }) + "\n", "utf8");
      return null;
    };
    /**
     * A tools/call response past the inspection scan cap cannot be
     * verified; under redact/block it is refused rather than streamed
     * (padding a secret past the cap must not bypass inspection, the
     * same argument as the tools/list refusal). The id/tool are only
     * recoverable when exactly one call is outstanding.
     */
    const refuseOversizedResponse = (): Buffer => {
      const only = pendingToolCalls.size === 1
        ? [...pendingToolCalls.entries()][0] : undefined;
      const tool = only && only[1].length === 1 ? only[1][0]! : "(tools/call)";
      let id: unknown = null;
      if (only) {
        try { id = JSON.parse(only[0]); } catch { /* keep null */ }
        pendingToolCalls.delete(only[0]);
      }
      const detail =
        `tools/call response too large to inspect (>${MAX_INSPECT_SCAN} bytes); ` +
        `refusing unverified output`;
      const reasons = [`response inspection: ${detail}`];
      log(`blocked oversize response for "${tool}" (${detail})`);
      const audited = auditResponse(tool, "deny", reasons, "response-blocked",
        [{ rule: "oversize", count: 1 }], 0);
      return Buffer.from(JSON.stringify({ jsonrpc: "2.0", id, error: {
        code: ERR_RESPONSE_BLOCKED,
        message: `mcp-gatepost: ${detail}. Narrow the tool call, or set that ` +
          `tool's responseInspection action to "audit"/"off" if output this ` +
          `large is expected.`,
        data: { decision: "deny", reasons, findings: [{ rule: "oversize", count: 1 }],
          ...(audited ? {} : { auditFailed: true }) },
      } }) + "\n", "utf8");
    };
    const refuseOversized = (): Buffer =>
      mustRefuseOversizedList() ? refuseOversizedList() : refuseOversizedResponse();
    const mustRefuseOversized = (): boolean =>
      mustRefuseOversizedList() || pendingCallEnforced();
    const inspectServerLine = (line: Buffer): Buffer | null => {
      if (line.length > serverScanCap()) {
        if (mustRefuseOversized()) return refuseOversized();
        if (pendingToolsList.size > 0)
          log("server message too large to fingerprint; if it was a tools/list response, drift detection was skipped for it (warn/shadow mode)");
        if (inspectionOn && pendingToolCalls.size > 0)
          log("server message too large to inspect; if it was a tools/call response, response inspection was skipped for it (audit/shadow/off mode)");
        return null;
      }
      // One server message: returns the replacement object when drift
      // refusal or response inspection rewrites it, else null.
      const inspectServerMessage = (msg: JsonRpcMessage): unknown => {
        if (typeof msg.method === "string" && hasId(msg))
          log(`server-initiated request "${msg.method}" forwarded (not policy-gated; ` +
            `governed by the capabilities the client declared)`);
        // Response to a client tools/list we forwarded: fingerprint it.
        const pendingList = hasId(msg) && msg.method === undefined
          ? pendingToolsList.get(JSON.stringify(msg.id)) : undefined;
        if (pendingList) {
          pendingToolsList.delete(JSON.stringify(msg.id));
          const replacement = checkToolsList(msg, pendingList);
          if (replacement) return JSON.parse(replacement) as unknown;
        }
        // Response to a forwarded tools/call: inspect its output.
        if (hasId(msg) && msg.method === undefined) {
          const key = JSON.stringify(msg.id);
          const queue = pendingToolCalls.get(key);
          if (queue?.length) {
            const tool = queue.shift()!;
            if (!queue.length) pendingToolCalls.delete(key);
            const replacement = inspectToolResponse(msg, tool);
            if (replacement) return JSON.parse(replacement.toString("utf8")) as unknown;
          }
        }
        return null;
      };
      try {
        const parsed = JSON.parse(line.toString("utf8")) as unknown;
        // Batch arrays: inspect every element, exactly as client
        // batches are gated element-wise. A server that wraps its
        // response in a batch (legal JSON-RPC, and MCP before batching
        // was removed) must not smuggle a drifted tools/list or an
        // unredacted tool result past the checks a bare response gets.
        // Nested arrays are invalid JSON-RPC, but recursing costs
        // nothing and a lenient client might flatten them. The batch
        // is re-serialized only when an element was replaced; an
        // untouched batch forwards byte-for-byte like any other line.
        const inspectBatch = (arr: unknown[]): { changed: boolean; out: unknown[] } => {
          let changed = false;
          const out = arr.map((el) => {
            if (Array.isArray(el)) {
              const sub = inspectBatch(el);
              if (sub.changed) changed = true;
              return sub.out;
            }
            if (isPlainObject(el)) {
              const replacement = inspectServerMessage(el as JsonRpcMessage);
              if (replacement !== null) { changed = true; return replacement; }
            }
            return el;
          });
          return { changed, out };
        };
        if (Array.isArray(parsed)) {
          const batch = inspectBatch(parsed);
          return batch.changed
            ? Buffer.from(JSON.stringify(batch.out) + "\n", "utf8")
            : null;
        }
        if (isPlainObject(parsed)) {
          const replacement = inspectServerMessage(parsed as JsonRpcMessage);
          if (replacement !== null)
            return Buffer.from(JSON.stringify(replacement) + "\n", "utf8");
        }
      } catch { /* not JSON: forwarded as-is, server's problem */ }
      return null;
    };
    child.stdout!.on("data", (chunk: Buffer) => {
      if (serverDropOverflow) {
        const nl = chunk.indexOf(0x0a);
        if (nl === -1) return; // still inside the discarded line
        serverDropOverflow = false;
        if (pendingRefusal) { writeToClientRaw(pendingRefusal); pendingRefusal = null; }
        chunk = chunk.subarray(nl + 1);
        if (chunk.length === 0) return;
      }
      if (serverOverflow) {
        const nl = chunk.indexOf(0x0a);
        if (nl === -1) { writeToClientRaw(chunk); return; }
        writeToClientRaw(chunk.subarray(0, nl + 1));
        serverOverflow = false;
        chunk = chunk.subarray(nl + 1);
        if (chunk.length === 0) return;
      }
      serverBuf = serverBuf.length ? Buffer.concat([serverBuf, chunk]) : chunk;
      let nl: number;
      while ((nl = serverBuf.indexOf(0x0a)) !== -1) {
        const line = serverBuf.subarray(0, nl + 1);
        serverBuf = serverBuf.subarray(nl + 1);
        writeToClientRaw(inspectServerLine(line) ?? line);
      }
      if (serverBuf.length > serverScanCap()) {
        if (mustRefuseOversized()) {
          // Chunked arrival of an unverifiable tools/list or tools/call
          // response: drop the rest of the line instead of streaming it
          // to the agent. Refusal is emitted at the newline so message
          // order is preserved.
          serverBuf = Buffer.alloc(0);
          serverDropOverflow = true;
          pendingRefusal = refuseOversized();
        } else {
          writeToClientRaw(serverBuf);
          serverBuf = Buffer.alloc(0);
          serverOverflow = true;
        }
      }
    });
    child.stdout!.on("end", () => {
      if (pendingRefusal) { writeToClientRaw(pendingRefusal); pendingRefusal = null; }
      else if (serverBuf.length) {
        // A final line without its newline still goes through the same
        // inspection as any other — omitting "\n" must not bypass
        // drift fingerprinting or response redaction.
        writeToClientRaw(inspectServerLine(serverBuf) ?? serverBuf);
        serverBuf = Buffer.alloc(0);
      }
    });
    const onOutputError = (e: Error): void => {
      // Client went away (EPIPE): stop the server instead of crashing
      // on an unhandled stream error or buffering into the void.
      log(`client output error (${e.message}); stopping server`);
      child.kill("SIGTERM");
      finish(1);
    };
    output.on("error", onOutputError);
    child.on("exit", () => { output.off("error", onOutputError); });
    child.stdin!.on("error", () => { /* EPIPE if server died; exit handler reports it */ });
    child.on("exit", (code, signal) => {
      input.destroy();
      finish(code ?? (signal ? 1 : 0));
    });

    const onSignal = (sig: NodeJS.Signals) => { child.kill(sig); };
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);
    child.on("exit", () => {
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
    });

    const sendToClient = (msg: unknown) => {
      if (!output.write(JSON.stringify(msg) + "\n")) {
        input.pause();
        output.once("drain", () => input.resume());
      }
    };
    const forward = (msg: JsonRpcMessage) => {
      if (!child.stdin!.write(JSON.stringify(msg) + "\n")) {
        input.pause();
        child.stdin!.once("drain", () => input.resume());
      }
    };
    const rpcError = (msg: JsonRpcMessage, code: number, message: string, data?: unknown) => {
      if (hasId(msg)) sendToClient({ jsonrpc: "2.0", id: msg.id, error: { code, message, ...(data ? { data } : {}) } });
    };

    /** Returns false when auditing is configured but the write failed. */
    const audit = (
      call: ToolCall, verdict: Verdict, override?: string, findings?: ResponseFinding[],
      confirm?: ConfirmAuditDetail,
    ): boolean => {
      if (!opts.auditPath) return true;
      try {
        auditLog(opts.auditPath, call, verdict,
          { ...serverAudit, ...(shadow ? { dryRun: true, shadow: true } : {}),
            ...(override ? { override } : {}),
            ...(findings?.length ? { findings } : {}),
            ...(confirm ? { confirm } : {}) });
        return true;
      } catch (e) {
        log(`cannot write audit log "${opts.auditPath}": ${(e as Error).message}`);
        return false;
      }
    };

    const handleMessage = async (msg: JsonRpcMessage): Promise<void> => {
      // Method allowlist (opt-in via policy.allowMethods): gate every
      // client->server method, not just tools/call, so e.g.
      // resources/read cannot exfiltrate what the tool policy protects.
      // Messages without a method are client responses to
      // server-initiated requests and always pass. A non-string method
      // is malformed; with an allowlist set it fails closed instead of
      // being forwarded for a lenient server to interpret.
      if (policy.allowMethods !== undefined && msg.method !== undefined &&
          (typeof msg.method !== "string" || !isMethodAllowed(policy, msg.method))) {
        const method = typeof msg.method === "string" ? msg.method : "(invalid)";
        const reasons = [`method "${method}" is not on the allowMethods allowlist (least privilege)`];
        const verdict: Verdict = { decision: "deny", reasons, redactedArgs: {} };
        const audited = audit({ tool: `(method:${method})`, args: {} }, verdict, "method-not-allowed");
        if (shadow) {
          log(`shadow: would deny method "${method}" (not on allowMethods)`);
          registerToolsList(msg);
          forward(msg);
          return;
        }
        log(`denied method "${method}" (not on allowMethods)`);
        rpcError(msg, ERR_POLICY_DENIED,
          `mcp-gatepost: ${reasons[0]}. Add it to allowMethods in the policy if this client needs it.`,
          { decision: "deny", reasons, ...(audited ? {} : { auditFailed: true }) });
        return; // notifications have no id: dropped, never forwarded
      }
      registerToolsList(msg);
      if (msg.method !== "tools/call") { forward(msg); return; }
      if (driftBlocked && !shadow) {
        const name0 = typeof msg.params?.name === "string" ? msg.params.name : "(invalid)";
        const rawArgs0 = isPlainObject(msg.params?.arguments) ? msg.params.arguments : {};
        const verdict: Verdict = { decision: "deny",
          reasons: [`tools/list drift (${driftBlocked}); calls denied until the server is re-pinned or restarted`],
          redactedArgs: evaluateCall({ redactKeys: policy.redactKeys }, { tool: name0, args: rawArgs0 }).redactedArgs };
        const audited = audit({ tool: name0, args: rawArgs0 }, verdict, "tool-drift");
        rpcError(msg, ERR_TOOL_DRIFT,
          `mcp-gatepost: tool call denied: ${verdict.reasons[0]}`,
          { decision: "deny", reasons: verdict.reasons, ...(audited ? {} : { auditFailed: true }) });
        return;
      }
      const name = msg.params?.name;
      // Refusals are audited too: a denied call must never leave no
      // trace just because it was malformed.
      const refuseMalformed = (tool: string, args: Record<string, unknown>, message: string): void => {
        const verdict: Verdict = {
          decision: "deny",
          reasons: [message],
          redactedArgs: evaluateCall({ redactKeys: policy.redactKeys }, { tool, args }).redactedArgs,
        };
        const audited = audit({ tool, args }, verdict, "malformed-request");
        rpcError(msg, -32602, `mcp-gatepost: ${message}`,
          { decision: "deny", reasons: [message], ...(audited ? {} : { auditFailed: true }) });
      };
      if (typeof name !== "string" || name.trim() === "" || name !== name.trim()) {
        refuseMalformed(typeof name === "string" && name ? name : "(invalid)", {},
          "tools/call params.name must be a non-empty string");
        return; // fail closed, never forward a call we cannot identify
      }
      const rawArgs = msg.params?.arguments;
      if (rawArgs !== undefined && rawArgs !== null && !isPlainObject(rawArgs)) {
        // A string/array payload could smuggle unscanned content to a
        // lenient server. MCP defines arguments as an object; refuse.
        refuseMalformed(name, {}, "tools/call params.arguments must be an object");
        return;
      }
      const call: ToolCall = { tool: name, args: isPlainObject(rawArgs) ? rawArgs : {} };
      const verdict = evaluateCall(policy, call);

      if (shadow) {
        // Count forwarded calls against budgets too, so shadow audit
        // shows when enforcement would have started denying.
        const limitReasons = verdict.decision === "deny" ? [] : limiter.check(call);
        if (limitReasons.length) {
          const denied: Verdict = { decision: "deny", reasons: limitReasons, redactedArgs: verdict.redactedArgs };
          audit(call, denied, "limit-exceeded");
          log(`shadow: would deny ${name} (${limitReasons.join("; ")})`);
        } else {
          audit(call, verdict);
          if (verdict.decision !== "allow") log(`shadow: would ${verdict.decision} ${name} (${verdict.reasons.join("; ")})`);
        }
        registerToolCall(msg, name);
        forward(msg);
        return;
      }
      // One gated-forward path for allow / confirm-allowed /
      // confirm-approved: budget check, fail-closed audit, forward.
      const forwardGated = (override?: string, confirm?: ConfirmAuditDetail): void => {
        const limitReasons = limiter.check(call);
        if (limitReasons.length) {
          const denied: Verdict = { decision: "deny", reasons: limitReasons, redactedArgs: verdict.redactedArgs };
          const audited = audit(call, denied, "limit-exceeded");
          log(`denied ${name} (${limitReasons.join("; ")})`);
          rpcError(msg, ERR_LIMIT_EXCEEDED,
            `mcp-gatepost: tool call denied by call budget: ${limitReasons.join("; ")}`,
            { decision: "deny", reasons: limitReasons, ...(audited ? {} : { auditFailed: true }) });
          return;
        }
        if (!audit(call, verdict, override, undefined, confirm)) {
          rpcError(msg, ERR_POLICY_DENIED, "mcp-gatepost: audit log write failed; call denied (fail closed)",
            { decision: "deny", reasons: ["audit log write failed"] });
          return;
        }
        registerToolCall(msg, name);
        forward(msg);
      };
      if (verdict.decision === "allow") { forwardGated(); return; }
      if (verdict.decision === "confirm" && confirmMode === "allow") {
        forwardGated("confirm-allowed");
        return;
      }
      if (verdict.decision === "confirm" &&
          (confirmMode === "prompt" || confirmMode === "webhook" ||
          confirmMode === "os-dialog")) {
        const result = await confirmer(call, verdict);
        const outcome = typeof result === "string" ? result : result.outcome;
        const confirmAudit = typeof result === "string" ? undefined : result.confirmAudit;
        if (outcome === "approved") { forwardGated("confirm-approved", confirmAudit); return; }
        const audited = audit(call, verdict, `confirm-${outcome}`, undefined, confirmAudit);
        rpcError(msg, ERR_CONFIRM_REQUIRED,
          `mcp-gatepost: tool "${name}" requires human confirmation and was not approved (${outcome}). ` +
          `(${verdict.reasons.join("; ")})`,
          { decision: "confirm", reasons: verdict.reasons, confirmOutcome: outcome,
            ...(confirmAudit ? { confirmChannel: confirmAudit.channel } : {}),
            ...(audited ? {} : { auditFailed: true }) });
        return;
      }
      // deny, or confirm in deny mode: do not forward. The refusal is
      // audited; if that write fails the client is told (auditFailed)
      // rather than the denial passing silently unrecorded.
      const audited = audit(call, verdict);
      const isConfirm = verdict.decision === "confirm";
      rpcError(msg, isConfirm ? ERR_CONFIRM_REQUIRED : ERR_POLICY_DENIED,
        isConfirm
          ? `mcp-gatepost: tool "${name}" requires human confirmation. Restart with ` +
            `--confirm-mode prompt to be asked on the terminal, --confirm-mode webhook ` +
            `with a policy confirmWebhook URL, --confirm-mode os-dialog for a native ` +
            `OS dialog (GUI clients), or remove it from confirmTools. ` +
            `(${verdict.reasons.join("; ")})`
          : `mcp-gatepost: tool call denied by policy: ${verdict.reasons.join("; ")}`,
        { decision: verdict.decision, reasons: verdict.reasons,
          ...(audited ? {} : { auditFailed: true }) });
    };

    const handleLine = async (line: string): Promise<void> => {
      if (line.trim() === "") return;
      if (line.length > MAX_LINE_BYTES) {
        log(`client message exceeds ${MAX_LINE_BYTES} bytes; dropping it (fail closed)`);
        sendToClient({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "mcp-gatepost: message too large" } });
        return;
      }
      let parsed: unknown;
      try { parsed = JSON.parse(line); }
      catch {
        log("dropping unparseable client message (fail closed)");
        sendToClient({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "mcp-gatepost: parse error" } });
        return;
      }
      // Batch arrays: gate every element individually so a denied call
      // cannot hide inside a batch. Allowed elements are forwarded as
      // individual messages (modern MCP removed batching anyway).
      if (Array.isArray(parsed)) {
        for (const el of parsed) {
          if (el && typeof el === "object" && !Array.isArray(el))
            await handleMessage(el as JsonRpcMessage);
          else log("dropping non-object batch element (fail closed)");
        }
        return;
      }
      if (!parsed || typeof parsed !== "object") {
        log("dropping non-object client message (fail closed)");
        return;
      }
      await handleMessage(parsed as JsonRpcMessage);
    };

    // Serialize client messages: a confirmation prompt must resolve before
    // later messages are processed, so approvals can never be applied to
    // the wrong call and ordering is preserved. Server->client traffic
    // still flows while a prompt is outstanding.
    let queue: Promise<void> = Promise.resolve();
    let pending = 0;
    const enqueue = (line: string) => {
      pending++;
      // Bound the backlog while a confirmation prompt (up to 600s) or a
      // slow server stalls processing: pause the client instead of
      // buffering unbounded lines in memory.
      if (pending > 1000) input.pause();
      queue = queue.then(() => handleLine(line)).catch((e) => {
        log(`internal error handling client message: ${(e as Error).message} (message dropped, fail closed)`);
      }).finally(() => {
        pending--;
        if (pending < 100) input.resume();
      });
    };

    // Manual line splitting: handles CRLF, split chunks and a size cap.
    input.setEncoding("utf8");
    let buffer = "";
    input.on("data", (chunk: string) => {
      buffer += chunk;
      if (buffer.length > MAX_LINE_BYTES && !buffer.includes("\n")) {
        log(`client message exceeds ${MAX_LINE_BYTES} bytes; dropping connection (fail closed)`);
        child.kill("SIGTERM");
        input.destroy();
        return;
      }
      let idx: number;
      while ((idx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        enqueue(line);
      }
    });
    input.on("end", () => {
      if (buffer.trim() !== "") enqueue(buffer.replace(/\r$/, ""));
      buffer = "";
      // Let queued messages (incl. an outstanding prompt) finish before
      // closing the server's stdin so it can shut down cleanly.
      void queue.then(() => { child.stdin!.end(); });
    });
    input.on("error", () => { child.kill("SIGTERM"); });
  });
}
