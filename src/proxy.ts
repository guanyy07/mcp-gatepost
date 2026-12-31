import { spawn, type ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { auditLog, ensureAuditFile, evaluateCall, type Policy, type ToolCall, type Verdict } from "./index.js";
import { createTtyConfirmer, type Confirmer } from "./confirm.js";

export type ConfirmMode = "deny" | "allow" | "prompt";

export interface ProxyOptions {
  policy: Policy;
  command: string;
  args?: string[];
  /** Forward everything; audit what would have been denied/confirmed. */
  dryRun?: boolean;
  /**
   * What to do with confirm verdicts:
   * - "deny" (default): refuse with a JSON-RPC error.
   * - "prompt": ask a human on the controlling terminal (/dev/tty);
   *   timeout / no TTY / any non-"y" answer denies (fail closed).
   * - "allow": forward them, tagged in the audit log.
   */
  confirmMode?: ConfirmMode;
  /** Prompt timeout in ms (default 30_000). Only used in prompt mode. */
  confirmTimeoutMs?: number;
  /** Injectable confirmer (tests, custom UIs). Implies prompt mode. */
  confirmer?: Confirmer;
  auditPath?: string;
  input?: Readable;
  output?: Writable;
  /** Diagnostics only — stdout is the protocol channel and must stay pure. */
  log?: (msg: string) => void;
  env?: NodeJS.ProcessEnv;
}

const MAX_LINE_BYTES = 10 * 1024 * 1024;
export const ERR_POLICY_DENIED = -32001;
export const ERR_CONFIRM_REQUIRED = -32002;

interface JsonRpcMessage {
  jsonrpc?: unknown; id?: unknown; method?: unknown;
  params?: { name?: unknown; arguments?: unknown };
  [k: string]: unknown;
}
const hasId = (m: JsonRpcMessage): boolean =>
  Object.prototype.hasOwnProperty.call(m, "id") && m.id !== undefined;
const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Run a stdio MCP proxy: client <-> gatepost <-> server command.
 * Only client->server `tools/call` requests are gated; everything else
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
  const confirmTimeoutMs = opts.confirmTimeoutMs ?? 30_000;
  if (!Number.isFinite(confirmTimeoutMs) || confirmTimeoutMs <= 0 || confirmTimeoutMs > 600_000) {
    log(`invalid confirm timeout ${confirmTimeoutMs}ms (must be 1..600000)`);
    return Promise.resolve(2);
  }
  const confirmer = opts.confirmer ?? createTtyConfirmer({ timeoutMs: confirmTimeoutMs, log });

  if (opts.dryRun) log("WARNING: --dry-run is on; policy is NOT enforced, would-deny calls are only logged");
  if (confirmMode === "allow") log("WARNING: --confirm-mode allow; confirmTools will run without human confirmation");
  if (opts.auditPath) {
    try { ensureAuditFile(opts.auditPath); }
    catch (e) { log(`cannot open audit log "${opts.auditPath}": ${(e as Error).message}`); return Promise.resolve(2); }
  }

  return new Promise((resolve) => {
    let child: ChildProcess;
    try {
      // No shell: the server command is operator-supplied argv, never a string to interpret.
      child = spawn(opts.command, opts.args ?? [], {
        stdio: ["pipe", "pipe", "inherit"],
        env: opts.env ?? process.env,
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
    // stream through unexamined rather than buffering unboundedly.
    const MAX_SERVER_SCAN = 1024 * 1024;
    let serverBuf: Buffer = Buffer.alloc(0);
    let serverOverflow = false;
    const writeToClientRaw = (chunk: Buffer): void => {
      if (!output.write(chunk)) {
        child.stdout!.pause();
        output.once("drain", () => child.stdout!.resume());
      }
    };
    const inspectServerLine = (line: Buffer): void => {
      if (line.length > MAX_SERVER_SCAN) return;
      try {
        const msg = JSON.parse(line.toString("utf8")) as JsonRpcMessage;
        if (typeof msg.method === "string" && hasId(msg))
          log(`server-initiated request "${msg.method}" forwarded (not policy-gated; ` +
            `governed by the capabilities the client declared)`);
      } catch { /* not JSON: forwarded as-is, server's problem */ }
    };
    child.stdout!.on("data", (chunk: Buffer) => {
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
        inspectServerLine(line);
        writeToClientRaw(line);
      }
      if (serverBuf.length > MAX_SERVER_SCAN) {
        writeToClientRaw(serverBuf);
        serverBuf = Buffer.alloc(0);
        serverOverflow = true;
      }
    });
    child.stdout!.on("end", () => {
      if (serverBuf.length) { writeToClientRaw(serverBuf); serverBuf = Buffer.alloc(0); }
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
    const audit = (call: ToolCall, verdict: Verdict, override?: string): boolean => {
      if (!opts.auditPath) return true;
      try {
        auditLog(opts.auditPath, call, verdict,
          { ...(opts.dryRun ? { dryRun: true } : {}), ...(override ? { override } : {}) });
        return true;
      } catch (e) {
        log(`cannot write audit log "${opts.auditPath}": ${(e as Error).message}`);
        return false;
      }
    };

    const handleMessage = async (msg: JsonRpcMessage): Promise<void> => {
      if (msg.method !== "tools/call") { forward(msg); return; }
      const name = msg.params?.name;
      // Refusals are audited too: a denied call must never leave no
      // trace just because it was malformed.
      const refuseMalformed = (tool: string, args: Record<string, unknown>, message: string): void => {
        const verdict: Verdict = {
          decision: "deny",
          reasons: [message],
          redactedArgs: evaluateCall({ redactKeys: opts.policy.redactKeys }, { tool, args }).redactedArgs,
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
      const verdict = evaluateCall(opts.policy, call);

      if (opts.dryRun) {
        audit(call, verdict);
        if (verdict.decision !== "allow") log(`dry-run: would ${verdict.decision} ${name} (${verdict.reasons.join("; ")})`);
        forward(msg);
        return;
      }
      if (verdict.decision === "allow") {
        if (!audit(call, verdict)) {
          rpcError(msg, ERR_POLICY_DENIED, "mcp-gatepost: audit log write failed; call denied (fail closed)",
            { decision: "deny", reasons: ["audit log write failed"] });
          return;
        }
        forward(msg);
        return;
      }
      if (verdict.decision === "confirm" && confirmMode === "allow") {
        if (!audit(call, verdict, "confirm-allowed")) {
          rpcError(msg, ERR_POLICY_DENIED, "mcp-gatepost: audit log write failed; call denied (fail closed)",
            { decision: "deny", reasons: ["audit log write failed"] });
          return;
        }
        forward(msg);
        return;
      }
      if (verdict.decision === "confirm" && confirmMode === "prompt") {
        const outcome = await confirmer(call, verdict);
        if (outcome === "approved") {
          if (!audit(call, verdict, "confirm-approved")) {
            rpcError(msg, ERR_POLICY_DENIED, "mcp-gatepost: audit log write failed; call denied (fail closed)",
              { decision: "deny", reasons: ["audit log write failed"] });
            return;
          }
          forward(msg);
          return;
        }
        const audited = audit(call, verdict, `confirm-${outcome}`);
        rpcError(msg, ERR_CONFIRM_REQUIRED,
          `mcp-gatepost: tool "${name}" requires human confirmation and was not approved (${outcome}). ` +
          `(${verdict.reasons.join("; ")})`,
          { decision: "confirm", reasons: verdict.reasons, confirmOutcome: outcome,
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
            `--confirm-mode prompt to be asked on the terminal, or remove it from confirmTools. ` +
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
