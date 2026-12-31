import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync } from "node:fs";
import type { Readable, Writable } from "node:stream";
import { auditLog, evaluateCall, type Policy } from "./index.js";

export interface ProxyOptions {
  policy: Policy;
  command: string;
  args?: string[];
  /** Forward everything; audit what would have been denied/confirmed. */
  dryRun?: boolean;
  /** "deny" (default): confirm verdicts become JSON-RPC errors — a stdio
   *  proxy has no TTY to ask a human. "allow": forward them, tagged in audit. */
  confirmMode?: "deny" | "allow";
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

/**
 * Run a stdio MCP proxy: client <-> gatepost <-> server command.
 * Only client->server `tools/call` requests are gated; everything else
 * (initialize, tools/list, ping, notifications, server responses) is
 * forwarded byte-for-byte. Resolves with the exit code to use.
 */
export function runProxy(opts: ProxyOptions): Promise<number> {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stdout;
  const log = opts.log ?? ((m: string) => process.stderr.write(`mcp-gatepost: ${m}\n`));
  const confirmMode = opts.confirmMode ?? "deny";

  if (opts.dryRun) log("WARNING: --dry-run is on; policy is NOT enforced, would-deny calls are only logged");
  if (confirmMode === "allow") log("WARNING: --confirm-mode allow; confirmTools will run without human confirmation");
  if (opts.auditPath) {
    try { appendFileSync(opts.auditPath, "", { mode: 0o600 }); }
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
    const finish = (code: number) => { if (!settled) { settled = true; resolve(code); } };

    child.on("error", (e) => {
      log(`failed to start server command "${opts.command}": ${e.message}`);
      finish(127);
    });
    child.stdout!.on("data", (chunk: Buffer) => { output.write(chunk); });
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

    const sendToClient = (msg: unknown) => output.write(JSON.stringify(msg) + "\n");
    const forward = (raw: string) => { child.stdin!.write(raw + "\n"); };

    const handleMessage = (msg: JsonRpcMessage, raw: string): void => {
      if (msg.method !== "tools/call") { forward(raw); return; }
      const name = msg.params?.name;
      if (typeof name !== "string" || name.trim() === "" || name !== name.trim()) {
        if (hasId(msg)) sendToClient({ jsonrpc: "2.0", id: msg.id,
          error: { code: -32602, message: "mcp-gatepost: tools/call params.name must be a non-empty string" } });
        return; // fail closed, never forward a call we cannot identify
      }
      const rawArgs = msg.params?.arguments;
      const args = (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs))
        ? rawArgs as Record<string, unknown> : {};
      const call = { tool: name, args };
      const verdict = evaluateCall(opts.policy, call);

      if (opts.dryRun) {
        if (opts.auditPath) auditLog(opts.auditPath, call, verdict, { dryRun: true });
        if (verdict.decision !== "allow") log(`dry-run: would ${verdict.decision} ${name} (${verdict.reasons.join("; ")})`);
        forward(raw);
        return;
      }
      if (verdict.decision === "allow") {
        if (opts.auditPath) auditLog(opts.auditPath, call, verdict);
        forward(raw);
        return;
      }
      if (verdict.decision === "confirm" && confirmMode === "allow") {
        if (opts.auditPath) auditLog(opts.auditPath, call, verdict, { override: "confirm-allowed" });
        forward(raw);
        return;
      }
      // deny, or confirm in deny mode: do not forward.
      if (opts.auditPath) auditLog(opts.auditPath, call, verdict);
      if (!hasId(msg)) return; // notification: JSON-RPC forbids replying; drop + audit only
      const isConfirm = verdict.decision === "confirm";
      sendToClient({ jsonrpc: "2.0", id: msg.id, error: {
        code: isConfirm ? ERR_CONFIRM_REQUIRED : ERR_POLICY_DENIED,
        message: isConfirm
          ? `mcp-gatepost: tool "${name}" requires human confirmation, but a stdio proxy has no TTY to ask on. ` +
            `Remove it from confirmTools, or restart with --confirm-mode allow if you accept the risk. (${verdict.reasons.join("; ")})`
          : `mcp-gatepost: tool call denied by policy: ${verdict.reasons.join("; ")}`,
        data: { decision: verdict.decision, reasons: verdict.reasons },
      }});
    };

    const handleLine = (line: string): void => {
      if (line.trim() === "") return;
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
          if (el && typeof el === "object") handleMessage(el as JsonRpcMessage, JSON.stringify(el));
        }
        return;
      }
      if (!parsed || typeof parsed !== "object") {
        log("dropping non-object client message (fail closed)");
        return;
      }
      handleMessage(parsed as JsonRpcMessage, line);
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
        handleLine(line);
      }
    });
    input.on("end", () => {
      if (buffer.trim() !== "") handleLine(buffer.replace(/\r$/, ""));
      buffer = "";
      child.stdin!.end(); // let the server shut down cleanly; exit handler resolves
    });
    input.on("error", () => { child.kill("SIGTERM"); });
  });
}
