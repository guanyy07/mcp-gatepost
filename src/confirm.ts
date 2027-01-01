import { createHash } from "node:crypto";
import { openSync, closeSync } from "node:fs";
import { ReadStream as TtyReadStream, WriteStream as TtyWriteStream } from "node:tty";
import { createInterface, type Interface } from "node:readline";
import type { ConfirmAuditDetail, ToolCall, Verdict } from "./index.js";

/** Outcome of asking a human. Anything but "approved" fails closed. */
export type ConfirmOutcome = "approved" | "rejected" | "timeout" | "unavailable";
/** A confirmer may also report audit-safe channel detail (the webhook
 *  and OS-dialog confirmers do); the proxy records it in the audit entry. */
export interface ConfirmResult {
  outcome: ConfirmOutcome;
  confirmAudit?: ConfirmAuditDetail;
}
export type Confirmer = ((call: ToolCall, verdict: Verdict) =>
  Promise<ConfirmOutcome | ConfirmResult>) & {
  /** Release the terminal, if the confirmer holds one. */
  close?: () => void;
};

const MAX_PROMPT_CHARS = 2000;
const MAX_SUMMARY_KEYS = 50;

/** One top-level argument, summarized without its value. */
export interface ArgSummary { type: string; length?: number }

/**
 * Summarize the *redacted* arguments as top-level keys with value
 * types/lengths — the most the webhook and OS-dialog confirmers ever
 * show by default. Raw argument values (file contents, message
 * bodies, paths, secrets redaction cannot recognize) stay local to
 * the proxy; lengths are of the redacted representation, so a
 * redacted secret contributes the placeholder's length, not its own.
 */
export function summarizeRedactedArgs(redactedArgs: Record<string, unknown>): {
  summary: Record<string, ArgSummary>; truncated: boolean;
} {
  const summary: Record<string, ArgSummary> = {};
  let truncated = false;
  for (const [key, value] of Object.entries(redactedArgs)) {
    if (Object.keys(summary).length >= MAX_SUMMARY_KEYS) { truncated = true; break; }
    // Keys come from the redacted args, so a secret-shaped key is
    // already placeholdered; still cap length — keys are
    // attacker-controlled and the approver only needs the shape.
    const shownKey = key.length > 64 ? `${key.slice(0, 64)}…` : key;
    if (typeof value === "string") summary[shownKey] = { type: "string", length: value.length };
    else if (Array.isArray(value)) summary[shownKey] = { type: "array", length: value.length };
    else if (value && typeof value === "object")
      summary[shownKey] = { type: "object", length: Object.keys(value).length };
    else summary[shownKey] = { type: value === null ? "null" : typeof value };
  }
  return { summary, truncated };
}

/**
 * Make untrusted text safe to print on a terminal: strip C0/C1 controls,
 * DEL, and Unicode format/bidi characters (U+202A–202E, U+2066–2069,
 * zero-width chars, BOM) that could rewrite the prompt, hide arguments,
 * or trigger terminal features (OSC 52 clipboard, hyperlinks, ...).
 * Newlines/tabs become visible escapes so one argument cannot fake
 * additional prompt lines.
 */
export function sanitizeForTerminal(text: string): string {
  return text
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t")
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "�");
}

/** Render the confirmation prompt. Args are already redacted by the verdict. */
export function formatConfirmPrompt(
  call: ToolCall, verdict: Verdict, timeoutMs: number, counter: number,
): string {
  const argsJson = JSON.stringify(verdict.redactedArgs);
  const hash = createHash("sha256").update(argsJson).digest("hex").slice(0, 12);
  const shown = argsJson.length > MAX_PROMPT_CHARS
    ? `${argsJson.slice(0, MAX_PROMPT_CHARS)}… [truncated: ${argsJson.length - MAX_PROMPT_CHARS} of ${argsJson.length} chars omitted]`
    : argsJson;
  const secs = Math.round(timeoutMs / 1000);
  return [
    "",
    `mcp-gatepost: confirmation required (#${counter})`,
    `  tool: ${sanitizeForTerminal(call.tool)}`,
    `  args (redacted, sha256:${hash}): ${sanitizeForTerminal(shown)}`,
    `  reason: ${sanitizeForTerminal(verdict.reasons.join("; "))}`,
    // The decision line is last so scrollback tricks cannot hide it.
    `Allow this one call? Type "y" then Enter within ${secs}s (anything else, or timeout, denies): `,
  ].join("\n");
}

interface TtySession {
  rl: Interface;
  output: NodeJS.WritableStream;
  /** Resolver for the outstanding prompt, or null between prompts. */
  pending: ((line: string | null) => void) | null;
  close: () => void;
}

function openTtySession(onLine: (line: string) => void, onClose: () => void): TtySession {
  let inFd: number, outFd: number;
  if (process.platform === "win32") {
    // CONIN$ is input-only; the prompt must go to CONOUT$.
    inFd = openSync("CONIN$", "r");
    try { outFd = openSync("CONOUT$", "w"); }
    catch (e) { closeSync(inFd); throw e; }
  } else {
    // /dev/tty is the controlling terminal even when stdin/stdout are
    // pipes (which they always are for an MCP stdio proxy). Opening it
    // fails with ENXIO when there is no controlling terminal
    // (GUI-launched client, CI, daemon) — treated as "unavailable".
    // Read and write are separate fds: sharing one between a ReadStream
    // and a WriteStream double-closes it (EBADF crash).
    inFd = openSync("/dev/tty", "r");
    try { outFd = openSync("/dev/tty", "w"); }
    catch (e) { closeSync(inFd); throw e; }
  }
  // tty streams (libuv handles), not fs streams: a pending fs.read on a
  // terminal blocks a threadpool thread and even process.exit() cannot
  // terminate the process while it is outstanding.
  const input = new TtyReadStream(inFd);
  const output = new TtyWriteStream(outFd);
  input.on("error", () => {}); output.on("error", () => {});
  const rl = createInterface({ input, terminal: false });
  rl.on("line", onLine);
  rl.on("close", onClose);
  return {
    rl, output, pending: null,
    close: () => { rl.close(); input.destroy(); output.destroy(); },
  };
}

/**
 * Interactive confirmer backed by the controlling terminal.
 * Fail-closed in every path: no TTY, EOF, timeout, or any answer other
 * than an explicit "y"/"yes" all deny. Prompts are serialized by the
 * proxy, so at most one is outstanding at a time.
 *
 * One terminal session is kept for the confirmer's lifetime: reopening
 * /dev/tty per prompt lets a destroyed stream's pending read swallow
 * the next answer. Lines typed while no prompt is outstanding (including
 * a late answer after a timeout) are discarded, so they can never
 * approve a later call.
 */
export function createTtyConfirmer(opts: {
  timeoutMs: number;
  log?: (msg: string) => void;
}): Confirmer {
  const log = opts.log ?? (() => {});
  let counter = 0;
  let warnedUnavailable = false;
  let session: TtySession | null = null;

  const ensureSession = (): TtySession | null => {
    if (session) return session;
    try {
      session = openTtySession(
        (line) => {
          const pending = session?.pending;
          if (session) session.pending = null;
          pending?.(line); // no pending prompt: stray/late input, dropped
        },
        () => {
          const pending = session?.pending;
          session = null;
          pending?.("");
        },
      );
      return session;
    } catch (e) {
      if (!warnedUnavailable) {
        warnedUnavailable = true;
        log(`--confirm-mode prompt: no controlling terminal available (${(e as Error).message}); ` +
          `confirm tools will be denied (fail closed). Run the client from a terminal, ` +
          `or choose --confirm-mode deny|allow explicitly.`);
      }
      return null;
    }
  };

  const confirmer: Confirmer = async (call, verdict) => {
    counter += 1;
    const s = ensureSession();
    if (!s) return "unavailable";
    try {
      s.output.write(formatConfirmPrompt(call, verdict, opts.timeoutMs, counter));
      const answer = await new Promise<string | null>((resolve) => {
        const timer = setTimeout(() => { s.pending = null; resolve(null); }, opts.timeoutMs);
        s.pending = (line) => { clearTimeout(timer); resolve(line); };
      });
      if (answer === null) {
        s.output.write("\nmcp-gatepost: confirmation timed out — denied.\n");
        return "timeout";
      }
      const yes = /^(y|yes)$/i.test(answer.trim());
      s.output.write(yes ? "mcp-gatepost: approved (this call only).\n" : "mcp-gatepost: denied.\n");
      return yes ? "approved" : "rejected";
    } catch {
      return "unavailable";
    }
  };
  confirmer.close = () => { session?.close(); session = null; };
  return confirmer;
}
