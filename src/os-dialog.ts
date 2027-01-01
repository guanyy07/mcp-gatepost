import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import type { ConfirmAuditDetail, ToolCall, Verdict } from "./index.js";
import {
  sanitizeForTerminal, summarizeRedactedArgs,
  type ConfirmOutcome, type Confirmer,
} from "./confirm.js";

/** Native dialog tool used for one confirmation attempt. */
export type OsDialogKind = "osascript" | "zenity" | "kdialog" | "powershell";

/** Result of one dialog process, as reported by an `OsDialogRunner`. */
export interface OsDialogRunResult {
  /** Process exit code, or null when it never exited normally. */
  exitCode: number | null;
  stdout?: string;
  stderr?: string;
  signal?: string | null;
  /** The runner killed the dialog because the timeout elapsed. */
  timedOut?: boolean;
  /** Spawn error code, e.g. "ENOENT" when the dialog tool is missing. */
  errorCode?: string;
}

/**
 * Runs one dialog command. Injectable so tests (and embedders with a
 * custom process layer) can cover every platform's command
 * construction and outcome mapping without a real GUI. The default
 * runner spawns directly — never through a shell — with `windowsHide`,
 * caps captured output, and kills the dialog at `timeoutMs`.
 * Implementations should resolve (not reject) with `errorCode:
 * "ENOENT"` for a missing tool; a rejection carrying `code: "ENOENT"`
 * is treated the same way. Anything else that goes wrong denies.
 */
export type OsDialogRunner = (
  command: string,
  args: string[],
  opts: { timeoutMs: number; input?: string; env: NodeJS.ProcessEnv },
) => Promise<OsDialogRunResult>;

/** One candidate dialog invocation, in the order they are tried. */
export interface OsDialogCommand {
  dialog: OsDialogKind;
  command: string;
  args: string[];
  /** Constant script fed on stdin (osascript only; never call data). */
  input?: string;
}

export interface OsDialogConfirmerOptions {
  /** Decision timeout in ms (1..600000). Default 30000. */
  timeoutMs?: number;
  /** Selected server name, shown in the dialog when set. */
  serverName?: string;
  /** Platform to build dialogs for. Default `process.platform`;
   *  injectable so tests cover darwin/win32/linux on any host. */
  platform?: string;
  /** Environment for the dialog child and desktop detection
   *  (`XDG_CURRENT_DESKTOP`, `SystemRoot`, `PATH`, display vars).
   *  Default `process.env`. When given, it replaces — not merges —
   *  the child environment, so pass a complete one. */
  env?: NodeJS.ProcessEnv;
  /** Injectable process runner (tests, custom process layers). */
  runner?: OsDialogRunner;
  log?: (msg: string) => void;
}

const MAX_DIALOG_CHARS = 2000;
const MAX_CAPTURE_BYTES = 65_536;

/** Cap + single-line-sanitize one untrusted field for display. */
function displayField(text: string, max: number): string {
  const capped = text.length > max ? `${text.slice(0, max)}…` : text;
  return sanitizeForTerminal(capped);
}

/**
 * Render the dialog title/message. The message carries the same
 * summary level as the webhook default — tool, reasons, server, and
 * top-level argument keys with types/lengths of the *redacted*
 * arguments — never raw argument values, so file contents, message
 * bodies, paths, and secrets do not appear on screen (or in the
 * dialog process's argv). Untrusted fields are stripped of terminal
 * escapes/bidi controls and capped, so a tool name cannot fake extra
 * dialog lines or rewrite the question. The trade-off matches the
 * webhook default: the approver approves the tool and argument
 * shape, not e.g. the exact path a `write_file` targets; use
 * `--confirm-mode prompt` when the redacted arguments themselves
 * must be visible before approving.
 */
export function formatOsDialogMessage(
  call: ToolCall, verdict: Verdict,
  opts: { timeoutMs: number; counter: number; serverName?: string },
): { title: string; message: string } {
  const { summary, truncated } = summarizeRedactedArgs(verdict.redactedArgs);
  const entries = Object.entries(summary);
  const summaryText = entries.length
    ? entries.map(([key, s]) =>
        `${displayField(key, 64)}: ${s.type}${s.length !== undefined ? `(${s.length})` : ""}`,
      ).join(", ") + (truncated ? ", … (more arguments omitted)" : "")
    : "(none)";
  const secs = Math.max(1, Math.round(opts.timeoutMs / 1000));
  const lines = [
    "Allow this one MCP tool call?",
    "",
    `Tool: ${displayField(call.tool, 256)}`,
    ...(opts.serverName !== undefined
      ? [`Server: ${displayField(opts.serverName, 128)}`] : []),
    `Reason: ${verdict.reasons.slice(0, 5)
      .map((r) => displayField(r, 512)).join("; ") || "confirmation required"}`,
    `Arguments (summary only): ${summaryText}`,
    "",
    `Only approve if you expected this call. Denying, closing the dialog, ` +
      `or waiting ${secs}s denies it.`,
  ];
  let message = lines.join("\n");
  if (message.length > MAX_DIALOG_CHARS)
    message = `${message.slice(0, MAX_DIALOG_CHARS)}… [truncated]`;
  return {
    title: `mcp-gatepost: confirmation required (#${opts.counter})`,
    message,
  };
}

/**
 * Constant AppleScript, fed to `osascript -` on stdin. Title, message
 * and timeout arrive as argv (`item N of argv`) — never interpolated
 * into the script — so quotes or script syntax in untrusted text are
 * inert data. "Deny" is both the default and the cancel button:
 * Enter, Esc, and clicking Deny all deny; `giving up after` makes an
 * unattended dialog dismiss itself as a timeout.
 */
const OSASCRIPT = [
  "on run argv",
  "  set dialogTitle to item 1 of argv",
  "  set dialogMessage to item 2 of argv",
  "  set giveUpSeconds to (item 3 of argv) as integer",
  "  try",
  '    set dialogResult to display dialog dialogMessage with title dialogTitle buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" with icon caution giving up after giveUpSeconds',
  "  on error number -128",
  '    return "Deny"',
  "  end try",
  '  if gave up of dialogResult then return "Timeout"',
  "  return button returned of dialogResult",
  "end run",
  "",
].join("\n");

/** Escape text for kdialog's Qt rich-text rendering. */
function escapeKdialogText(message: string): string {
  return message
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/\n/g, "<br>");
}

/**
 * Constant PowerShell/WinForms script. `powershell.exe -Command` has
 * no separate argv channel for script arguments (trailing tokens are
 * parsed as part of the command), so title/message are embedded as
 * base64 literals — alphabet `[A-Za-z0-9+/=]` only, decoded as UTF-8
 * in the script — which makes injection through quotes, `$()`,
 * backticks, or newlines impossible by construction. Buttons are
 * Yes/No (MessageBox has no custom labels) with No as the default
 * button, so Enter denies. Exit 0 = Yes, 1 = No/close, 2 = error.
 */
function powershellScript(title: string, message: string): string {
  const encode = (text: string) => Buffer.from(text, "utf8").toString("base64");
  return [
    "$ErrorActionPreference = 'Stop'",
    "try {",
    "  Add-Type -AssemblyName System.Windows.Forms",
    `  $message = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encode(message)}'))`,
    `  $title = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encode(title)}'))`,
    "  $result = [System.Windows.Forms.MessageBox]::Show($message, $title,",
    "    [System.Windows.Forms.MessageBoxButtons]::YesNo,",
    "    [System.Windows.Forms.MessageBoxIcon]::Warning,",
    "    [System.Windows.Forms.MessageBoxDefaultButton]::Button2)",
    "  if ($result -eq [System.Windows.Forms.DialogResult]::Yes) { exit 0 } else { exit 1 }",
    "} catch { exit 2 }",
  ].join("\n");
}

/**
 * Candidate dialog commands for a platform, in probe order. Linux
 * tries zenity then kdialog (kdialog first on KDE/Plasma desktops);
 * a candidate is only skipped when its tool is missing (ENOENT) —
 * never after a user-visible dialog answered, so a rejection cannot
 * be re-asked through the other tool. Unsupported platforms return
 * an empty list (the confirmer then denies as unavailable).
 * No command is ever built as a shell string: untrusted text travels
 * as argv elements (macOS/Linux) or base64 literals (Windows).
 */
export function buildOsDialogCommands(
  platform: string, title: string, message: string, timeoutMs: number,
  env: NodeJS.ProcessEnv = process.env,
): OsDialogCommand[] {
  const secs = Math.min(600, Math.max(1, Math.ceil(timeoutMs / 1000)));
  if (platform === "darwin") {
    return [{
      dialog: "osascript",
      // Absolute path: the system tool, not whatever PATH resolves to.
      command: "/usr/bin/osascript",
      args: ["-", title, message, String(secs)],
      input: OSASCRIPT,
    }];
  }
  if (platform === "win32") {
    const root = env.SystemRoot ?? env.windir;
    const command = root && /^[A-Za-z]:[\\/]/.test(root)
      ? `${root.replace(/[\\/]+$/, "")}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`
      : "powershell.exe";
    return [{
      dialog: "powershell",
      command,
      args: ["-NoProfile", "-NonInteractive", "-STA", "-Command",
        powershellScript(title, message)],
    }];
  }
  if (platform === "linux") {
    const zenity: OsDialogCommand = {
      dialog: "zenity",
      command: "zenity",
      args: [
        "--question",
        // Untrusted text must render literally, not as Pango markup.
        "--no-markup",
        // Deny (Cancel) takes focus by default: Enter denies.
        "--default-cancel",
        `--title=${title}`,
        `--text=${message}`,
        "--ok-label=Allow",
        "--cancel-label=Deny",
        `--timeout=${secs}`,
      ],
    };
    const kdialog: OsDialogCommand = {
      dialog: "kdialog",
      command: "kdialog",
      args: [
        "--title", title,
        "--warningyesno", escapeKdialogText(message),
        "--yes-label", "Allow",
        "--no-label", "Deny",
      ],
    };
    const desktop = `${env.XDG_CURRENT_DESKTOP ?? ""} ${env.XDG_SESSION_DESKTOP ?? ""}`;
    return /kde|plasma/i.test(desktop) ? [kdialog, zenity] : [zenity, kdialog];
  }
  return [];
}

const NO_DISPLAY = /cannot open display|could not connect to display|no display specified|failed to connect to (the )?display/i;

/**
 * Map one dialog process result to a confirmation outcome.
 * Fail-closed: only each tool's explicit affirmative approves —
 * zenity/kdialog/powershell exit 0, osascript returning exactly
 * "Allow". Cancel/close/Esc reject; the tools' own timeout signals
 * (zenity exit 5, osascript "Timeout") and runner kills time out;
 * missing display, unexpected exit codes, signals, and garbage
 * output are unavailable. `detail` is a fixed audit code.
 */
export function interpretOsDialogResult(
  dialog: OsDialogKind, result: OsDialogRunResult,
): { outcome: ConfirmOutcome; detail?: string } {
  if (result.timedOut) return { outcome: "timeout", detail: "timeout" };
  if (result.errorCode === "ENOENT")
    return { outcome: "unavailable", detail: "dialog-unavailable" };
  if (result.errorCode || result.exitCode === null)
    return { outcome: "unavailable", detail: "dialog-error" };
  const stderr = result.stderr ?? "";
  if (result.exitCode !== 0 && NO_DISPLAY.test(stderr))
    return { outcome: "unavailable", detail: "no-display" };
  switch (dialog) {
    case "osascript": {
      if (result.exitCode === 0) {
        const answer = (result.stdout ?? "").trim();
        if (answer === "Allow") return { outcome: "approved" };
        if (answer === "Deny") return { outcome: "rejected" };
        if (answer === "Timeout") return { outcome: "timeout", detail: "timeout" };
        return { outcome: "unavailable", detail: "dialog-error" };
      }
      // User canceled (-128) if the script's own handler did not run.
      if (/-128|user canceled/i.test(stderr)) return { outcome: "rejected" };
      return { outcome: "unavailable", detail: "dialog-error" };
    }
    case "zenity":
      if (result.exitCode === 0) return { outcome: "approved" };
      if (result.exitCode === 1) return { outcome: "rejected" };
      if (result.exitCode === 5) return { outcome: "timeout", detail: "timeout" };
      return { outcome: "unavailable", detail: "dialog-error" };
    case "kdialog":
      if (result.exitCode === 0) return { outcome: "approved" };
      // 1 = No, 2 = Cancel/Esc/close.
      if (result.exitCode === 1 || result.exitCode === 2)
        return { outcome: "rejected" };
      return { outcome: "unavailable", detail: "dialog-error" };
    case "powershell":
      if (result.exitCode === 0) return { outcome: "approved" };
      if (result.exitCode === 1) return { outcome: "rejected" };
      return { outcome: "unavailable", detail: "dialog-error" };
  }
}

/**
 * Default runner: spawn the dialog directly (no shell), feed the
 * constant script on stdin when present, cap captured output, and
 * kill the dialog at the timeout (SIGTERM, then SIGKILL after a
 * short grace) so an unattended prompt cannot outlive its decision
 * window. Spawn failures resolve with `errorCode` instead of
 * rejecting, so a missing tool is data, not an exception.
 */
const defaultRunner: OsDialogRunner = (command, args, opts) =>
  new Promise<OsDialogRunResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdout = "";
    let stderr = "";
    const finish = (result: OsDialogRunResult) => {
      if (!settled) { settled = true; resolve(result); }
    };
    let child;
    try {
      child = spawn(command, args, {
        shell: false,
        windowsHide: true,
        env: opts.env,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (e) {
      finish({ exitCode: null, errorCode: (e as NodeJS.ErrnoException).code ?? "spawn-error" });
      return;
    }
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill("SIGTERM"); } catch { /* already gone */ }
      setTimeout(() => {
        try { child.kill("SIGKILL"); } catch { /* already gone */ }
        child.stdin?.destroy();
        child.stdout?.destroy();
        child.stderr?.destroy();
        finish({ exitCode: null, stdout, stderr, timedOut: true });
      }, 300);
    }, opts.timeoutMs);
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => {
      if (stdout.length < MAX_CAPTURE_BYTES) stdout += chunk.slice(0, MAX_CAPTURE_BYTES);
    });
    child.stderr?.on("data", (chunk: string) => {
      if (stderr.length < MAX_CAPTURE_BYTES) stderr += chunk.slice(0, MAX_CAPTURE_BYTES);
    });
    child.on("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish({ exitCode: null, stdout, stderr, timedOut,
        errorCode: e.code ?? "spawn-error" });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      finish({ exitCode: code, stdout, stderr, signal, timedOut });
    });
    child.stdin?.on("error", () => { /* dialog exited before reading */ });
    if (opts.input !== undefined) child.stdin?.end(opts.input);
    else child.stdin?.end();
  });

/**
 * Native OS-dialog confirmer for GUI clients: macOS `osascript`
 * dialog, Linux `zenity`/`kdialog` (whichever is installed; KDE
 * desktops prefer kdialog), Windows PowerShell/WinForms MessageBox.
 * Fail-closed in every path — only the explicit affirmative button
 * approves; denial, close/Esc, timeout, a missing dialog tool, no
 * display, an unsupported platform, and any unexpected exit code or
 * runner failure all deny. The dialog shows the webhook-level
 * argument summary, never raw argument values, and no shell ever
 * interprets call data. Outcomes carry audit detail
 * (`channel: "os-dialog"`) like the webhook confirmer.
 */
export function createOsDialogConfirmer(
  opts: OsDialogConfirmerOptions = {},
): Confirmer {
  const timeoutMs = opts.timeoutMs ?? 30_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 600_000)
    throw new RangeError(
      `os-dialog confirmation timeout must be 1..600000ms, got ${timeoutMs}`);
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const runner = opts.runner ?? defaultRunner;
  const log = opts.log ?? (() => {});
  let counter = 0;
  let warnedUnavailable = false;

  const confirmer: Confirmer = async (call, verdict) => {
    counter += 1;
    const requestId = randomUUID();
    const started = Date.now();
    const finish = (
      outcome: ConfirmOutcome, detail?: string, dialog?: OsDialogKind,
    ) => ({
      outcome,
      confirmAudit: {
        channel: "os-dialog" as const, outcome, requestId,
        ...(dialog ? { dialog } : {}),
        latencyMs: Date.now() - started,
        ...(detail ? { detail } : {}),
      } satisfies ConfirmAuditDetail,
    });
    const warnUnavailable = (detail: string, hint: string) => {
      if (warnedUnavailable) return;
      warnedUnavailable = true;
      log(`--confirm-mode os-dialog: ${hint}; confirm tools will be denied ` +
        `(fail closed). ${detail === "dialog-unavailable"
          ? "Install zenity or kdialog (Linux), or use --confirm-mode prompt|webhook."
          : "Use --confirm-mode prompt|webhook instead."}`);
    };

    const { title, message } = formatOsDialogMessage(call, verdict, {
      timeoutMs, counter, serverName: opts.serverName,
    });
    const candidates = buildOsDialogCommands(platform, title, message, timeoutMs, env);
    if (!candidates.length) {
      warnUnavailable("unsupported-platform",
        `no native dialog is supported on platform "${platform}"`);
      return finish("unavailable", "unsupported-platform");
    }

    const deadline = started + timeoutMs;
    for (const candidate of candidates) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        log(`os-dialog confirmation for "${displayField(call.tool, 256)}" ` +
          `timed out after ${timeoutMs}ms — denied`);
        return finish("timeout", "timeout", candidate.dialog);
      }
      let result: OsDialogRunResult;
      try {
        const run = runner(candidate.command, candidate.args, {
          timeoutMs: remaining, input: candidate.input, env,
        });
        // A wedged runner must not hang the proxy past the decision
        // window; a late approval after the timeout is ignored.
        run.catch(() => { /* handled by the race below */ });
        let timer: NodeJS.Timeout | undefined;
        const raced = await Promise.race([
          run.then((r) => ({ kind: "result" as const, result: r })),
          new Promise<{ kind: "timeout" }>((resolveRace) => {
            timer = setTimeout(() => resolveRace({ kind: "timeout" }), remaining);
                  }),
        ]).finally(() => { if (timer) clearTimeout(timer); });
        if (raced.kind === "timeout") {
          log(`os-dialog confirmation for "${displayField(call.tool, 256)}" ` +
            `timed out after ${timeoutMs}ms — denied`);
          return finish("timeout", "timeout", candidate.dialog);
        }
        result = raced.result;
      } catch (e) {
        if ((e as NodeJS.ErrnoException)?.code === "ENOENT") continue;
        warnUnavailable("dialog-error",
          `dialog tool "${candidate.dialog}" failed to run`);
        return finish("unavailable", "dialog-error", candidate.dialog);
      }
      // Missing tool: probe the next candidate. Every other result —
      // including rejection — is final and never re-asked.
      if (result.errorCode === "ENOENT") continue;
      const { outcome, detail } = interpretOsDialogResult(candidate.dialog, result);
      if (outcome === "timeout")
        log(`os-dialog confirmation for "${displayField(call.tool, 256)}" ` +
          `timed out after ${timeoutMs}ms — denied`);
      if (outcome === "unavailable")
        warnUnavailable(detail ?? "dialog-error",
          detail === "no-display"
            ? `dialog tool "${candidate.dialog}" could not reach a display`
            : `dialog tool "${candidate.dialog}" did not produce a decision`);
      return finish(outcome, detail, candidate.dialog);
    }
    warnUnavailable("dialog-unavailable",
      `no dialog tool found (tried ${candidates.map((c) => c.dialog).join(", ")})`);
    return finish("unavailable", "dialog-unavailable");
  };
  return confirmer;
}
