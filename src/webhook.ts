import { createHmac, randomUUID } from "node:crypto";
import {
  confirmWebhookUrlProblem, parsePolicyJson, PolicyError,
  type ConfirmAuditDetail, type ConfirmWebhook, type ToolCall, type Verdict,
} from "./index.js";
import type { ConfirmOutcome, Confirmer } from "./confirm.js";

export type { ConfirmWebhook };

/** Response bodies are a decision, not a document: anything larger is
 *  not a well-formed approval and is refused unread beyond the cap. */
const MAX_RESPONSE_BYTES = 16_384;
const MAX_SUMMARY_KEYS = 50;

export interface WebhookConfirmerOptions {
  /** Decision timeout in ms. Overrides `config.timeoutMs`; the proxy
   *  passes `--confirm-timeout` here when the operator gave one. */
  timeoutMs?: number;
  /** Selected server name, included in the request body when set. */
  serverName?: string;
  /** Environment the HMAC secret is read from (per request, so
   *  rotation works). Default `process.env` — gatepost's own
   *  environment, never the server child's: do not `--env-allow` the
   *  secret variable into the MCP server. */
  env?: NodeJS.ProcessEnv;
  /** Injectable fetch (tests, custom agents). Default global fetch. */
  fetchFn?: typeof fetch;
  log?: (msg: string) => void;
}

/** One top-level argument, summarized without its value. */
interface ArgSummary { type: string; length?: number }

function summarizeArgs(redactedArgs: Record<string, unknown>): {
  summary: Record<string, ArgSummary>; truncated: boolean;
} {
  const summary: Record<string, ArgSummary> = {};
  let truncated = false;
  for (const [key, value] of Object.entries(redactedArgs)) {
    if (Object.keys(summary).length >= MAX_SUMMARY_KEYS) { truncated = true; break; }
    // Keys come from the redacted args, so a secret-shaped key is
    // already placeholdered; still cap length — keys are
    // attacker-controlled and the endpoint only needs the shape.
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
 * Build the approval request body. Deliberately minimal: the endpoint
 * learns which tool wants to run, why it needs approval, and the
 * *shape* of the arguments (top-level keys, types, lengths of the
 * redacted representation) — never raw argument values, which can
 * carry file contents, message bodies, or secrets redaction cannot
 * recognize. (No hash of the arguments either: a sha256 of
 * low-entropy args — a lone file path — is dictionary-confirmable
 * by the endpoint, quietly defeating the summary-only default; the
 * requestId is the correlation handle.)
 * `includeRedactedArgs` is the operator's explicit opt-in to also
 * send the redacted arguments (what the terminal prompt shows), for
 * a trusted/local approval service that must display them.
 */
export function buildWebhookConfirmRequest(
  config: ConfirmWebhook,
  call: ToolCall,
  verdict: Verdict,
  meta: { requestId: string; now: Date; timeoutMs: number; serverName?: string },
): Record<string, unknown> {
  const { summary, truncated } = summarizeArgs(verdict.redactedArgs);
  return {
    type: "mcp-gatepost.confirmation",
    version: 1,
    requestId: meta.requestId,
    timestamp: meta.now.toISOString(),
    expiresAt: new Date(meta.now.getTime() + meta.timeoutMs).toISOString(),
    timeoutMs: meta.timeoutMs,
    ...(meta.serverName !== undefined ? { server: meta.serverName } : {}),
    tool: call.tool.length > 256 ? `${call.tool.slice(0, 256)}…` : call.tool,
    reasons: verdict.reasons.slice(0, 5).map((r) => (r.length > 512 ? `${r.slice(0, 512)}…` : r)),
    argsSummary: summary,
    ...(truncated ? { argsSummaryTruncated: true } : {}),
    ...(config.includeRedactedArgs ? { redactedArgs: verdict.redactedArgs } : {}),
  };
}

/** Read a response body with a hard byte cap; null when it exceeds it. */
async function readCapped(res: Response): Promise<string | null> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Strictly interpret an approval response body: exactly
 * `{"approved":true}` or `{"approved":false}` — one boolean key, no
 * extras, no duplicate keys (last-wins ambiguity must not approve),
 * nothing truthy-but-not-boolean. Anything else is null (deny).
 */
export function parseWebhookDecision(body: string): boolean | null {
  let parsed: unknown;
  try { parsed = parsePolicyJson(body); } // duplicate-key-rejecting JSON parse
  catch { return null; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const keys = Object.keys(parsed);
  if (keys.length !== 1 || keys[0] !== "approved") return null;
  const approved = (parsed as { approved: unknown }).approved;
  return typeof approved === "boolean" ? approved : null;
}

/**
 * Out-of-band confirmer for GUI clients: POST the approval request to
 * the operator-configured `confirmWebhook` URL and wait for the
 * decision. Fail-closed in every path — only a 2xx response with
 * `Content-Type: application/json` and a strict `{"approved":true}`
 * body approves; rejection, timeout, non-2xx (redirects are not
 * followed, so an endpoint cannot bounce the decision elsewhere),
 * network/TLS errors, oversized or malformed bodies, and a missing
 * HMAC secret all deny. The URL comes from the local policy only;
 * nothing the MCP server or the tool arguments contain can influence
 * where this POST goes or what it carries.
 *
 * Throws PolicyError at creation when the config is invalid (library
 * callers who bypassed `validatePolicy`), so a bad endpoint refuses
 * to start instead of denying mysteriously per call.
 */
export function createWebhookConfirmer(
  config: ConfirmWebhook,
  opts: WebhookConfirmerOptions = {},
): Confirmer {
  const urlProblem = confirmWebhookUrlProblem(config?.url);
  if (urlProblem) throw new PolicyError([`confirmWebhook.url ${urlProblem}`]);
  const timeoutMs = opts.timeoutMs ?? config.timeoutMs ?? 30_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 600_000)
    throw new PolicyError([`confirmWebhook timeout must be 1..600000ms, got ${timeoutMs}`]);
  if (config.secretEnv !== undefined &&
      !/^[A-Za-z_][A-Za-z0-9_]*$/.test(config.secretEnv))
    throw new PolicyError([`confirmWebhook.secretEnv must be an environment variable name`]);
  if (config.includeRedactedArgs !== undefined &&
      typeof config.includeRedactedArgs !== "boolean")
    throw new PolicyError([`confirmWebhook.includeRedactedArgs must be true or false`]);
  const log = opts.log ?? (() => {});
  const fetchFn = opts.fetchFn ?? fetch;
  let warnedMissingSecret = false;

  const confirmer: Confirmer = async (call, verdict) => {
    const requestId = randomUUID();
    const started = Date.now();
    const finish = (outcome: ConfirmOutcome, detail?: string, status?: number) => ({
      outcome,
      confirmAudit: {
        channel: "webhook" as const, outcome, requestId,
        ...(status !== undefined ? { status } : {}),
        latencyMs: Date.now() - started,
        ...(detail ? { detail } : {}),
      } satisfies ConfirmAuditDetail,
    });

    // Signing is never silently downgraded: a configured secretEnv
    // whose variable is missing/empty denies without sending, so the
    // endpoint never sees an unsigned request it might accept.
    let secret: string | undefined;
    if (config.secretEnv !== undefined) {
      secret = (opts.env ?? process.env)[config.secretEnv];
      if (!secret) {
        if (!warnedMissingSecret) {
          warnedMissingSecret = true;
          log(`confirmWebhook.secretEnv "${config.secretEnv}" is not set (or empty) in ` +
            `gatepost's environment; confirm tools will be denied (fail closed) ` +
            `rather than sent unsigned.`);
        }
        return finish("unavailable", "missing-secret");
      }
    }

    const now = new Date();
    const body = JSON.stringify(buildWebhookConfirmRequest(config, call, verdict, {
      requestId, now, timeoutMs, serverName: opts.serverName,
    }));
    const timestamp = Math.floor(now.getTime() / 1000).toString();
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      "user-agent": "mcp-gatepost",
      "x-gatepost-request-id": requestId,
      "x-gatepost-timestamp": timestamp,
    };
    if (secret !== undefined) {
      // Stripe-style: HMAC over "<unix-seconds>.<raw body>", so the
      // receiver can verify authenticity and reject stale replays.
      const signature = createHmac("sha256", secret)
        .update(`${timestamp}.${body}`).digest("hex");
      headers["x-gatepost-signature"] = `sha256=${signature}`;
    }

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
    try {
      const res = await fetchFn(config.url, {
        method: "POST",
        headers,
        body,
        redirect: "manual", // a redirect must not move the decision
        signal: controller.signal,
      });
      if (res.status < 200 || res.status >= 300) {
        await res.body?.cancel().catch(() => {});
        log(`webhook confirmation for "${call.tool}" denied: endpoint answered ` +
          `HTTP ${res.status} (only 2xx with {"approved":true} approves)`);
        return finish("unavailable", "http-status", res.status);
      }
      const contentType = res.headers.get("content-type") ?? "";
      if (!/^application\/json\b/i.test(contentType.trim())) {
        await res.body?.cancel().catch(() => {});
        log(`webhook confirmation for "${call.tool}" denied: response is not application/json`);
        return finish("unavailable", "invalid-response", res.status);
      }
      const text = await readCapped(res);
      if (text === null) {
        log(`webhook confirmation for "${call.tool}" denied: response body too large`);
        return finish("unavailable", "invalid-response", res.status);
      }
      const decision = parseWebhookDecision(text);
      if (decision === null) {
        log(`webhook confirmation for "${call.tool}" denied: response is not exactly ` +
          `{"approved":true|false}`);
        return finish("unavailable", "invalid-response", res.status);
      }
      return finish(decision ? "approved" : "rejected", undefined, res.status);
    } catch {
      // Never log the raw error: fetch errors can embed the URL, whose
      // path/query may be a credential.
      if (timedOut) {
        log(`webhook confirmation for "${call.tool}" timed out after ${timeoutMs}ms — denied`);
        return finish("timeout", "timeout");
      }
      log(`webhook confirmation for "${call.tool}" denied: endpoint unreachable ` +
        `(network/TLS error)`);
      return finish("unavailable", "network-error");
    } finally {
      clearTimeout(timer);
    }
  };
  return confirmer;
}
