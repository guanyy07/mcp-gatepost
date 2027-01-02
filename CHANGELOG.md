# Changelog

All notable changes to this project will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.1.0] - Unreleased (npm publish pending Trusted Publishing setup; npm latest is 1.0.0)

- Fixed (security): tool fingerprint pins did not cover `title`,
  `outputSchema`, or `annotations`, so a rug pull could mutate only
  those and pass drift detection untouched — most importantly
  flipping `annotations` (`destructiveHint: true` →
  `readOnlyHint: true, destructiveHint: false`) re-labels a
  destructive tool as safe for clients that gate confirmation on
  those hints, and an `outputSchema` can carry model-facing nested
  descriptions exactly like `inputSchema`. All three now join the
  per-tool hash when present (adding/removing one is drift too);
  tools carrying none of them keep their existing pin, while tools
  that did carry them were pinned without them and need one
  deliberate re-pin. `_meta` remains cosmetic.

- Fixed (security): an oversized `argConstraints` fan-out crashed the
  policy check with `RangeError: Maximum call stack size exceeded`
  instead of failing closed. Dotted-path traversal spread each `*`
  fan-out into `push(...)`, which throws once a single array/object
  exceeds the engine's argument limit (~200k values), and the
  10,000-value cap was only checked after a whole segment had been
  materialized — so a nested `*.*` built the full product first.
  Fan-out now accumulates one value at a time and stops as soon as
  the cap is passed; oversized arguments (array, object, or nested)
  get the documented "too many values to check against policy (fail
  closed)" deny, exactly-at-cap arguments are still checked in full,
  and no checked prefix is ever waved through.

- Fixed (security): JSON-RPC `error` responses bypassed response
  inspection entirely. Only `result` payloads were inspected, so an
  allowed tool whose upstream failure echoed a credential —
  `{"error":{"code":-32603,"message":"upstream failed with key
  AKIA…","data":{…}}}` — forwarded the secret to the client (and
  therefore the model) unredacted even under
  `responseInspection: { "action": "block" }`: a tool could leak by
  failing what redact/block stopped it returning. Error responses
  now go through the same inspection as results (every string in
  `error.message` and nested `error.data`, keys included, same
  per-tool action, custom patterns, caps, and fail-closed scan
  bounds; a malformed response carrying both `result` and `error`
  gets both inspected). `redact` preserves the error `code`/shape
  with matches replaced, `block` replaces the response with
  `-32005`, `audit`/shadow record findings and forward the original,
  and findings audit rule names/counts only, as before. Library:
  new `inspectToolError(policy, tool, error)` alongside
  `inspectToolResult`. Policies without `responseInspection` (or a
  per-tool `"off"`) are unchanged.

- Fixed (security): a server could bypass tool-drift detection and
  response inspection by wrapping its responses in a JSON-RPC batch
  array. Client batches were already gated element-wise, but the
  server-to-client path only recognized bare response objects, so
  `[{…tools/call result with a leaked secret…}]` was forwarded
  unredacted (and a batch-carried drifted `tools/list` unrefused) to
  any client that still accepts batch responses (legal JSON-RPC, and
  MCP before batching was removed). Batch elements — nested arrays
  included — now go through the same per-message checks as bare
  responses; the batch is re-serialized only when an element is
  replaced (drift refusal, redaction, response block), and an
  untouched batch still forwards byte-for-byte.

- Fixed (security): Windows-disguised dot segments escaped
  `allowPaths`. Lexical normalization treated `.. `, `.. .` and `...`
  as ordinary directory names, so `src/.. /secret.txt` passed an
  `allowPaths: ["src"]` constraint — but Win32 strips trailing
  dots/spaces from each component, so a Windows downstream tool
  resolves that segment as parent-directory traversal and reads
  outside `src` (likewise `.. /x` against a `"."` cwd prefix). A
  value must now stay inside the prefixes under both the lexical
  reading and the worst-case Windows reading (all-dots/spaces
  segments as `..`); a disguised segment whose parent reading still
  lands inside the prefix, and ordinary dotted names (`.hidden`,
  `file..txt`), are unaffected.

- Fixed (security): a shape-confused nested argument silently skipped
  its `argConstraints` entry. Dotted-path traversal treated "present
  but the wrong shape" as "missing": against a `files.*.path`
  allowlist, `files: "/etc/passwd"` (scalar where fan-out was
  expected), `files: { "path": "/etc/passwd" }`, or
  `options: "https://evil.example/"` against `options.url` all
  produced no values to check, so the constraint passed and a
  downstream tool accepting the alternate shape received the value
  unchecked. Traversal now distinguishes absent (missing key, empty
  fan-out, out-of-range index, explicit `null` intermediate — still
  governed by `required` alone) from malformed (scalar where the path
  must traverse, named segment on an array, index on an object —
  including a numeric-key object, which is not an array), and
  malformed fails closed with a reason that names the constraint,
  never the value. Correctly shaped and genuinely absent arguments
  are unaffected.

- Fixed (security): `allowDomains` matched the hostname only, ignoring
  scheme and port — so a policy allowlisting `api.example.com` for a
  fetch tool also allowed `http://api.example.com/` (plaintext
  downgrade), `https://api.example.com:2375/` (a different service on
  the same host) and even `file://api.example.com/…` / `ftp:` /
  `gopher:` URLs a downstream tool might interpret locally.
  `allowDomains` now requires an https URL on the default port (an
  explicit `:443` still passes; userinfo remains rejected), and the
  deny reason says so without echoing the value. Policies that
  deliberately fetch http or a custom port should switch that
  constraint to `allowPatterns` with an anchored regex, making the
  exception explicit.

- Fixed: an audit entry larger than 256KB broke the hash chain. The
  append path read only the last 256KB of the audit file to find the
  previous `entryHash`; redaction caps each argument string (4096
  chars) but not the entry, so a call with ~80 capped fields writes a
  >256KB line, the tail window then held only a fragment of it, and
  the next entry chained onto `genesis` instead of its predecessor —
  `audit-verify` reported the untouched log as tampered. The tail
  window now widens (up to 32MiB, well past the proxy's 10MiB client
  line cap) until the whole last entry is in view before chaining.
  Existing logs are unaffected; a log already broken this way still
  verifies as broken at the restart point, since the chain itself
  records the wrong `prevHash`.

- Fixed: prototype-named tools (`__proto__`, `constructor`,
  `toString`, …) broke tool fingerprinting and drift detection.
  Per-tool fingerprints were stored on a plain object, so assigning
  `__proto__` hit the prototype setter and the tool vanished from
  `fingerprintTools`, the list hash, and the proxy's assembled
  traversal — a rug-pulling server could add a `__proto__` tool
  (description and all) to a pinned `tools/list` without tripping
  drift, and `mcp-gatepost fingerprint` silently omitted it from the
  pins. Conversely, `in`-based membership tests saw inherited names
  like `constructor` as already present, so a legitimately pinned
  `constructor` tool was refused as a false duplicate (and never
  recorded), and added/removed prototype-named tools were
  misreported as changed. Fingerprint/traversal records are now
  null-prototype and every membership test is own-property based, so
  these names pin, page, and drift exactly like any other tool name.
  No pin values change for lists without such names; a list that does
  contain one now hashes over all of its tools, so re-pin it.

- Paginated `tools/list` drift detection: MCP servers may paginate
  `tools/list` with opaque `cursor`/`nextCursor` tokens, but the proxy
  fingerprinted each page as if it were the complete list — so a
  legitimately paginating server with correct full-list pins had every
  page refused as drift ("removed" tools that were simply on another
  page), forcing `onToolDrift: "warn"` and weakening the rug-pull
  check. Pages are now assembled per traversal (keyed by the issued
  cursor; only per-tool hashes retained, bounded at 1000 pages /
  10,000 tools): each intermediate page is subset-checked against the
  pins/baseline so an added or mutated tool is refused on the page it
  appears on, and the completed traversal is compared in full
  (removed tools, `pinnedToolsListHash`). An empty-string cursor is a
  valid continuation; duplicate tool names (within or across pages),
  nameless entries, a non-string `nextCursor`, and cursor loops are
  treated as drift (previously duplicates were silently last-wins).
  A traversal resumed from a cursor the proxy never saw issued is
  subset-checked only, logged, and never becomes the baseline. The
  `fingerprint` CLI now refuses a single page carrying `nextCursor`
  (and duplicate names) instead of silently pinning a subset — merge
  every page's `tools` first. Library: `hashToolFingerprints(tools)`
  hashes a name→fingerprint record exactly as `fingerprintTools`
  hashes the complete list.

- Policy lint: new `lint` CLI command (`mcp-gatepost lint
  <policy.json> [--server-name <name>] [--json] [--strict]`) statically
  checks a policy for legal-but-dangerous or self-contradictory
  settings that validation cannot reject — empty policy (allow-all),
  missing `allowTools`, broad allow globs (`*`, prefixes under 3
  chars), allow/confirm entries fully shadowed by `denyTools`,
  confirm entries outside the allowlist, `argConstraints`/`limits`
  that can never trigger because their tools are denied or not
  allowlisted, `onToolDrift: "warn"` with pins set, an unused
  `confirmWebhook`, `allowMethods` without `tools/call`, plus info
  findings for response inspection off/audit-only and a plain-http
  (loopback) confirm webhook (whose URL is never echoed). Judged
  against the engine's decision order with exact glob semantics:
  only fully shadowed/unreachable entries warn, so deliberate
  carve-outs (allow `read_*`, deny `read_secret`) stay quiet.
  Read-only — no server started, no network request — and loaded
  through the same path as `check`, so a missing file, bad JSON,
  duplicate keys, an illegal policy, or an unselected/unknown
  `--server-name` exits 2; a multi-server policy lints the merged
  effective policy. Exit 0 for no findings/info only (warnings too by
  default), 1 for error findings or warnings under `--strict` (for
  CI); `--json` prints `{findings, summary}` with stable finding
  codes. Library: `lintPolicy(policy)` (plus `PolicyLintFinding` /
  `PolicyLintResult` / `LintSeverity` types), throwing `PolicyError`
  for illegal or unresolved policies like the other entry points.
  `check`/`proxy` behaviour is unchanged.

- Lint GitHub Actions annotations: `lint --format github` prints
  workflow-command annotations instead of the text report (error →
  `::error`, warn → `::warning`, info → `::notice`, title carrying
  the stable finding code, `file=` set to the policy path as given
  so a repo-relative path attaches to the file in the PR UI), so
  policy findings surface in the Actions log / PR checks UI. The
  level is the finding's own severity, never `--strict`; exit codes
  are unchanged (0/1 as before, input errors still 2 — now also
  reported as a `::error` annotation). At most 10 annotations per
  severity per step (GitHub's display limit); the remainder is
  counted in one trailing `::notice` summary pointing at `--json`,
  and a clean run emits a single `::notice`. All policy-derived
  text (tool patterns, field paths, messages, the file path) is
  workflow-command-escaped (`%`/CR/LF, plus `:`/`,` in property
  values), so a crafted policy cannot forge annotations.
  `--format text` is the explicit default; `--json` and `--format`
  are mutually exclusive (exit 2). Library:
  `renderLintGithubAnnotations(result, {file?, maxPerSeverity?})`,
  `renderLintGithubErrorAnnotation(message, {file?})`, and
  `GITHUB_ANNOTATION_LIMIT_PER_SEVERITY`. Semantics match the
  sibling oss-signal-gate's `--format github`.

- OS dialog confirmation for GUI clients: `--confirm-mode os-dialog`
  pops a native dialog on the local desktop when a call hits
  `confirmTools` — macOS `osascript` dialog, Linux `zenity`/`kdialog`
  (whichever is installed, kdialog preferred on KDE/Plasma), Windows
  PowerShell/WinForms `MessageBox` (Yes/No). No policy field needed;
  the default confirm mode is unchanged, `check` never shows a
  dialog, and shadow mode shows none. Only the explicit affirmative
  button forwards the call (the negative button is default/focused,
  so Enter denies); denial, close/Esc, timeout
  (`--confirm-timeout`, default 30s), a missing dialog tool, no
  display, an unsupported platform, and unexpected exit codes all
  deny (fail closed). On Linux a missing tool falls through to the
  other tool, but an answered dialog is never re-asked. The dialog
  shows the webhook-level summary — tool, reasons, server, argument
  keys with types/lengths of the redacted arguments — never raw
  argument values; untrusted text is control/bidi-stripped, capped,
  and rendered literally (`zenity --no-markup`, kdialog rich-text
  escaping). No shell is involved: text travels as argv on
  macOS/Linux (constant AppleScript on stdin) and as base64 literals
  in a constant PowerShell script on Windows, so tool data cannot
  inject into any dialog command. Audit entries keep the `confirm-*`
  overrides and gain `confirm: {channel:"os-dialog", outcome,
  requestId, dialog, latencyMs, detail?}` in the hash chain (never
  the dialog text; carried into `audit-trace`/`audit-report`).
  Library: `createOsDialogConfirmer` (`mcp-gatepost/os-dialog`
  subpath export, injectable `runner`/`platform`/`env`), plus
  `buildOsDialogCommands` / `formatOsDialogMessage` /
  `interpretOsDialogResult`; `runProxy` accepts
  `osDialogRunner`/`osDialogPlatform`/`osDialogEnv`. The shared
  argument summarizer moved to `summarizeRedactedArgs`
  (`mcp-gatepost/confirm`) and is used by both webhook and OS-dialog
  modes. Testing note: developed on headless Linux without
  zenity/kdialog or a display — all three platforms' command
  construction, escaping, outcome mapping, probing, and timeouts are
  unit-tested via an injected runner (plus a fake-`zenity` real
  child-process test and a CLI missing-tool end-to-end test), but
  real macOS/Windows GUI dialogs and a real Linux desktop dialog
  have not been live-tested.

- Audit replay / report viewer: new `audit-report` CLI command reads
  an audit log back as a human-readable report — chronological
  decision timeline, allow/deny/confirm counts, per-tool and
  per-server breakdowns, deny-reason distribution, overrides,
  response-inspection findings by rule, shadow entries, and the
  hash-chain state (verified over the whole log, so filters cannot
  hide a break). Filters: `--since`/`--until` (ISO 8601, inclusive),
  `--tool` (exact or trailing-`*` glob), `--decision`, `--server`;
  `--limit n` caps the timeline at the most recent n matched entries
  while statistics cover all matched. `--json` prints the report as
  JSON; `--html <file>` writes a self-contained static HTML report
  (inline CSS, no scripts/external resources, mode `0600`, all
  log-controlled strings escaped). Damaged/truncated lines are
  skipped and counted by line number, never echoed and never fatal
  (unlike `audit-verify`/`audit-trace`, which still refuse damaged
  logs); an empty log reports zeros. Only fields already in the log
  are shown, re-redacted before rendering, so a hand-edited log
  carrying a raw secret cannot leak it through a report. Library:
  `parseAuditLogLenient`, `buildAuditReport`, `formatAuditReport`,
  `renderAuditReportHtml` (`mcp-gatepost/report` subpath export).

- Webhook confirmation for GUI clients: policy field `confirmWebhook`
  (`{url, timeoutMs?, secretEnv?, includeRedactedArgs?}`) plus
  `--confirm-mode webhook` asks an operator-configured approval
  endpoint out of band when a call hits `confirmTools` — the path for
  clients with no controlling terminal, where confirm tools were
  previously just refused. Only a 2xx `application/json` response of
  exactly `{"approved":true}` forwards the call; rejection, timeout,
  non-2xx, redirects (never followed), malformed/oversized bodies,
  extra/duplicate keys, and network/TLS errors all deny (fail
  closed). The request body is minimal by default — tool, reasons,
  server name, request id, and an argument key/type/length summary; raw argument values are never
  sent, and redacted arguments only with explicit
  `includeRedactedArgs: true`. Optional HMAC-SHA256 signing via
  `secretEnv` (secret read from gatepost's environment per request,
  never in the policy/request/audit; missing secret denies unsent).
  URL guardrails: http/https only, no embedded credentials or
  fragments, plain http only to loopback (remote approval responses
  must be https); the URL comes only from the local policy, never
  from the server or tool arguments. `--confirm-mode webhook`
  without `confirmWebhook` refuses to start; a configured webhook in
  other modes is announced unused; shadow mode sends no approval
  requests. Audit entries keep the `confirm-*` overrides and gain a
  `confirm: {channel:"webhook", outcome, requestId, status?,
  latencyMs, detail?}` field in the hash chain (never the URL or
  secret; carried into `audit-trace`). Per-server: set at the top
  level or in a section, never both. Library:
  `createWebhookConfirmer` (`mcp-gatepost/webhook` subpath export),
  `confirmWebhookUrlProblem`. Example: `examples/policy.webhook.json`.

- Per-server policies: one policy file can govern several servers via
  top-level `servers: { "<name>": { ...policy fields } }` sections;
  each proxy process selects its section with `--server-name <name>`
  (`check` too). The merge is fail-closed — the top level is shared
  defaults *and a ceiling* a section can only narrow:
  `allowTools`/`allowMethods` intersect (a section entry the top
  level does not cover is a startup error, never silently dropped or
  allowed), `denyTools`/`confirmTools`/`denyArgPatterns`/`redactKeys`
  union (a section list can never drop a top-level restriction),
  `argConstraints`/`limits` concatenate, `pinnedTools` merge per tool
  (conflicting fingerprints are an error), `onToolDrift` takes the
  stricter side, and `responseInspection` set in both places is
  refused rather than merged lossily. Selection is strict: a policy
  with sections requires a name, unknown names refuse to start
  (server never spawned), and naming a server for a flat policy is an
  error — no silent fallback to the widest defaults. Audit entries
  gain `server: "<name>"` inside the hash chain (carried into
  `audit-trace` as `response.server`) so servers can share one audit
  file; without `--server-name`, policies and audit entries are
  unchanged. Policy files are now parsed rejecting duplicate JSON
  keys anywhere (last-wins could silently replace a section).
  Library: `resolvePolicy(policy, name)`, `parsePolicyJson`,
  `serverNameProblem`, `runProxy({ serverName })`; `evaluateCall` and
  friends refuse an unresolved multi-server policy. Example:
  `examples/policy.multi-server.json`.

- Response/output inspection: policy field `responseInspection`
  (`true` for defaults, or an object) inspects `tools/call` results
  before the client sees them — `content[].text`, resource text,
  `resource_link` fields, and every string in `structuredContent`;
  binary payloads (image/audio/blob) are sized, never scanned, and
  JSON-RPC error responses are inspected the same way (see the fix
  above). Actions: `redact`
  (default, `[REDACTED:<rule>]` placeholders), `block` (whole response
  refused with `-32005`), `audit` (forward + record; findings counted
  identically across actions), `off`; per-tool rules override globals
  and custom `{name, pattern, flags?}` patterns accumulate. Built-in
  rules are high-confidence shapes only (PEM private keys with a real
  body, Bearer tokens, AWS/GitHub/GitLab/Slack/Google/npm/Hugging
  Face/Stripe keys, JWTs with a decodable JOSE header, URL credential
  parameters/userinfo), with documented-example and filler-run
  exemptions; UUIDs, git SHAs, publishable keys and sensitive
  assignments deliberately do not fire on output. Optional
  `maxTextChars` cap with truncate/block/audit oversize handling;
  responses past the 16 MiB scan buffer are refused under redact/block
  instead of streamed unverified. Findings audit as
  `override:"response-*"` with `findings:[{rule,count}]` — never the
  matched text. Unset keeps legacy pass-through (starter policy from
  `init` enables redact); shadow mode audits and forwards the
  original. Library: `inspectToolResult`, `inspectToolError`,
  `BUILTIN_RESPONSE_RULES`, `responseActionFor`. The audit-redaction
  secret shapes and the response rules now share one named pattern
  table; audit placeholders for AWS/Bearer/URL credentials gained
  rule names
  (`[REDACTED:aws-access-key]`, `Bearer [REDACTED:bearer-token]`, …)
  and JWT/PEM redaction requires the same structural checks.

- Call budgets & loop circuit breaker: policy field `limits` — per
  tool-glob (or all tools) sliding-window rate (`maxCalls`/`windowMs`),
  session total (`maxSessionCalls`), and identical-repeat cap
  (`maxRepeats`: same tool + same arguments, key order irrelevant —
  the agent-stuck-in-a-loop signature). Only forwarded calls count;
  budget denials are `-32004`, audited as `override:"limit-exceeded"`,
  never forwarded, and consume no budget so windows recover. Shadow
  mode forwards and audits would-denies for tuning. Strict policy
  validation (empty limits, window without cap, bad globs rejected).
  Library: `CallLimiter`. The proxy's three audit-and-forward paths
  (allow / confirm-allowed / confirm-approved) are merged into one
  gated-forward helper.

- Method allowlist beyond `tools/call`: policy field `allowMethods`
  (exact names / single trailing `*` glob, e.g. `"resources/*"`). When
  set, only listed client->server methods are forwarded; anything else
  (`resources/read`, `prompts/get`, unknown methods) is refused with
  `-32001`, audited as `override:"method-not-allowed"`, and never
  reaches the server; unlisted notifications are dropped and malformed
  (non-string) methods fail closed. No implicit baseline — list
  `initialize`, `notifications/initialized`, `ping`, `tools/list`,
  `tools/call` explicitly. Shadow mode forwards and audits the
  would-deny. Unset keeps legacy forwarding. Library:
  `isMethodAllowed(policy, method)`.

- Environment allowlist for the server child: `--env-allow NAME[,NAME...]`
  (repeatable) and `--env-minimal` stop the MCP server inheriting the
  parent's full environment (every API key/token in it); the child gets
  a small baseline (PATH/HOME/locale/temp/Windows system vars) plus the
  named vars. Malformed names fail closed. Library: `envAllow` option +
  `buildChildEnv`. Default (no flag) keeps full inheritance for compat.

- Fixed: a `tools/list` response larger than the 1 MiB fingerprint scan
  cap was streamed to the client unexamined, so a rug-pulling server
  could bypass `pinnedTools` by padding a description past the cap. In
  drift-deny mode (the default with pins) an unverifiable list is now
  refused with `-32003`, later calls are denied, and the event is
  audited; `onToolDrift:"warn"` and shadow mode still forward it.
- Rug-pull detection: `mcp-gatepost fingerprint` pins per-tool
  (name+description+inputSchema) sha256 fingerprints into the policy
  (`pinnedTools` / `pinnedToolsListHash`); the proxy fingerprints every
  `tools/list` response and, on drift (added/removed/changed tool),
  refuses the list with JSON-RPC `-32003`, denies later calls, and audits
  `override:"tool-drift"` (`onToolDrift:"warn"` downgrades to log+audit).
  Unpinned servers still get mid-session change detection.
- Parameter-level constraints (`argConstraints`): per-tool argument
  allowlists — `allowPaths` (lexically normalized prefixes, traversal
  denied), `allowDomains` (exact/`*.` hostnames, URL userinfo rejected),
  `allowPatterns` (regex allowlist, ReDoS shapes rejected) — with dotted
  paths, `*` fan-out, and `required`. Checked after `denyArgPatterns`,
  before confirm. See `examples/policy.constrained.json`.
- Shadow mode: `--shadow` (alias `--dry-run`) is the named audit-only
  rollout mode; entries carry `shadow:true` and drift is audited, never
  enforced, while shadowing.
- Audit log is hash-chained (`v:1`, `prevHash`/`entryHash`) with
  `mcp-gatepost audit-verify` + `verifyAuditChain` API; `parseAuditLog`
  preserves the chain fields.
- README: positioning narrowed to a local lightweight checkpoint with an
  explicit non-goals list (no OAuth/RBAC/gateway) and an expanded threat
  model.

- Starter/example policies: `.env.sample`/`.template`/`.dist` templates
  are spared like `.env.example` (false-positive fix), while suffix
  backups (`.env.example.bak`, `id_rsa.pub.bak`) are now denied — the
  old `\b` lookahead let them through.
- Huge arguments: scan/redact are breadth-bounded with early exit
  (200k-key argument: ~800ms → ~130ms, still fails closed; audit copy
  carries a `[TRUNCATED]` marker). Regex and sensitive-key caches are
  size-capped.
- Refusal auditing + trace export: malformed `tools/call` refusals are
  now audited (`override:"malformed-request"`), audit-write failure on a
  denial is surfaced to the client as `data.auditFailed:true`, and the
  new `audit-trace` command (plus `auditToTrace`/`parseAuditLog` API)
  converts an audit log to an agent-flight-recorder cassette (schema v2)
  for `diffTraces`/`diffReport`. Denied/unapproved calls export as
  `status:"error"` events; nothing is dropped or silently allowed.
- Redaction coverage: URL userinfo / connection strings
  (`postgres://user:pass@host`), `Authorization: Basic`, `Cookie:` headers,
  Google API keys (`AIza...`), npm tokens, and sensitive assignments
  embedded in string values (`API_KEY=...`, `password: ...`,
  `--password ...`) are now redacted in verdicts/audit; a secret used as
  an argument key is redacted too.
- `denyArgPatterns` with catastrophic-backtracking shapes (`(a+)+`,
  `(a|aa)+`, `([a-z]+)*`) are rejected by `validatePolicy` with a rewrite
  hint, and `evaluateCall` denies (never throws or hangs) on invalid or
  catastrophic patterns when library callers bypass validation. A single
  argument string over 256 KiB fails closed like the count bound.
- Audit log: a pre-existing world-readable (0644) audit file is tightened
  to 0600 on open/write (the `mode` option only applied at creation).
- Proxy stability: backpressure on both directions and a bounded client
  backlog while a confirmation prompt is outstanding; client-output
  errors (EPIPE) stop the server cleanly instead of crashing;
  server-initiated requests (sampling/elicitation/roots) are logged for
  visibility while still forwarded (client capabilities govern them).
- CLI `check`/`init` reject unknown flags/arguments instead of silently
  ignoring typos.
- `npm run demo` reproduces the README demo from committed examples;
  README gains an honest positioning comparison.

## [1.0.0] - 2026-12-31

First stable release. Hardened against the real tool lists of the
reference filesystem/git/memory/fetch servers, the GitHub MCP server,
and Playwright MCP (fetched via the GitHub API), plus adversarial
scenario testing.

### Added

- Interactive confirmation: `--confirm-mode prompt` asks a human on the
  controlling terminal (`/dev/tty`, `CONIN$`/`CONOUT$` on Windows) with
  redacted, terminal-sanitized arguments; `--confirm-timeout <seconds>`
  (default 30). Timeout, EOF, non-`y` answers, and missing terminal all
  deny (fail closed). Prompts are serialized; stray/late input is
  discarded. Outcomes are tagged in the audit log
  (`confirm-approved`/`-rejected`/`-timeout`/`-unavailable`).
  Library: injectable `confirmer` in `runProxy`, `mcp-gatepost/confirm`
  and `mcp-gatepost/proxy` subpath exports.
- Per-server policy profiles in `examples/`: `policy.filesystem.json`,
  `policy.github.json`, `policy.playwright.json`.
- Secret-shaped value redaction (`Bearer …`, `sk-…`, `ghp_…`, `AKIA…`,
  JWTs, private-key blocks, token URL parameters) in verdicts, prompts,
  and audit logs.

### Changed

- Starter/example policies now match real read-only tool names
  (`read_text_file`, `list_directory`, `get_file_contents`, …) instead
  of only `read_file`/`list_dir`, which false-denied legitimate calls.
- Secret-path patterns cover Windows backslash paths (`.ssh\config`)
  and spare harmless lookalikes (`.env.example`, `id_rsa.pub` outside
  `.ssh/`, `credentials-guide.md`).
- Redaction key matching is per word token: `apiKey`/`auth_token`
  redact; `monkey`, `keyboard`, `max_tokens`, `author` no longer do.
- Client messages are re-serialized canonically before forwarding
  (previously byte-for-byte), eliminating duplicate-JSON-key parser
  differentials between proxy and server.

### Fixed

- Argument **keys** are now scanned by `denyArgPatterns`, not only
  values (`{"../.env": true}` previously passed).
- Scan bounds fail closed: padding arguments past the scan limit or
  nesting them too deep previously let a denied string through
  unscanned; such calls are now denied.
- Non-object `params.arguments` (string/array) is refused instead of
  being forwarded unscanned.
- Deeply nested arguments no longer crash redaction (stack overflow);
  depth/length are capped with truncation markers.
- Audit-log write failure denies the call instead of crashing the
  proxy or forwarding unaudited.
- Oversized single-line messages are dropped even when newline-
  terminated; client messages are processed serially so confirmation
  approvals cannot race later calls.


## [0.2.0] - 2026-12-31

Renamed from the working title `mcp-guard` (taken on npm, crowded on
GitHub) to **mcp-gatepost** before first publish.

### Added

- `proxy` mode: stdio MCP proxy enforcing the policy on `tools/call`
  (allow forwards, deny returns JSON-RPC error `-32001` without
  forwarding, confirm refused with explanation `-32002`).
- `--dry-run`: forward everything, audit would-deny/confirm.
- `--confirm-mode deny|allow` for confirm tools in proxy mode.
- `--audit <file>` in proxy mode (redacted JSONL, dry-run/override tags).
- Policy validation with friendly, located errors (`validatePolicy`,
  `PolicyError`): unknown keys, wrong types, bad globs, invalid regexes.
- `check` reads the call from stdin with `-`; exit code `3` for confirm.
- `init [path] [--force]`; `--help` / `--version`.
- Examples: read-only and dev policy profiles, sample calls, fake MCP
  server. CI on Node 20/22.

### Changed

- Example policy now lists confirm tools in `allowTools` too, so they
  reach the confirm step instead of being denied by the allowlist.

## [0.1.0] - 2026-12-30

- Initial MVP (unpublished, as `mcp-guard`): policy engine
  (allow/deny/confirm + argument patterns), redacted audit log,
  `init`/`check` CLI, library API.
