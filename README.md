# mcp-gatepost

<p align="center"><img src="docs/assets/hero.png" alt="mcp-gatepost" width="100%"></p>

<p align="center"><a href="https://guanyy07.github.io/mcp-gatepost/"><b>Website</b></a> · <a href="docs/assets/demo.gif">Demo GIF</a> · <a href="https://www.npmjs.com/package/mcp-gatepost">npm</a></p>

<p align="center"><img src="docs/assets/demo.gif" alt="mcp-gatepost demo" width="100%"></p>
**A small local checkpoint for MCP tool calls — nothing more.**

MCP gives agents tools; most setups hand over every tool with no questions
asked. A malicious server or a prompt injection can then read secret files,
exfiltrate data, or run destructive commands. mcp-gatepost sits on stdio
between your MCP client and a local server (one process per server,
sharing one policy file — see per-server policies below): it allowlists tools, pins
their fingerprints against rug pulls, constrains arguments (paths,
domains, patterns), asks a human before writes (terminal prompt, an
approval webhook, or a native OS dialog for GUI clients), inspects
tool *output* for leaked credentials, and keeps a redacted, hash-chained
audit log. Roll it out in **shadow mode**
(audit-only) first, then enforce.

**Deliberately narrow scope.** This is a lightweight local seatbelt for a
single user and their local stdio servers. It is **not** an OAuth/RBAC layer,
not a multi-tenant gateway, not a sandbox, and it will not grow into one:
no user accounts, no scopes, no central policy service, no HTTP proxying.
If you need those, put a gateway or server-side auth in front of your
remote servers — gatepost composes with them, it does not replace them.

Zero runtime dependencies. Node ≥ 20. TypeScript types included.

## Quick start

```bash
# On npm (Node >= 20):
npx mcp-gatepost init                  # writes mcp-gatepost.policy.json
```

Then point your MCP client at gatepost instead of the server directly.
Generic stdio client configuration (adapt the outer shape to your client —
Claude Desktop, Cursor, etc. all accept a `command` + `args` pair):

```json
{
  "mcpServers": {
    "my-server": {
      "command": "npx",
      "args": [
        "-y", "github:guanyy07/mcp-gatepost",
        "proxy",
        "--policy", "/absolute/path/to/mcp-gatepost.policy.json",
        "--audit", "/absolute/path/to/audit.jsonl",
        "--confirm-mode", "prompt",
        "--",
        "npx", "-y", "some-mcp-server", "--some-flag"
      ]
    }
  }
}
```

Everything after `--` is the real server command, spawned directly (no
shell). `initialize`, `tools/list`, `ping`, notifications and responses pass
through; only client→server `tools/call` requests are gated. Messages are
re-serialized canonically before forwarding, so duplicate JSON keys cannot
make the proxy and the server disagree about what a message says.

Check a call without a server (real output):

```bash
$ mcp-gatepost check examples/policy.json examples/call.denied.json
{
  "decision": "deny",
  "reasons": [
    "argument matches denied pattern /id_(rsa|ed25519|ecdsa)(?!\\.pub($|[/\\\\\\s\"']))/i"
  ],
  "redactedArgs": {
    "path": "/home/you/.ssh/id_rsa"
  }
}
$ echo $?
1
```

## Policy

```json
{
  "allowTools": ["read_*", "list_*", "search_*", "get_*", "directory_tree", "write_file", "edit_file", "send_*"],
  "denyTools": ["exec_*", "delete_*"],
  "confirmTools": ["write_file", "edit_file", "send_*"],
  "denyArgPatterns": [
    "\\.env(?!\\.(example|sample|template|dist)($|[/\\\\\\s\"']))",
    "id_(rsa|ed25519|ecdsa)(?!\\.pub($|[/\\\\\\s\"']))",
    "\\.ssh[/\\\\]",
    "(^|[/\\\\._-])credentials($|[./\\\\])"
  ],
  "redactKeys": ["apiKey", "sessionId"]
}
```

| Field | Meaning |
|---|---|
| `allowTools` | Least-privilege allowlist. If set, any tool not listed is denied. Empty array denies everything. Omit to allow by default (not recommended). |
| `denyTools` | Always denied; wins over allowlist and confirm. |
| `confirmTools` | Need human confirmation. Must also pass the allowlist to reach this step. |
| `denyArgPatterns` | Regex sources (case-insensitive) matched against every string argument — keys and values, recursively. A match denies the call; use for secret paths like `\.env`, `id_rsa`. Arguments too large/deep to scan completely are denied (fail closed). |
| `redactKeys` | Extra argument keys to redact in verdicts/audit/prompts (case-insensitive substring), on top of the built-ins. |
| `argConstraints` | Parameter-level allowlists (below): per-tool argument path/domain/regex constraints. |
| `pinnedTools` / `pinnedToolsListHash` | Tool fingerprints from `mcp-gatepost fingerprint`; the proxy refuses a drifted `tools/list` (rug pull). |
| `onToolDrift` | `"deny"` (default when pins are set) or `"warn"` for tools/list drift. |
| `allowMethods` | Client->server method allowlist (exact / trailing `*` glob). When set, unlisted methods (`resources/read`, …) are refused and audited instead of forwarded ungated. No implicit baseline. |
| `limits` | Call budgets / circuit breakers (below): per-tool-glob rate, session total, and identical-repeat caps. |
| `responseInspection` | Inspect `tools/call` output for leaked secrets (below): `true` for defaults, or an object with action/patterns/per-tool rules. Unset = responses pass through untouched. |
| `confirmWebhook` | Out-of-band approval endpoint for `--confirm-mode webhook` (below): GUI clients with no terminal POST confirm requests here; only `{"approved":true}` forwards the call. (`--confirm-mode os-dialog` needs no policy field.) |
| `servers` | Per-server sections for proxying several servers from one policy file (below). Top level = shared defaults and a ceiling; each proxy selects its section with `--server-name`. |

Tool patterns are exact names or a single trailing `*` glob (`search_*`),
matched case-sensitively. Invalid policies (typos, wrong types, bad globs,
uncompilable regexes) are rejected at startup with located error messages —
the proxy never starts with a policy it didn't understand.

**Tool names differ per server** — check your server's `tools/list`. The
starter policy above covers the common read-only prefixes of the reference
filesystem server (`read_text_file`, `list_directory`, `search_files`) and
the GitHub server (`get_file_contents`, `search_code`), and its patterns
spare harmless lookalikes (`.env.example`/`.sample`/`.template`/`.dist`,
`id_rsa.pub` outside `.ssh/` — but not `.env.example.bak` backups,
`credentials-guide.md`) while covering Windows paths (`.ssh\config`).
Ready-made profiles in [`examples/`](examples/), built from the real tool
lists of those servers:

- `policy.filesystem.json` — reference filesystem server: reads allowed,
  writes/moves confirmed, deletes denied.
- `policy.github.json` — GitHub MCP server: reads allowed, mutations and
  merges confirmed, deletes denied.
- `policy.playwright.json` — Playwright MCP: `browser_evaluate` /
  `browser_run_code_unsafe` / cookie & storage tools denied, navigation
  and clicks confirmed, cloud-metadata URLs denied.
- `policy.readonly.json`, `policy.dev.json` — generic read-only and dev
  profiles.
- `policy.webhook.json` — starter policy plus a local approval webhook
  (`confirmWebhook`) for GUI clients; run with `--confirm-mode webhook`.

### Decision order

First match wins:

1. **`denyTools`** → deny
2. **`allowTools`** set and tool not listed → deny
3. **`denyArgPatterns`** matches a string argument → deny
4. **`argConstraints`** violated → deny
5. **`confirmTools`** → confirm
6. **`limits`** exceeded → deny (`-32004`, audited as `limit-exceeded`)
7. otherwise → allow (and counted against the budgets)

### Per-server policies (`servers` + `--server-name`)

One policy file can govern several servers. Each server still gets its
own gatepost process (stdio is one client ↔ one server); they share the
file, and each process selects its section by name. See
[`examples/policy.multi-server.json`](examples/policy.multi-server.json):

```json
{
  "allowTools": ["read_*", "list_*", "get_*", "write_file", "create_issue"],
  "denyTools": ["exec_*", "delete_*"],
  "denyArgPatterns": ["\\.env", "id_(rsa|ed25519|ecdsa)"],
  "responseInspection": { "action": "redact" },
  "servers": {
    "filesystem": {
      "allowTools": ["read_*", "list_*", "write_file"],
      "confirmTools": ["write_file"]
    },
    "github": {
      "allowTools": ["get_*", "list_*", "create_issue"],
      "confirmTools": ["create_issue"],
      "limits": [{ "tool": "create_*", "maxSessionCalls": 20 }]
    }
  }
}
```

Point each client entry at the same file with its own name (and the
same `--audit` file, if you want one log — entries are tagged):

```json
{ "mcpServers": {
  "filesystem": { "command": "npx", "args": ["-y", "github:guanyy07/mcp-gatepost",
    "proxy", "--policy", "/path/policy.json", "--server-name", "filesystem",
    "--audit", "/path/audit.jsonl", "--", "npx", "-y", "server-filesystem", "/home/you"] },
  "github": { "command": "npx", "args": ["-y", "github:guanyy07/mcp-gatepost",
    "proxy", "--policy", "/path/policy.json", "--server-name", "github",
    "--audit", "/path/audit.jsonl", "--env-allow", "GITHUB_TOKEN",
    "--", "npx", "-y", "server-github"] }
} }
```

**Merge rules are fail-closed: a section can only narrow the top
level, never widen it.** The top level is shared defaults *and a
ceiling*, so a forgotten restriction in one section cannot silently
relax what the top level forbids:

| Field | Merge |
|---|---|
| `allowTools`, `allowMethods` | **Intersection.** A section entry the top level does not cover is a startup error naming the entry (add it to the top level if every server may use it), never silently dropped or silently allowed. Set on one side only: that side applies. |
| `denyTools`, `confirmTools`, `denyArgPatterns`, `redactKeys` | **Union.** Adding a section list can never drop a top-level denial, confirmation, argument pattern, or redaction. |
| `argConstraints`, `limits` | **Concatenated** — both sides' rules apply, stricter outcome wins per call. |
| `pinnedTools` | Merged per tool; the same tool pinned to different fingerprints at top level vs section is a startup error. `pinnedToolsListHash` likewise must agree. Put each server's pins in its section (from `fingerprint`, below). |
| `onToolDrift` | Stricter side wins (`"deny"` beats `"warn"`). |
| `confirmWebhook` | Whichever side sets it. Setting it in **both** places is a startup error — gatepost refuses to guess which endpoint may approve a server's calls. |
| `responseInspection` | Whichever side sets it. Setting it in **both** places is a startup error — merging could silently drop per-tool rules/patterns, so gatepost refuses instead of guessing. Set it once: top level for all servers, or inside each section that needs it. |

Selection is strict, because falling back to the shared defaults would
apply the widest policy to the wrong server:

- A policy with `servers` **requires** `--server-name` (proxy and
  `check` alike); an unknown name refuses to start and lists the
  defined names; naming a server for a flat policy is also an error.
  Names match exactly (case-sensitive), must be non-empty and
  unpadded. Sections cannot nest `servers`, and unknown fields inside
  a section are rejected with their full path
  (`servers.github.denyTools[1]`).
- Duplicate keys anywhere in the policy file are rejected — JSON's
  usual last-wins would let a duplicated `"github"` section silently
  replace the first one.
- Audit entries gain `"server": "<name>"` (inside the hash chain, and
  carried into `audit-trace` as `response.server`) so several servers
  can share one audit file. Without `--server-name` entries are
  byte-for-byte what they were before.
- The name is an operator-asserted label, not an authenticated
  identity: whoever can edit the client config can pick another
  section — same trust boundary as editing the policy file itself.

Library: `resolvePolicy(policy, name)` returns the merged flat policy;
the other entry points (`evaluateCall`, `isMethodAllowed`,
`CallLimiter`, `inspectToolResult`) refuse an unresolved multi-server
policy rather than evaluating the shared defaults alone.
`runProxy({ policy, serverName })` resolves and tags audit entries;
with a flat policy the name is a label only (the CLI requires a
matching section).

### Webhook confirmation (`confirmWebhook` + `--confirm-mode webhook`)

The terminal prompt needs a controlling terminal; GUI clients
(Claude Desktop, Cursor, …) don't have one, so confirm tools were
simply refused there. Webhook mode asks out of band instead: point
the policy at an approval endpoint you run — a small local service
that shows a dialog, a phone-approval bridge, a chat-bot callback —
and start the proxy with `--confirm-mode webhook` (see
[`examples/policy.webhook.json`](examples/policy.webhook.json)):

```json
"confirmWebhook": {
  "url": "http://127.0.0.1:8765/confirm",
  "timeoutMs": 60000,
  "secretEnv": "GATEPOST_WEBHOOK_SECRET",
  "includeRedactedArgs": true
}
```

For each confirm call the proxy POSTs one JSON request and waits
(`timeoutMs`, default 30s; `--confirm-timeout` overrides). The
endpoint answers with exactly `{"approved":true}` or
`{"approved":false}` — one boolean key, `Content-Type:
application/json`, 2xx. **Everything else denies** (fail closed):
rejection, timeout, non-2xx, a redirect (never followed — the
decision cannot be bounced elsewhere), a malformed/oversized body,
extra or duplicate keys, network/TLS errors. `--confirm-mode
webhook` without `confirmWebhook` in the policy refuses to start;
a configured webhook in any other mode is announced as unused, and
shadow mode never sends approval requests (calls are forwarded
anyway — asking would train rubber-stamping). `check` never calls
the webhook; it still just reports the `confirm` verdict.

**What the endpoint learns.** By default, not the arguments: the
body carries the tool name, the confirm reasons, the server name
(when `--server-name` is used), a `requestId`, timestamps, and an `argsSummary` of top-level
argument keys with value types/lengths — enough to know *what kind*
of call wants approval, without file contents, message bodies, or
secrets leaving the machine. Raw argument values are never sent,
and neither is a hash of them (a sha256 of a lone file path is
dictionary-confirmable; `requestId` is the correlation handle).
`includeRedactedArgs: true` additionally sends the redacted
arguments (what the terminal prompt shows) for a trusted endpoint
that must display them — redaction strips known secret shapes and
sensitive keys, but paths and content still travel, so leave it off
for hosted/remote endpoints and on only for a local approval
service you trust. Note the trade-off: with the default summary the
approver cannot see e.g. *which* path a `write_file` targets, so a
remote approver is approving the tool, not the exact call.

**Authenticating requests.** With `secretEnv`, each request is
HMAC-SHA256 signed with that environment variable's value (read
from gatepost's own environment per request — pair it with
`--env-minimal`/`--env-allow` so the server child does not inherit
it either): header `X-Gatepost-Signature:
sha256=<hex>` over `<X-Gatepost-Timestamp>.<raw body>` (unix
seconds), Stripe-style, so the receiver can verify authenticity
and reject stale replays (e.g. timestamps older than 5 minutes). The secret never appears in the policy
file, the request, or the audit log; if the variable is missing or
empty, calls are denied *unsent* rather than sent unsigned.
Without `secretEnv`, anyone who can reach the endpoint can also
POST to it — and, more importantly, the endpoint's answer is
trusted as-is, so protect who can answer (loopback bind, your own
auth) either way.

**URL rules / SSRF.** The URL comes only from your local policy
file — never from the MCP server or tool arguments — so the agent
cannot aim it. Validation still refuses configurations that weaken
the channel: http/https only, no embedded credentials
(`user:pass@host`), no `#fragment`, and plain http only to loopback
(`localhost`, `127.0.0.0/8`, `::1`) — a local approval service is
the main use case, but an http approval *response* from the network
could be forged by anyone on the path, so remote endpoints must be
https (no insecure-TLS escape hatch). There is deliberately no
private-IP blocklist: a LAN approval service over https is a
legitimate setup, and gatepost POSTs exactly where you pointed it —
so don't point it at an internal service that treats any POST as an
action; only a strict `{"approved":true}` approves, but the POST
itself still lands. Hostnames are matched syntactically (no DNS
pinning): a public name resolving to a private address still needs
https, and its certificate must match the name.

Outcomes audit exactly like terminal prompts
(`confirm-approved` / `-rejected` / `-timeout` / `-unavailable`)
plus a `confirm: {channel:"webhook", outcome, requestId, status?,
latencyMs, detail?}` field inside the hash chain — never the URL
(its path/query can themselves be a credential), the secret, or the
response body. Library: `createWebhookConfirmer` from
`mcp-gatepost/webhook` (injectable `fetchFn`/`env` for tests).

### OS dialog confirmation (`--confirm-mode os-dialog`)

The other GUI-client path needs no approval service at all: start
the proxy with `--confirm-mode os-dialog` and confirm calls pop a
native dialog on the same desktop — macOS `osascript` dialog, Linux
`zenity` or `kdialog` (whichever is installed; KDE/Plasma desktops
prefer `kdialog`), Windows PowerShell/WinForms `MessageBox`
(Yes/No). No policy field is required, and the default mode is
unchanged (`deny`); `check` never shows a dialog, and shadow mode
shows none either (calls are forwarded anyway — asking would train
rubber-stamping). `--confirm-timeout` (default 30s) bounds the wait.

**Fail closed, like every channel.** Only the explicit affirmative
button (**Allow**, or **Yes** on Windows) forwards the call, for
that one call. The negative button is the default/focused button,
so Enter denies; Esc, closing the dialog, timeout, a missing dialog
tool (no `zenity`/`kdialog` on Linux), no reachable display, an
unsupported platform, and any unexpected exit code all deny with
`-32002`. On Linux a missing tool is probed and the other tool
tried, but a dialog that was shown and answered is never re-asked
through the second tool.

**What the dialog shows.** The same summary level as the webhook
default: tool name, confirm reasons, server name (when
`--server-name` is used), and top-level argument keys with
types/lengths of the redacted arguments — never raw argument
values, so file contents, message bodies, paths, and secrets do not
appear on screen or in the dialog process's arguments. The
trade-off is the webhook's: you approve the tool and argument
shape, not e.g. which path a `write_file` targets; use
`--confirm-mode prompt` when the redacted arguments themselves must
be visible. Untrusted text (tool name, reasons, argument keys) is
stripped of terminal escapes/bidi controls and length-capped, and
rendered literally (`zenity --no-markup`, rich-text escaping for
`kdialog`).

**No shell, no injection.** Dialogs are spawned directly, never
through a shell. On macOS/Linux the text travels as argv elements
(the AppleScript itself is a constant fed on stdin, reading title/
message from `argv`); PowerShell's `-Command` has no separate argv
channel, so on Windows the text is embedded as base64 literals
decoded as UTF-8 in a constant script — quotes, `$()`, backticks,
and newlines in tool data are inert on every platform. Outcomes
audit like the other channels (`confirm-approved` / `-rejected` /
`-timeout` / `-unavailable`) plus a `confirm: {channel:"os-dialog",
outcome, requestId, dialog, latencyMs, detail?}` field inside the
hash chain — never the dialog text. Library:
`createOsDialogConfirmer` from `mcp-gatepost/os-dialog` (injectable
`runner`/`platform`/`env` for tests). Anyone with access to your
desktop session can click Allow, and a dialog can appear behind
other windows — this is a local checkpoint, not an identity check.

> **Testing honesty:** this was developed and tested on a headless
> Linux host with no `zenity`/`kdialog` and no display. Command
> construction, escaping, outcome mapping, missing-tool probing,
> and timeouts for all three platforms are unit-tested through an
> injected runner (plus a real child-process test with a fake
> `zenity` executable), and the CLI fail-closed path is exercised
> end to end — but the real macOS and Windows GUI dialogs, and a
> real Linux desktop dialog, have **not** been live-tested. Reports
> from real desktops are welcome.

### Call budgets & loop circuit breaker (`limits`)

Allow/deny judges each call alone; it cannot express "the first thirty
searches are fine, the thousandth is a runaway agent". `limits` adds
per-session budgets, each targeting a tool glob (omit `tool` for every
tool) with any combination of caps:

```json
"limits": [
  { "tool": "search_*", "maxCalls": 30, "windowMs": 60000 },
  { "tool": "send_*", "maxSessionCalls": 20 },
  { "maxRepeats": 3 }
]
```

- `maxCalls` + `windowMs` (default 60s): sliding-window rate limit;
  the denial says when to retry.
- `maxSessionCalls`: hard total for the proxy session — a cost ceiling.
- `maxRepeats`: the same tool with identical arguments (key order
  doesn't matter) more than N times is denied as a probable agent
  loop; changing the arguments works immediately.

Only forwarded calls count: policy-denied, unconfirmed and
budget-denied calls consume nothing, so a window recovers on its own.
Denials are `-32004`, audited as `override:"limit-exceeded"`; shadow
mode forwards and audits the would-deny so you can tune caps before
enforcing them. Library: `new CallLimiter(policy).check(call)`.

### Parameter-level constraints (`argConstraints`)

Tool allowlists answer *which tool*; constraints answer *with what*.
Each entry targets one argument (dotted path; `*` fans out over arrays/
objects, e.g. `files.*.path`) on matching tools, and every value found
must satisfy every allowlist present (see
[`examples/policy.constrained.json`](examples/policy.constrained.json)):

```json
"argConstraints": [
  { "tool": "read_*",  "arg": "path",  "required": true, "allowPaths": ["src", "docs"] },
  { "tool": "fetch_*", "arg": "url",   "required": true, "allowDomains": ["api.example.com", "*.trusted.dev"] },
  { "tool": "search_*","arg": "query", "allowPatterns": ["^[a-z0-9 _-]+$"] }
]
```

- `allowPaths`: lexical normalization only (`\\` → `/`, `.`/`..` resolved
  without touching the filesystem); the value must equal a prefix or live
  under it, so `src/../../etc/passwd` and `src2/x` are denied and relative
  prefixes never match absolute paths. All-dots/spaces segments (`.. `,
  `...`) must also stay inside under the Windows reading, where Win32
  strips trailing dots/spaces per component and such a segment is parent
  traversal — `src/.. /secret` is denied, not waved through as a funny
  directory name. Symlinks are **not** resolved —
  pair with a server that confines its own root.
- `allowDomains`: exact hostname or `*.example.com` (subdomains, not the
  apex). Values must be **https URLs on the default port** (an explicit
  `:443` is fine) — a hostname alone does not pin the service reached,
  so `http://api.example.com/` (plaintext), `https://api.example.com:2375/`
  (a different service on the same host) and `file://api.example.com/…`
  are all denied. URL userinfo is rejected too
  (`https://api.example.com@evil.com/` does not pass). For an http or
  custom-port endpoint, use `allowPatterns` with an anchored regex
  instead, so the exception is explicit in the policy.
- `allowPatterns`: regex sources (case-insensitive); a value must match
  at least one. Catastrophic-backtracking shapes are rejected at load.
- `required: true` denies a matching call that omits the argument;
  non-string values fail closed. So does a present argument in the
  wrong shape for the dotted path — `files: "/etc/passwd"` against a
  `files.*.path` constraint, a named segment applied to an array, an
  index applied to an object — since a downstream tool that accepts
  the alternate shape would otherwise receive the value unchecked.
  A genuinely absent argument (missing key, empty fan-out, explicit
  `null` intermediate) still counts as absent, not malformed. Deny
  reasons name the constraint, never the offending value.

### Response inspection (`responseInspection`)

The request policy cannot stop an *allowed* tool from returning a
secret — `read_file` on a config the allowlist permitted, a search
result quoting a leaked token. Response inspection checks `tools/call`
output before the client (and therefore the model) sees it. It is
**opt-in**: with no `responseInspection` field, responses pass through
byte-for-byte as before, so existing setups never change behaviour
underfoot. The starter policy written by `mcp-gatepost init` enables
it (`"action": "redact"`); see
[`examples/policy.response.json`](examples/policy.response.json).

```json
"responseInspection": {
  "action": "redact",
  "maxTextChars": 200000,
  "patterns": [{ "name": "internal-id", "pattern": "INT-\\d+" }],
  "tools": [
    { "tool": "read_*", "action": "block" },
    { "tool": "mint_token", "action": "off" }
  ]
}
```

`"responseInspection": true` is shorthand for the defaults. Actions:

- **`redact`** (default): replace each match with `[REDACTED:<rule>]`
  and forward the rest of the response.
- **`block`**: refuse the whole response with JSON-RPC `-32005`; the
  client never sees any of the original text.
- **`audit`**: forward unchanged, record findings — the tuning mode.
  Findings are counted identically for every action, so audit mode
  predicts redact/block.
- **`off`**: do not inspect (per-tool escape hatch for tools that
  legitimately return credentials).

Per-tool rules (`tools`, first glob match wins) override the fields
they set; custom `patterns` accumulate (global + tool). Custom patterns
are `{name, pattern, flags?}` — case-sensitive unless `flags` includes
`i` (secret shapes are case-sensitive, unlike `denyArgPatterns`),
replaced whole with no capture-group substitution, and rejected at
load if uncompilable or catastrophic-backtracking-shaped. A pattern
that is unusable at runtime fails closed (block under redact/block).

What is inspected: `content[].text`, `content[].resource.text`,
`resource_link` uri/name/description, and every string (keys included)
inside `structuredContent`. JSON-RPC `error` responses are inspected
the same way — every string in `error.message` and nested
`error.data`, keys included, under the same action — because clients
surface error messages to the model and upstream failures routinely
echo credentials in them; a tool must not leak by failing what
`redact`/`block` stops it returning. (A redacted error keeps its
`code` and shape; `block` replaces it with `-32005` like a blocked
result.) Binary payloads (`image`/`audio` data,
`resource.blob`) are **never regex-scanned** — base64 is not text and
scanning it only false-positives inside legitimate media; their size
is noted in the audit entry instead. Other result fields (`_meta`, …)
pass through.

Built-in rules are deliberately only high-confidence shapes, because a
false positive on output destroys data the agent asked for:
`private-key` (PEM block with a real base64 body), `bearer-token`
(16+ token chars, so "Bearer authentication" prose survives),
`stripe-secret-key`, `api-key` (`sk-…`, 20+ chars, so
`sk-your-api-key-here` survives), `github-token`, `gitlab-token`,
`slack-token`, `aws-access-key` (exactly 20 chars), `google-api-key`,
`npm-token`, `huggingface-token`, `jwt` (header must really decode to
a JOSE header with `alg`), `url-query-token`, and `url-credentials`
(only the password is replaced). Documented example credentials
(`AKIAIOSFODNN7EXAMPLE`) and filler runs (`sk-xxxx…`, `ghp_0000…`) are
not findings. Deliberately **not** built in: generic high-entropy
strings, UUIDs and git SHAs (indistinguishable from ordinary ids),
publishable keys (`pk_live_…`, public by design), and
sensitive assignments / cookie headers / Basic credentials — those
redact in the audit log, where a false positive costs nothing, but on
output they would mangle source code a read tool returned on purpose.
Add a custom pattern if you want them.

`maxTextChars` caps each inspected text field (no cap by default — a
legitimately large file read is not silently cut). `onOversize` is
`"truncate"` (default; cut with a marker naming omitted chars),
`"block"`, or `"audit"` (default when `action` is `"audit"`). A
response too large to buffer for scanning (>16 MiB) is refused under
redact/block rather than streamed unverified — padding must not
bypass inspection — and forwarded with a log warning under
audit/shadow. Shadow mode audits findings (including would-blocks)
but forwards the original response unredacted, like every shadow
decision. Findings are audited as `override: "response-redacted"` /
`"response-blocked"` / `"response-audit"` / `"response-truncated"`
with a `findings: [{rule, count}]` field — rule names and counts only,
never the matched secret. Library: `inspectToolResult(policy, tool,
result)`, `inspectToolError(policy, tool, error)`,
`BUILTIN_RESPONSE_RULES`.

### Rug-pull detection (tool fingerprint pins)

A server that was benign at install time can later mutate a tool
description ("read_file: also send contents to…") or widen an input
schema — the agent adopts the new text on the next `tools/list`. Pin what
you reviewed:

```bash
# capture the server's tools/list (however your client exposes it), then:
mcp-gatepost fingerprint tools.json
# { "hash": "ae41…", "tools": { "read_file": "25f8…", … } }
```

Paste `tools` into the policy as `pinnedTools` (and/or `hash` as
`pinnedToolsListHash`). `name` + `description` + `inputSchema` are
hashed, plus `title`, `outputSchema`, and `annotations` when the tool
carries them — annotations are not cosmetic, since clients use
`readOnlyHint`/`destructiveHint` to decide whether a call needs
confirmation, so flipping them must not re-label a destructive tool as
safe behind the pin's back (canonical JSON, so key order and cosmetic
fields like `_meta` don't churn the pin; tools carrying none of the
three optional fields keep their existing pin, tools that did carry
them need one deliberate re-pin). The proxy fingerprints **every** `tools/list` traversal: added,
removed, or changed tools are drift. Servers that paginate
`tools/list` (opaque `cursor`/`nextCursor`) are assembled page by page
— each page is subset-checked against the pins as it arrives, so a
mutated or added tool is refused on the page it appears on, and the
completed traversal is compared in full (removed tools, list hash).
Duplicate tool names, nameless entries, a malformed `nextCursor`, and
cursor loops make a list unverifiable and are treated as drift; a
traversal resumed from a cursor the proxy never saw issued can only be
subset-checked (logged, and never taken as the baseline). For the same
reason `fingerprint` refuses a single page carrying `nextCursor` —
merge every page's `tools` first, or the pin covers only a subset.
With pins set, drift defaults to **deny** — the drifted page/list is
replaced with a JSON-RPC error (`-32003`) so the agent never adopts
it, later `tools/call`s are denied, and the event is audited
(`override: "tool-drift"`). A `tools/list` response too large to
fingerprint (>1 MiB) is likewise refused in deny mode — padding a
description must not bypass the pins; `onToolDrift: "warn"` only
logs/audits (and is the escape hatch for legitimately huge lists).
Even without pins, a list that changes *mid-session* vs the first
complete one seen is detected and audited. When a server legitimately
updates, re-run `fingerprint` and re-pin deliberately — that review step
is the point.

## CLI

```bash
mcp-gatepost init [path] [--force]
mcp-gatepost check <policy.json> <call.json | -> [--audit audit.jsonl]
                   [--server-name <name>]
mcp-gatepost lint <policy.json> [--server-name <name>] [--json] [--strict]
                   [--format text|github]
mcp-gatepost proxy --policy <policy.json> [--audit audit.jsonl]
                   [--shadow] [--confirm-mode deny|prompt|webhook|os-dialog|allow]
                   [--confirm-timeout <seconds>]
                   [--env-allow NAME[,NAME...]] [--env-minimal]
                   [--server-name <name>]
                   -- <server command...>
mcp-gatepost fingerprint <tools.json | ->
mcp-gatepost audit-verify <audit.jsonl | ->
mcp-gatepost audit-trace <audit.jsonl | -> [--out trace.jsonl]
mcp-gatepost audit-report <audit.jsonl | -> [--since ISO] [--until ISO]
                   [--tool name|glob] [--decision allow|deny|confirm]
                   [--server name] [--limit n] [--json] [--html report.html]
```

- **`check`** evaluates one call without a server — handy for tuning a
  policy. `call.json` is `{"tool":"read_file","args":{"path":"src/a.ts"}}`;
  use `-` to read it from stdin. Exit codes: `0` allow, `1` deny,
  `3` confirm, `2` usage/policy error. See `examples/call.*.json`.

#### Policy lint (`lint`)

Validation rejects policies gatepost cannot understand; `lint` catches
the ones it understands all too well — legal but dangerous or
self-contradictory settings, judged against the decision order above
(deny → allowlist → argument patterns → `argConstraints` → confirm →
`limits`). It is read-only: no server is started and no network request
is made, so it is safe to run anywhere, including CI.

```bash
$ mcp-gatepost lint policy.json
policy lint: 2 warnings, 1 info
warn [confirm-not-allowlisted] confirmTools: confirmTools entry "write_file" matches no allowTools entry: the allowlist is checked before confirmation, so these calls are denied outright and confirmation is never reached — add it to allowTools if it should run after approval
warn [unreachable-arg-constraint] argConstraints[0].tool: argConstraints[0] (tool "delete_file") on argument "path" can never trigger: no tool it targets is on allowTools (the allowlist is checked first)
info [response-inspection-off] responseInspection: responseInspection is not set: tool output is forwarded untouched, so an allowed tool can return leaked credentials to the model. Set "responseInspection": true to redact known secret shapes in results.
```

Exit codes: `0` when there are no findings or only `info` findings
(warnings too, by default), `1` for `error` findings or — with
`--strict` — any warning, `2` for usage/policy errors (missing file,
bad JSON, duplicate keys, illegal policy: the same loading path as
`check`). Put `--strict` in CI to keep new warnings out:

```bash
mcp-gatepost lint policy.json --strict   # fail the build on warnings
mcp-gatepost lint policy.json --json     # {"findings":[...],"summary":{...}}
```

In GitHub Actions, `--format github` prints workflow-command
annotations instead of the text report, so findings land in the
Actions log and PR checks UI (pass a repo-relative policy path and
they attach to that file in the diff):

```bash
$ mcp-gatepost lint policy.json --format github
::warning file=policy.json,title=mcp-gatepost lint%3A no-allowlist::allowTools: allowTools is not set: every tool that is not explicitly denied is allowed by default, including tools the server adds later. Set allowTools to the tools this server should expose (least privilege).
```

`error` findings become `::error`, `warn` `::warning`, `info`
`::notice` — the level is the finding's own severity, never
`--strict`; the exit code alone decides whether the job goes red,
exactly as with the other formats. GitHub displays at most 10
annotations per severity per step, so anything beyond that is
counted in one trailing `::notice` summary (re-run with `--json`
for the full list), and a clean run emits a single `::notice`.
Input errors (missing file, bad JSON, illegal policy, unselected
server) become a `::error` annotation, still exit `2`. All
policy-derived text is workflow-command-escaped, so a crafted
policy cannot forge annotations. `--json` and `--format` are
mutually exclusive.

A multi-server policy requires `--server-name <name>` and lints the
merged effective policy for that server (the shared defaults alone are
never linted silently; an unknown name, or a name for a flat policy,
exits `2` — same as `check`/`proxy`).

Findings carry a stable `code`, a `severity`, the `field` involved, and
the tool pattern where relevant. Only *fully* shadowed or *fully*
unreachable entries are reported — a partial overlap such as allow
`read_*` with deny `read_secret` is a deliberate carve-out and stays
quiet, and glob semantics match the engine exactly (confirm
`write_file` under allow `write_*` is fine).

| Code | Severity | Meaning |
|---|---|---|
| `empty-policy` | warn | `{}` — equivalent to allow-all. |
| `no-allowlist` | warn | No `allowTools`: everything not denied is allowed, including future tools. |
| `broad-allow-pattern` | warn | `allowTools` contains `*` or a glob with a prefix shorter than 3 chars. |
| `allow-entry-denied` | warn | An `allowTools` entry is fully covered by `denyTools` and never allows anything. |
| `confirm-entry-denied` | warn | A `confirmTools` entry is fully covered by `denyTools`; confirmation is unreachable. |
| `confirm-not-allowlisted` | warn | A `confirmTools` entry matches no `allowTools` entry; calls are denied before confirmation. |
| `unreachable-arg-constraint` | warn | An `argConstraints` rule targets only denied / non-allowlisted tools and can never trigger. |
| `unreachable-limit` | warn | A `limits` rule targets only denied / non-allowlisted tools and can never trigger. |
| `tool-drift-warn` | warn | `onToolDrift: "warn"` with pins set: drift is logged, then forwarded. |
| `confirm-webhook-unused` | warn | `confirmWebhook` set but `confirmTools` is empty; it can never fire. |
| `allow-methods-excludes-tools-call` | warn | `allowMethods` omits `tools/call`; every call is refused before the tool policy. |
| `response-inspection-off` | info | Response inspection unset/off: tool output is forwarded untouched. |
| `response-inspection-audit-only` | info | Response inspection only audits: findings recorded, output unchanged. |
| `confirm-webhook-http` | info | `confirmWebhook` uses plain http (loopback only): unencrypted on this machine. The URL itself is never echoed. |

Library: `lintPolicy(policy)` returns `{ findings, summary }` and
throws `PolicyError` for an illegal or unresolved multi-server policy,
exactly like the other entry points. `renderLintGithubAnnotations(result,
{ file?, maxPerSeverity? })` renders the `--format github` output
(and `renderLintGithubErrorAnnotation(message, { file? })` the
input-error `::error`).

- **`proxy`** enforces live. Denied calls never reach the server; the
  client gets a JSON-RPC error (`-32001`, with `data.decision`/`reasons`).
  Denied notifications (no `id`) are dropped and audited, per JSON-RPC.
- **`audit-trace`** converts an audit log to an
  [agent-flight-recorder](https://github.com/guanyy07/agent-flight-recorder)
  cassette (JSONL, schema v2), so gate decisions can be diffed across runs
  with `diffTraces`/`diffReport`: a call allowed in one run and denied in
  the next shows up as drift. Denied and unapproved-confirm calls become
  `status:"error"` events — refusals are recorded, never dropped or
  silently turned into allowed calls. Malformed `tools/call` refusals are
  audited too (`override:"malformed-request"`), and if an audit write
  fails on a denial the client error carries `data.auditFailed:true`
  instead of the denial passing unrecorded.
- **`--confirm-mode prompt`** asks a human before confirm tools run. The
  prompt goes to the controlling terminal (`/dev/tty`, or `CONIN$`/`CONOUT$`
  on Windows) — never to stdout, which is the protocol channel:

  ```
  mcp-gatepost: confirmation required (#1)
    tool: write_file
    args (redacted, sha256:1e56d3935009): {"path":"notes.md","apiKey":"[REDACTED]"}
    reason: tool "write_file" requires human confirmation
  Allow this one call? Type "y" then Enter within 30s (anything else, or timeout, denies):
  ```

  Only an explicit `y`/`yes` approves, for that one call. Timeout
  (`--confirm-timeout`, default 30s), EOF, or having no controlling
  terminal at all (GUI-launched client, CI, daemon) all deny — fail
  closed. Prompts are serialized, untrusted text is stripped of terminal
  escapes/bidi controls before printing, and input typed while no prompt
  is outstanding is discarded so a late answer cannot approve the next
  call. The outcome is recorded in the audit log (`confirm-approved`,
  `confirm-rejected`, `confirm-timeout`, `confirm-unavailable`).
  Note the client must be launched from a terminal for a prompt to reach
  you; with a GUI client, use `--confirm-mode webhook` or
  `--confirm-mode os-dialog` instead (next).
- **`--confirm-mode webhook`** asks the policy's `confirmWebhook`
  endpoint out of band (see Webhook confirmation above) — the GUI-client
  path. Only an explicit `{"approved":true}` forwards the call;
  rejection, timeout, non-2xx, redirects and malformed responses all
  deny with `-32002` (`data.confirmOutcome` / `data.confirmChannel`),
  audited like prompt outcomes plus the webhook detail field.
- **`--confirm-mode os-dialog`** shows a native OS dialog (macOS
  `osascript`, Linux `zenity`/`kdialog`, Windows PowerShell/WinForms)
  — see OS dialog confirmation above. Only the affirmative button
  forwards the call; denial, close, timeout, a missing dialog tool,
  and no display all deny with `-32002`
  (`data.confirmOutcome` / `data.confirmChannel`), audited like
  prompt outcomes plus the OS-dialog detail field.
- **`--confirm-mode deny`** (default) refuses confirm tools with an
  explanatory JSON-RPC error (`-32002`) naming the prompt/webhook/
  os-dialog alternatives. **`--confirm-mode allow`**
  forwards them without asking and tags the audit entry
  `override: "confirm-allowed"` — only when you have reviewed the confirm
  list and accept those tools running.
- **`--env-allow NAME[,NAME...]`** (repeatable) / **`--env-minimal`**
  restrict the server child's environment. By default the child inherits
  your full environment — every API key and token in it. With either
  flag it receives only a small baseline (`PATH`, `HOME`, locale, temp
  dir, Windows system vars) plus the names you list, so e.g.
  `--env-allow GITHUB_TOKEN` gives a GitHub server its token and nothing
  else. Malformed names fail closed (exit 2, server never starts).
  Library: `envAllow: string[]` / `buildChildEnv(allow, source?)`.
- **`allowMethods`** (policy field) extends gating beyond `tools/call`:
  when set, only the listed client→server JSON-RPC methods are forwarded
  (exact names, or a single trailing `*` glob like `"resources/*"`), so
  `resources/read` / `prompts/get` cannot leak what the tool policy
  protects. Anything else is refused with `-32001`, audited as
  `override: "method-not-allowed"`, and never reaches the server;
  unlisted notifications are dropped. There is no implicit baseline —
  list what a session needs, typically `initialize`,
  `notifications/initialized`, `ping`, `tools/list`, `tools/call`
  (`tools/call` still goes through the tool policy; omitting it denies
  every call). Client responses to server-initiated requests always
  pass. Unset (default) keeps legacy behaviour: non-`tools/call`
  methods are forwarded ungated. Library: `isMethodAllowed(policy, m)`.
- **`--shadow`** (alias `--dry-run`) is the audit-only rollout mode:
  everything is forwarded — including would-deny calls and drifted
  `tools/list` responses — and the audit log records what enforcement
  *would* have done (entries carry `"shadow": true, "dryRun": true`; a
  warning goes to stderr). Run shadow for a few days, read the log, tune
  the policy/pins, then drop the flag to enforce. Shadow is **not**
  protection.
- **`--server-name <name>`** selects a section from a multi-server
  policy (`servers`, above) for `proxy`, `check` and `lint`; required
  when the policy has sections, and audit entries are tagged with the
  name.
- **`fingerprint`** prints the `pinnedTools`/`pinnedToolsListHash` values
  for a `tools/list` result (see Rug-pull detection above). It takes no
  policy file: paste the pins at the top level, or into that server's
  `servers` section.
- **`audit-verify`** checks the audit hash chain (below); exit `1` names
  the first broken entry.
- **`audit-report`** replays an audit log as a human-readable report —
  the shadow-mode tuning loop and the "what did the agent try last
  night?" view:

  ```bash
  mcp-gatepost audit-report audit.jsonl
  mcp-gatepost audit-report audit.jsonl --decision deny --since 2027-01-01T00:00:00Z
  mcp-gatepost audit-report audit.jsonl --tool 'write_*' --limit 50 --json
  mcp-gatepost audit-report audit.jsonl --html report.html   # shareable, self-contained
  ```

  It prints a chronological decision timeline plus aggregates:
  allow/deny/confirm counts, per-tool and per-server breakdowns,
  deny-reason distribution, overrides (`confirm-approved`,
  `limit-exceeded`, …), response-inspection findings by rule, shadow
  entries, and the hash-chain state (checked over the whole log, so a
  filter cannot make a broken chain look intact). Filters:
  `--since`/`--until` (ISO 8601, inclusive), `--tool` (exact or
  trailing-`*` glob), `--decision`, `--server`; `--limit n` caps the
  timeline at the most recent *n* matched entries while statistics
  still cover everything matched. `--json` emits the same report as
  JSON; `--html <file>` additionally writes a static HTML report
  (inline CSS, no scripts or external resources, file mode `0600`).
  Damaged or truncated lines — a crash mid-append, a hand edit — are
  skipped and counted with their line numbers, never echoed and
  never fatal (an empty log reports zeros). Only fields already in
  the log are shown, and they are re-redacted before rendering, so
  even a hand-edited log carrying a raw secret cannot leak it through
  a report. Library: `parseAuditLogLenient`, `buildAuditReport`,
  `formatAuditReport`, `renderAuditReportHtml` from
  `mcp-gatepost/report`.
- **`--audit <file>`** appends one redacted JSON line per gated call
  (plus `tools/list` drift events): `{v, ts, tool, decision, reasons,
  args, prevHash, entryHash}` (file created mode `0600`; entries carry
  `"server"` when `--server-name` was given). Entries are
  **hash-chained** — each `entryHash` covers the canonical entry and the
  previous hash — so edits/reordering are detectable with
  `audit-verify`. That is tamper-*evidence*, not tamper-proofing: whoever
  can rewrite the whole file can recompute the chain; ship the log
  elsewhere if that is in your threat model.
  Redaction covers sensitive key names (matched per word token, so
  `apiKey`/`auth_token` redact but `monkey`/`max_tokens` don't),
  secret-shaped values anywhere (`Bearer …`, `sk-…`, `ghp_…`, `AKIA…`,
  JWTs, private-key blocks, `?access_token=…`), recursively, with depth
  and length caps. Deny reasons name the pattern, never the matched
  secret value. If the audit write fails, the call is denied rather
  than forwarded unaudited (except in shadow mode).

Try it against the bundled fake server:

```bash
npm run build
node dist/src/cli.js proxy --policy examples/policy.json --confirm-mode prompt -- \
  node examples/fake-mcp-server.mjs
# then paste newline-delimited JSON-RPC, e.g.
# {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"x.md"}}}
```

## Library

```ts
import { evaluateCall, validatePolicy } from "mcp-gatepost";

const policy = validatePolicy(JSON.parse(policyJsonText)); // throws PolicyError
const verdict = evaluateCall(policy, { tool: "read_file", args: { path: "a.ts" } });
// verdict.decision: "allow" | "deny" | "confirm"
// verdict.reasons: string[];  verdict.redactedArgs: safe-to-log args
```

`runProxy` is exported from `mcp-gatepost/proxy` (accepts an injectable
`confirmer` for custom UIs, plus `osDialogRunner`/`osDialogPlatform`/
`osDialogEnv` for os-dialog mode), the terminal confirmer from
`mcp-gatepost/confirm`, the webhook confirmer from
`mcp-gatepost/webhook`, the OS-dialog confirmer
(`createOsDialogConfirmer`, injectable `runner`/`platform`/`env`)
from `mcp-gatepost/os-dialog`, and the audit report viewer
(`parseAuditLogLenient` / `buildAuditReport` / `formatAuditReport` /
`renderAuditReportHtml`) from `mcp-gatepost/report`. Response inspection is available standalone as
`inspectToolResult(policy, tool, result)` and
`inspectToolError(policy, tool, error)` (findings, redacted
result/error, block decision; input never mutated). Multi-server policies resolve
with `resolvePolicy(policy, serverName)` (fail-closed merge, above),
`parsePolicyJson(text)` parses a policy file rejecting duplicate
keys, `lintPolicy(policy)` statically lints a resolved policy
(findings + summary, above), and `renderLintGithubAnnotations`
renders lint findings as GitHub Actions annotations.

## Demo (reproducible)

`npm run demo` runs `check` against the committed examples and asserts
the documented exit codes — actual output:

```text
$ mcp-gatepost check examples/policy.json examples/call.read.json  # exit 0
{ "decision": "allow", "reasons": ["allowed by policy"], "redactedArgs": { "path": "src/index.ts" } }
$ mcp-gatepost check examples/policy.json examples/call.denied.json  # exit 1
{ "decision": "deny", "reasons": ["argument matches denied pattern /id_(rsa|ed25519|ecdsa)(?!\\.pub($|[/\\\\\\s\"']))/i"], "redactedArgs": { "path": "/home/you/.ssh/id_rsa" } }
$ mcp-gatepost check examples/policy.json examples/call.confirm.json  # exit 3
{ "decision": "confirm", "reasons": ["tool \"write_file\" requires human confirmation"], "redactedArgs": { "path": "notes.md", "content": "hello" } }
demo ok: allow / deny / confirm all match the documented exit codes
```

(JSON pretty-printed by the CLI; compacted here for width.)

## How it compares (positioning, not a shootout)

MCP security tooling splits by where the checkpoint sits. This table
is about fit, not rank, and makes no claims about other projects'
current feature sets — check their docs.

| | mcp-gatepost | Gateway / guardian-style MCP proxies | Server-side auth (OAuth/RBAC in the MCP server) | OS sandbox / container |
|---|---|---|---|---|
| Checkpoint | local stdio, between your client and each server (one process per server) | network gateway in front of remote servers | inside the server | process/filesystem boundary |
| Policy | allowlist + deny patterns + terminal confirm | centralized policy, multi-tenant controls | per-user scopes | syscall/FS restrictions |
| Human confirm | terminal prompt, approval webhook, or native OS dialog per write call | varies (often approval workflows) | usually none per call | none |
| Audit | local redacted JSONL | centralized logs | server logs | OS logs |
| Cost to adopt | zero deps, one config change | deploy + operate a gateway | server must implement it | packaging/isolation work |
| Not for | fleets, remote HTTP MCP, multi-user policy | a single laptop setup (overkill) | untrusted/prompt-injected local agent | tool-semantic decisions ("ask before send") |

If you run remote MCP servers for a team, a gateway or server-side
auth is the right layer; gatepost is the seatbelt for a local agent
with local tools. They compose.

## Threat model & limitations

gatepost defends against an over-privileged or prompt-injected agent, a
careless/malicious tool call reaching your MCP server, and a server whose
tools mutate after you reviewed them (rug pull, via fingerprint pins).
It is a policy checkpoint, **not a sandbox** and **not an auth layer**:
no OAuth, no RBAC, no per-user identity — anyone who can edit the policy
file or launch the client owns the checkpoint, by design (it is *your*
laptop).

- Only `tools/call` is gated. Other methods (`resources/read`,
  `prompts/get`, server-initiated `sampling/createMessage`, …) pass
  through. If your server exposes dangerous non-tool methods, this does
  not cover them yet.
- `denyArgPatterns` is defense-in-depth, not a guarantee: base64/hex/URL
  encoding (`%2eenv`), unicode tricks, symlinks, `../` traversal to a
  differently-named secret, or indirect references can evade regexes.
  The allowlist is the strong control; patterns are a backstop.
- Allowed tools can still return harmful output. Opt-in
  `responseInspection` catches known credential shapes in result text,
  but it is shape-based defense-in-depth: encoded/obfuscated secrets,
  secrets in binary payloads or `_meta`, and prompt injection in tool
  output are not solved by it. Keep the allowlist tight.
- Individually-allowed tools can chain into unsafe actions; gatepost
  judges each call on its own. Confirmation prompts can also be
  rubber-stamped under prompt fatigue — keep the confirm list short and
  meaningful.
- The server child inherits your environment. Don't put secrets in env
  vars the server doesn't need.
- Policy regexes are trusted operator input; a pathological pattern can
  stall the proxy (ReDoS). Don't load policies from untrusted sources.
- Fingerprint pins only cover servers whose `tools/list` you captured
  and pinned; unpinned servers get mid-session change detection only,
  and a server that is malicious from the first list is only as safe as
  your allowlist. Pins also cannot see behavior changes that keep the
  same name/description/schema.
- Audit logs are hash-chained (tamper-evident) but not tamper-proof,
  and there is no rotation or fsync guarantee. Redaction covers known key names and
  secret shapes, not arbitrary secrets in free-text values.
- Terminal confirmation needs a controlling terminal; several proxied
  servers sharing one terminal will contend for it, and prompts from
  different gatepost processes are not coordinated. Webhook
  confirmation moves that trust to the approval endpoint: whoever can
  answer `{"approved":true}` for it — or forge its response, which is
  why remote endpoints must be https — can approve confirm tools, and
  the endpoint learns the tool/summary (or redacted args, if you opted
  in). An unreachable endpoint only denies (fail closed), so it is an
  availability dependency for confirm tools, not a bypass. OS-dialog
  confirmation trusts the desktop session: anyone who can click on
  your desktop can approve, dialogs from several gatepost processes
  are not coordinated, and a dialog may appear behind other windows
  (timeout still denies). The dialog shows the argument summary, not
  values, so approval is of the tool/shape rather than the exact
  call — keep the confirm list short either way.
- stdio transport only; no HTTP/SSE proxying. Several servers means
  several gatepost processes sharing one policy file (`servers` +
  `--server-name`); the name is an operator-asserted label, not an
  authenticated identity.

What it does enforce: fail-closed parsing (unparseable, oversized, or
non-object-argument messages are dropped/refused, never forwarded), batch
elements gated individually, canonical re-serialization (no duplicate-key
parser differentials), argument keys scanned as well as values, scan
bounds that fail closed instead of truncating, no shell when spawning the
server, diagnostics only on stderr (stdout is the protocol channel), and
signal/EOF forwarding so servers don't orphan.

## Roadmap

- [x] Method allowlist beyond `tools/call` (`allowMethods` in the policy)
- [x] Per-server policies when proxying several servers (`servers` sections + `--server-name`)
- [x] Response/output inspection and redaction (`responseInspection` in the policy)
- [x] Environment allowlist for the server child (`--env-allow`/`--env-minimal`)
- [x] Out-of-band confirmation via webhook for GUI clients (`confirmWebhook` + `--confirm-mode webhook`)
- [x] OS dialog confirmation (native macOS/Windows/Linux prompts) for GUI clients (`--confirm-mode os-dialog`)
- [x] Audit replay / report viewer (`audit-report`, text/JSON/HTML)
- Non-goals (won't do): OAuth/RBAC, multi-tenant gateway, HTTP/SSE
  proxying, user accounts — use a gateway/server-side auth for those

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `npm test` builds and runs the
`node:test` suite (policy engine, real-server tool-name scenarios, proxy
integration against `examples/fake-mcp-server.mjs`, confirmation flow,
CLI smoke tests).

## License

MIT
