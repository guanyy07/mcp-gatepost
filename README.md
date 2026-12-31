# mcp-gatepost

**Local least-privilege policy + audit proxy for MCP tool calls.**

MCP gives agents tools; most setups hand over every tool with no questions
asked. A malicious server or a prompt injection can then read secret files,
exfiltrate data, or run destructive commands. mcp-gatepost is the small
local checkpoint in between: it sits on stdio between your MCP client and
server, allowlists tools, denies dangerous ones and secret paths, asks a
human on the terminal before writes, and keeps a redacted audit log.

Zero runtime dependencies. Node ≥ 20. TypeScript types included.

## Quick start

```bash
# Not on npm yet — run straight from GitHub (Node >= 20):
npx github:guanyy07/mcp-gatepost init                  # writes mcp-gatepost.policy.json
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

### Decision order

First match wins:

1. **`denyTools`** → deny
2. **`allowTools`** set and tool not listed → deny
3. **`denyArgPatterns`** matches a string argument → deny
4. **`confirmTools`** → confirm
5. otherwise → allow

## CLI

```bash
mcp-gatepost init [path] [--force]
mcp-gatepost check <policy.json> <call.json | -> [--audit audit.jsonl]
mcp-gatepost proxy --policy <policy.json> [--audit audit.jsonl]
                   [--dry-run] [--confirm-mode deny|prompt|allow]
                   [--confirm-timeout <seconds>]
                   -- <server command...>
mcp-gatepost audit-trace <audit.jsonl | -> [--out trace.jsonl]
```

- **`check`** evaluates one call without a server — handy for tuning a
  policy. `call.json` is `{"tool":"read_file","args":{"path":"src/a.ts"}}`;
  use `-` to read it from stdin. Exit codes: `0` allow, `1` deny,
  `3` confirm, `2` usage/policy error. See `examples/call.*.json`.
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
  you; with a GUI client, confirm tools are simply refused.
- **`--confirm-mode deny`** (default) refuses confirm tools with an
  explanatory JSON-RPC error (`-32002`). **`--confirm-mode allow`**
  forwards them without asking and tags the audit entry
  `override: "confirm-allowed"` — only when you have reviewed the confirm
  list and accept those tools running.
- **`--dry-run`** forwards everything and only records what *would* have
  been denied/confirmed (audit entries carry `"dryRun": true`, and a
  warning goes to stderr). Use it to tune a policy against real traffic
  before enforcing. It is **not** protection.
- **`--audit <file>`** appends one redacted JSON line per gated call:
  `{ts, tool, decision, reasons, args}` (file created mode `0600`).
  Redaction covers sensitive key names (matched per word token, so
  `apiKey`/`auth_token` redact but `monkey`/`max_tokens` don't),
  secret-shaped values anywhere (`Bearer …`, `sk-…`, `ghp_…`, `AKIA…`,
  JWTs, private-key blocks, `?access_token=…`), recursively, with depth
  and length caps. Deny reasons name the pattern, never the matched
  secret value. If the audit write fails, the call is denied rather
  than forwarded unaudited (except in `--dry-run`).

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
`confirmer` for custom UIs), and the terminal confirmer from
`mcp-gatepost/confirm`.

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
| Checkpoint | local stdio, between your client and one server | network gateway in front of remote servers | inside the server | process/filesystem boundary |
| Policy | allowlist + deny patterns + terminal confirm | centralized policy, multi-tenant controls | per-user scopes | syscall/FS restrictions |
| Human confirm | terminal prompt per write call | varies (often approval workflows) | usually none per call | none |
| Audit | local redacted JSONL | centralized logs | server logs | OS logs |
| Cost to adopt | zero deps, one config change | deploy + operate a gateway | server must implement it | packaging/isolation work |
| Not for | fleets, remote HTTP MCP, multi-user policy | a single laptop setup (overkill) | untrusted/prompt-injected local agent | tool-semantic decisions ("ask before send") |

If you run remote MCP servers for a team, a gateway or server-side
auth is the right layer; gatepost is the seatbelt for a local agent
with local tools. They compose.

## Threat model & limitations

gatepost defends against an over-privileged or prompt-injected agent and a
careless/malicious tool call reaching your MCP server. It is a policy
checkpoint, **not a sandbox**:

- Only `tools/call` is gated. Other methods (`resources/read`,
  `prompts/get`, server-initiated `sampling/createMessage`, …) pass
  through. If your server exposes dangerous non-tool methods, this does
  not cover them yet.
- `denyArgPatterns` is defense-in-depth, not a guarantee: base64/hex/URL
  encoding (`%2eenv`), unicode tricks, symlinks, `../` traversal to a
  differently-named secret, or indirect references can evade regexes.
  The allowlist is the strong control; patterns are a backstop.
- Allowed tools can still return harmful output (secret exfiltration via
  results, prompt injection in tool output). Response inspection is not
  implemented.
- Individually-allowed tools can chain into unsafe actions; gatepost
  judges each call on its own. Confirmation prompts can also be
  rubber-stamped under prompt fatigue — keep the confirm list short and
  meaningful.
- The server child inherits your environment. Don't put secrets in env
  vars the server doesn't need.
- Policy regexes are trusted operator input; a pathological pattern can
  stall the proxy (ReDoS). Don't load policies from untrusted sources.
- Audit logs are append-only by convention only — no tamper-proofing,
  rotation, or fsync guarantees. Redaction covers known key names and
  secret shapes, not arbitrary secrets in free-text values.
- Confirmation needs a controlling terminal. Several proxied servers
  sharing one terminal will contend for it; prompts from different
  gatepost processes are not coordinated.
- stdio transport only; no HTTP/SSE proxying.

What it does enforce: fail-closed parsing (unparseable, oversized, or
non-object-argument messages are dropped/refused, never forwarded), batch
elements gated individually, canonical re-serialization (no duplicate-key
parser differentials), argument keys scanned as well as values, scan
bounds that fail closed instead of truncating, no shell when spawning the
server, diagnostics only on stderr (stdout is the protocol channel), and
signal/EOF forwarding so servers don't orphan.

## Roadmap

- [ ] Method allowlist beyond `tools/call` (`resources/read`, …)
- [ ] Per-server policies when proxying several servers
- [ ] Response/output inspection and redaction
- [ ] Environment allowlist for the server child
- [ ] Out-of-band confirmation (webhook / OS dialog) for GUI clients
- [ ] Audit replay / report viewer

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `npm test` builds and runs the
`node:test` suite (policy engine, real-server tool-name scenarios, proxy
integration against `examples/fake-mcp-server.mjs`, confirmation flow,
CLI smoke tests).

## License

MIT
