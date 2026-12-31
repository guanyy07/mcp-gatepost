# mcp-gatepost

**Local least-privilege policy + audit proxy for MCP tool calls.**

MCP gives agents tools; most setups hand over every tool with no questions
asked. A malicious server or a prompt injection can then read secret files,
exfiltrate data, or run destructive commands. mcp-gatepost is the small
local checkpoint in between: it sits on stdio between your MCP client and
server, allowlists tools, denies dangerous ones and secret paths, requires
confirmation for writes, and keeps a redacted audit log.

Zero runtime dependencies. Node ≥ 20. TypeScript types included.

## Quick start

```bash
npm install -g mcp-gatepost        # or: npx mcp-gatepost ...
mcp-gatepost init                  # writes mcp-gatepost.policy.json
```

Then point your MCP client at gatepost instead of the server directly.
Generic stdio client configuration (adapt the outer shape to your client —
Claude Desktop, Cursor, etc. all accept a `command` + `args` pair):

```json
{
  "mcpServers": {
    "my-server": {
      "command": "mcp-gatepost",
      "args": [
        "proxy",
        "--policy", "/absolute/path/to/mcp-gatepost.policy.json",
        "--audit", "/absolute/path/to/audit.jsonl",
        "--",
        "npx", "-y", "some-mcp-server", "--some-flag"
      ]
    }
  }
}
```

Everything after `--` is the real server command, spawned directly (no
shell). `initialize`, `tools/list`, `ping`, notifications and responses pass
through untouched; only client→server `tools/call` requests are gated.

## Policy

```json
{
  "allowTools": ["read_file", "list_dir", "search_*", "write_file", "send_*"],
  "denyTools": ["exec_*", "delete_*"],
  "confirmTools": ["write_file", "send_*"],
  "denyArgPatterns": ["\\.env", "id_rsa", "\\.ssh/", "credentials"],
  "redactKeys": ["apiKey", "sessionId"]
}
```

| Field | Meaning |
|---|---|
| `allowTools` | Least-privilege allowlist. If set, any tool not listed is denied. Empty array denies everything. Omit to allow by default (not recommended). |
| `denyTools` | Always denied; wins over allowlist and confirm. |
| `confirmTools` | Need human confirmation. Must also pass the allowlist to reach this step. |
| `denyArgPatterns` | Regex sources (case-insensitive) matched against every string argument, recursively. A match denies the call — use for secret paths like `\.env`, `id_rsa`. |
| `redactKeys` | Extra argument keys to redact in verdicts/audit, on top of the built-ins (`key`, `token`, `secret`, `password`, `authorization`, `cookie`). Case-insensitive substring match. |

Tool patterns are exact names or a single trailing `*` glob (`search_*`),
matched case-sensitively. Invalid policies (typos, wrong types, bad globs,
uncompilable regexes) are rejected at startup with located error messages —
the proxy never starts with a policy it didn't understand.

Ready-made profiles live in [`examples/`](examples/):
`policy.readonly.json` (read/search only) and `policy.dev.json`
(writes gated behind confirm, push/deploy/exec denied).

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
                   [--dry-run] [--confirm-mode deny|allow]
                   -- <server command...>
```

- **`check`** evaluates one call without a server — handy for tuning a
  policy. `call.json` is `{"tool":"read_file","args":{"path":"src/a.ts"}}`;
  use `-` to read it from stdin. Exit codes: `0` allow, `1` deny,
  `3` confirm, `2` usage/policy error. See `examples/call.*.json`.
- **`proxy`** enforces live. Denied calls never reach the server; the
  client gets a JSON-RPC error (`-32001`, with `data.decision`/`reasons`).
  Denied notifications (no `id`) are dropped and audited, per JSON-RPC.
- **Confirm in a proxy:** a stdio proxy has no TTY to ask a human on, so
  confirm verdicts are refused by default (`-32002`, with an explanation
  the model can relay). `--confirm-mode allow` forwards them instead and
  tags the audit entry `override: "confirm-allowed"` — only use it when
  you have reviewed the confirm list and accept those tools running.
- **`--dry-run`** forwards everything and only records what *would* have
  been denied/confirmed (audit entries carry `"dryRun": true`, and a
  warning goes to stderr). Use it to tune a policy against real traffic
  before enforcing. It is **not** protection.
- **`--audit <file>`** appends one redacted JSON line per gated call:
  `{ts, tool, decision, reasons, args}`. Arguments matching redaction keys
  become `"[REDACTED]"` recursively; deny reasons name the pattern, never
  the matched secret value.

Try it against the bundled fake server:

```bash
npm run build
node dist/src/cli.js proxy --policy examples/policy.json -- \
  node examples/fake-mcp-server.mjs
# then paste newline-delimited JSON-RPC, e.g.
# {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}
```

## Library

```ts
import { evaluateCall, validatePolicy } from "mcp-gatepost";

const policy = validatePolicy(JSON.parse(policyJsonText)); // throws PolicyError
const verdict = evaluateCall(policy, { tool: "read_file", args: { path: "a.ts" } });
// verdict.decision: "allow" | "deny" | "confirm"
// verdict.reasons: string[];  verdict.redactedArgs: safe-to-log args
```

`runProxy` is also exported from `mcp-gatepost/dist/src/proxy.js` if you
want to embed the stdio proxy.

## Threat model & limitations

gatepost defends against an over-privileged or prompt-injected agent and a
careless/malicious tool call reaching your MCP server. It is a policy
checkpoint, **not a sandbox**:

- Only `tools/call` is gated. Other methods (`resources/read`,
  `prompts/get`, server-initiated `sampling/createMessage`, …) pass
  through. If your server exposes dangerous non-tool methods, this does
  not cover them yet.
- `denyArgPatterns` is defense-in-depth, not a guarantee: base64/hex/URL
  encoding, unicode tricks, symlinks, or indirect references can evade
  regexes. The allowlist is the strong control; patterns are a backstop.
- Allowed tools can still return harmful output (secret exfiltration via
  results, prompt injection in tool output). Response inspection is not
  implemented.
- Individually-allowed tools can chain into unsafe actions; gatepost
  judges each call on its own.
- The server child inherits your environment. Don't put secrets in env
  vars the server doesn't need.
- Policy regexes are trusted operator input; a pathological pattern can
  stall the proxy (ReDoS). Don't load policies from untrusted sources.
- Audit logs are append-only by convention only — no tamper-proofing,
  rotation, or fsync guarantees. Redaction covers known key names, not
  secrets embedded inside free-text values.
- stdio transport only; no HTTP/SSE proxying.

What it does enforce: fail-closed parsing (unparseable or oversized
messages are dropped, never forwarded), batch elements gated individually,
no shell when spawning the server, diagnostics only on stderr (stdout is
the protocol channel), and signal/EOF forwarding so servers don't orphan.

## Roadmap

- [ ] Interactive confirmation via an out-of-band channel (local prompt / webhook)
- [ ] Method allowlist beyond `tools/call` (`resources/read`, …)
- [ ] Per-server policies when proxying several servers
- [ ] Response/output inspection and redaction
- [ ] Environment allowlist for the server child
- [ ] Audit replay / report viewer

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `npm test` builds and runs the
`node:test` suite (policy engine, proxy integration against
`examples/fake-mcp-server.mjs`, CLI smoke tests).

## License

MIT
